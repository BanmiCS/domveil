import type { EgressBlock, EgressRequest, TaintWall } from '@domveil/core';
import type { Browser, BrowserContext, CDPSession, Frame, Page, Request, Route, WebSocketRoute } from 'playwright-core';

/** Omits the URL, which may contain the secret that was stopped. */
export interface BlockedEgress extends EgressBlock {
  readonly method: string;
}

const MAX_TRACKED_REQUESTS = 4096;

/** URL of the document a frame's requests act for: about:blank and srcdoc frames inherit from their parent. */
export function documentUrl(frame: Frame): string {
  const parent = frame.parentFrame();
  return parent && !/^https?:/.test(frame.url()) ? documentUrl(parent) : frame.url();
}

function frameOf(request: Request): Frame | undefined {
  try {
    return request.frame();
  } catch (error) {
    // Playwright throws while a popup's first navigation has no page yet.
    if (request.isNavigationRequest()) return undefined;
    throw error;
  }
}

/** The document or worker that caused a request, or undefined when Playwright cannot tell. */
function initiatorOf(request: Request): string | undefined {
  const worker = request.serviceWorker();
  if (worker) return worker.url();
  const frame = frameOf(request);
  // A popup has no document yet. Its Referer names the opener, and pages can suppress that but not forge it.
  return (frame && documentUrl(frame)) || request.headers()['referer'];
}

/** Return true to let the request through anyway, for a wall that only observes. */
type OnBlock = (blocked: BlockedEgress) => unknown;

function createGate(wall: TaintWall, onBlock: OnBlock): (request: EgressRequest) => boolean {
  return (request) => {
    const verdict = wall.check(request);
    if (verdict.action === 'allow') return true;
    return onBlock({ ...verdict, method: request.method }) === true;
  };
}

/**
 * Applies the taint wall to everything the context sends. Expects a browser with one guarded context,
 * because redirects are intercepted browser-wide.
 */
export async function installEgressWall(context: BrowserContext, wall: TaintWall, onBlock: OnBlock = () => {}): Promise<void> {
  const browser = context.browser();
  if (!browser) throw new Error('the egress wall needs a browser launched by Playwright to intercept redirects');
  await guardContext(context, wall, onBlock);
  const cdp = await guardRedirects(browser, wall, onBlock);
  context.on('close', () => {
    // Fails when the browser itself is gone, along with the session.
    cdp.detach().catch(() => {});
  });
}

/** Takes a guard away again. */
export type Unguard = () => Promise<void>;

export interface ContextGuardOptions {
  /** Hears the URL of every request that starts here, before it leaves. */
  readonly onRequest?: (url: string) => void;
}

/** Judges the first request of every chain. Redirect hops also need `guardRedirects`. */
export async function guardContext(context: BrowserContext, wall: TaintWall, onBlock: OnBlock, { onRequest }: ContextGuardOptions = {}): Promise<Unguard> {
  const judge = createGate(wall, onBlock);
  let isOff = false;
  const allows = (request: EgressRequest): boolean => isOff || judge(request);
  let closed = false;
  context.on('close', () => {
    closed = true;
  });
  const ignoreAfterClose = (error: unknown): void => {
    if (!closed) throw error;
  };

  // --- Taint: a top-level page is authenticated if its origin holds a script-hidden cookie or it sends credentials ---

  const signedIn = new Set<string>();

  async function observe(url: string, sendsCredentials = false): Promise<void> {
    // Being tainted already is no reason to stop looking: one of several walls may not know about a login yet.
    if (isOff || !/^https?:/.test(url) || signedIn.has(new URL(url).origin)) return;
    const authenticated = sendsCredentials || (await context.cookies(url)).some((cookie) => cookie.httpOnly);
    wall.recordVisit({ url, authenticated });
    if (authenticated) signedIn.add(new URL(url).origin);
  }

  async function guardSocket(socket: WebSocketRoute, page?: Page): Promise<void> {
    await visits;
    const url = socket.url();
    const initiator = page && /^https?:/.test(page.url()) ? { initiator: page.url() } : {};
    if (!allows({ url, method: 'GET', ...initiator })) {
      await socket.close();
      return;
    }
    const server = socket.connectToServer();
    // Judged per message: the session may become tainted while the socket is open.
    socket.onMessage((message) => {
      if (allows({ url, method: 'POST', body: message.toString(), ...initiator })) server.send(message);
      else void socket.close();
    });
  }

  let visits: Promise<void> = Promise.resolve();
  const watch = (page: Page): void => {
    const visit = (): void => {
      const url = page.url();
      visits = visits.then(() => observe(url)).catch(ignoreAfterClose);
    };
    visit();
    // Takes precedence over the context-wide handler, and knows which page opened the socket.
    void page.routeWebSocket(/.*/, (socket) => guardSocket(socket, page)).catch(ignoreAfterClose);
    page.on('framenavigated', (frame) => {
      if (frame === page.mainFrame()) visit();
    });
  };
  context.pages().forEach(watch);
  context.on('page', watch);

  // --- Requests. Context-level, because page.route() misses a popup's first request ---

  const onRoute = async (route: Route, request: Request): Promise<void> => {
    const frame = request.serviceWorker() ? undefined : frameOf(request);
    await visits;
    // Navigation events can trail the new page's own requests, so its document is checked here as well.
    if (frame) await observe(frame.page().url(), 'authorization' in request.headers()).catch(ignoreAfterClose);

    onRequest?.(request.url());
    const initiator = initiatorOf(request);
    const body = request.postDataBuffer()?.toString();
    const allowed = allows({
      url: request.url(),
      method: request.method(),
      navigation: request.isNavigationRequest(),
      ...(body === undefined ? {} : { body }),
      ...(initiator === undefined ? {} : { initiator }),
    });
    // "aborted" leaves the agent on its current page and logs no console error.
    await (allowed ? route.fallback() : route.abort('aborted'));
  };
  await context.route('**/*', onRoute);

  // Workers, and popups that connect before their page is watched. No page is known, so these are judged strictly.
  await context.routeWebSocket(/.*/, (socket) => guardSocket(socket));
  // Pages that are open already may be signed in.
  await visits;

  return async () => {
    // Socket routes cannot be taken back, but let everything pass from here on.
    isOff = true;
    context.off('page', watch);
    if (!closed) await context.unroute('**/*', onRoute).catch(ignoreAfterClose);
  };
}

/** A request body as the DevTools protocol reports it. Files are left out there. */
export function bodyOf(entries: readonly { readonly bytes?: string }[] = []): string {
  return Buffer.concat(entries.map(({ bytes = '' }) => Buffer.from(bytes, 'base64'))).toString();
}

/**
 * Judges redirect hops in every context of the browser. Playwright never routes these, so they are paused over CDP.
 * `isGuarded` can leave out chains by the URL they started with.
 */
export async function guardRedirects(browser: Browser, wall: TaintWall, onBlock: OnBlock, isGuarded: (firstUrl: string) => boolean = () => true): Promise<CDPSession> {
  const allows = createGate(wall, onBlock);
  const cdp = await browser.newBrowserCDPSession();
  const chains = new Map<string, readonly string[]>();
  cdp.on('Fetch.requestPaused', ({ requestId, redirectedRequestId, request, resourceType }) => {
    let allowed = true;
    let chain: readonly string[] = [];
    if (redirectedRequestId !== undefined) {
      // An evicted chain is unknown, so assume it passed through every tainted origin.
      const known = chains.get(redirectedRequestId);
      chain = known ?? wall.taintedOrigins();
      chains.delete(redirectedRequestId);
      const redirector = chain.at(-1);
      const isOurs = known?.[0] === undefined || isGuarded(known[0]);
      allowed = !isOurs || allows({
        url: request.url,
        method: request.method,
        navigation: resourceType === 'Document',
        redirectChain: chain,
        body: bodyOf(request.postDataEntries),
        ...(redirector === undefined ? {} : { initiator: redirector }),
      });
    }
    if (allowed) {
      chains.set(requestId, [...chain, request.url]);
      const [oldest] = chains.keys();
      if (chains.size > MAX_TRACKED_REQUESTS && oldest !== undefined) chains.delete(oldest);
    }
    const decision = allowed
      ? cdp.send('Fetch.continueRequest', { requestId })
      : cdp.send('Fetch.failRequest', { requestId, errorReason: 'Aborted' });
    // Fails only when the page has already cancelled the request, which leaves nothing to decide.
    decision.catch(() => {});
  });
  await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
  return cdp;
}
