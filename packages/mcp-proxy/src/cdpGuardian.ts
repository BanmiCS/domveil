// Protects a browser over its DevTools endpoint, next to whatever other clients are connected to it.
import { originOf, type EgressBlock, type TaintWall, type TaintWallOptions } from '@domveil/core';
import { connectCdp, type CdpEvent, type Params } from './cdpConnection.js';
import { parseReport, REPORT_BINDING, type Stripped } from './domReport.js';
import { bodyOf, type BlockedEgress } from './egressWall.js';
import { WORLD } from './scriptlessFrames.js';
import { createSocketPolicy, type SocketPolicy } from './socketPolicy.js';

export interface PageScripts {
  /** For the page's own world. */
  readonly page: string;
  /** For an isolated world, where a page may not run scripts. */
  readonly scriptless: string;
}

export interface GuardianOptions {
  /** The browser's own `webSocketDebuggerUrl`. */
  readonly browserUrl: string;
  readonly wall: TaintWall;
  /** What `wall` was made from. */
  readonly rules: readonly TaintWallOptions[];
  /** Sources of the scripts that strip hidden text; unset to leave pages alone. */
  readonly scripts?: PageScripts;
  /** False only reports. */
  readonly enforce: boolean;
  readonly onBlock: (blocked: BlockedEgress) => void;
  /** `origin` is that of the page, if it has one. */
  readonly onStripped: (stripped: Stripped, origin?: string) => void;
  /** Whether a client might be holding new pages to set them up before they run. */
  readonly clientsHold: () => boolean;
}

export interface Guardian {
  /** Resolves once commands for this target may pass. Rejects if the target cannot be protected. */
  ready(targetId: string): Promise<void>;
  /** A client is holding this target and will release it. */
  claim(targetId: string): void;
  /** The client has let the target run, or went away without doing so. */
  release(targetId: string): void;
  /** Origin of the page the target belongs to, if it has one. */
  originOf(targetId: string): string | undefined;
  close(): void;
  readonly closed: Promise<void>;
}

interface TargetInfo {
  readonly targetId: string;
  readonly type: string;
  readonly openerId?: string;
  readonly openerFrameId?: string;
  readonly canAccessOpener?: boolean;
  readonly parentFrameId?: string;
}

interface Target {
  readonly sessionId: string;
  readonly info: TargetInfo;
  /** Commands may pass. */
  ready: Promise<void>;
  /** Identifies the script that applies the socket policy. */
  policyScript?: Promise<string>;
  reportsLeft: number;
}

interface Frame {
  url: string;
  parent?: string;
  /** Document that opened this popup. Only counts until it has one of its own. */
  opener?: string;
  /** Document that is being loaded. Its first requests can overtake the news that it is there. */
  next?: string;
}

interface Paused {
  readonly requestId: string;
  readonly redirectedRequestId?: string;
  readonly frameId: string;
  readonly resourceType: string;
  readonly responseStatusCode?: number;
  readonly responseHeaders?: readonly { readonly name: string; readonly value: string }[];
  readonly request: {
    readonly url: string;
    readonly method: string;
    readonly headers: Readonly<Record<string, string>>;
    readonly postDataEntries?: readonly { readonly bytes?: string }[];
  };
}

const GUARDED = [{ type: 'page' }, { type: 'iframe' }];
const isGuarded = (type: string): boolean => GUARDED.some((entry) => entry.type === type);
const SOCKET_BINDING = '__domveilSocket';
const ATTACH_TIMEOUT_MS = 5000;
const CLAIM_MS = 500;
const CLAIM_POLL_MS = 5;
const MAX_TRACKED_REQUESTS = 4096;
const MAX_REPORTS_PER_DOCUMENT = 20;

function timeout(milliseconds: number, message: string): { readonly promise: Promise<never>; clear(): void } {
  let timer: NodeJS.Timeout;
  const promise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), milliseconds);
  });
  return { promise, clear: () => clearTimeout(timer) };
}

async function within<T>(work: Promise<T>, milliseconds: number, message: string): Promise<T> {
  const limit = timeout(milliseconds, message);
  try {
    return await Promise.race([work, limit.promise]);
  } finally {
    limit.clear();
  }
}

const header = (headers: Readonly<Record<string, string>>, name: string): string | undefined =>
  Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1];

export async function createGuardian(options: GuardianOptions): Promise<Guardian> {
  const { wall, rules, enforce, scripts, onBlock, onStripped } = options;
  const targets = new Map<string, Target>();
  const bySession = new Map<string, Target>();
  const waiting = new Map<string, Set<() => void>>();
  const frames = new Map<string, Frame>();
  /** Popups a client is holding, or has let go. */
  const claims = new Map<string, 'held' | 'released'>();
  const chains = new Map<string, readonly string[]>();
  const signedIn = new Set<string>();
  let policy: SocketPolicy | undefined;
  let visits: Promise<void> = Promise.resolve();

  const cdp = await connectCdp(options.browserUrl, (event) => handle(event));
  /** For commands whose target may already be gone, which leaves nothing to do. */
  const attempt = (method: string, params: Params, sessionId?: string): Promise<unknown> => cdp.send(method, params, sessionId).catch(() => {});

  // --- Targets ---

  function attach(sessionId: string, info: TargetInfo, paused: boolean): void {
    if (!isGuarded(info.type)) return void attempt('Runtime.runIfWaitingForDebugger', {}, sessionId);
    const opener = info.openerFrameId ?? info.openerId;
    const frame = frames.get(info.targetId) ?? { url: '' };
    if (info.parentFrameId !== undefined) frame.parent ??= info.parentFrameId;
    const openedBy = opener === undefined ? undefined : documentUrl(opener);
    if (openedBy !== undefined) frame.opener = openedBy;
    // Popups name their opener even when the page may not see it, so any other new page was opened by a client.
    if (opener === undefined && info.type === 'page' && frame.url === '') frame.url = 'about:blank';
    frames.set(info.targetId, frame);

    // All at once: some popups do not answer anything until they have been released.
    const steps = [
      cdp.send('Page.enable', {}, sessionId),
      cdp.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: GUARDED }, sessionId),
      // A prerendered page would be a target nobody has set up.
      cdp.send('Page.setPrerenderingAllowed', { isAllowed: false }, sessionId).catch(() => {}),
    ];
    // Without this, bindings do not reach the documents that load later.
    if (enforce || scripts) steps.push(cdp.send('Runtime.enable', {}, sessionId));
    if (scripts) {
      steps.push(
        cdp.send('Runtime.addBinding', { name: REPORT_BINDING }, sessionId),
        cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: scripts.page, runImmediately: true }, sessionId),
        cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: scripts.scriptless, worldName: WORLD, runImmediately: true }, sessionId),
      );
    }
    if (enforce) steps.push(cdp.send('Runtime.addBinding', { name: SOCKET_BINDING, executionContextName: WORLD }, sessionId));
    const installed = Promise.all(steps).then(() => {});
    const isolated = opener !== undefined && info.canAccessOpener !== true;
    const target: Target = { sessionId, info, ready: installed, reportsLeft: MAX_REPORTS_PER_DOCUMENT };
    targets.set(info.targetId, target);
    bySession.set(sessionId, target);
    if (policy) applySocketPolicy(target, policy);
    // Answered by the browser itself, in order, so everything above has been taken in by then.
    const dispatched = cdp.send('Browser.getVersion').then(() => {});
    if (isolated) target.ready = dispatched;
    // Whoever needs them awaits them; a target that closes meanwhile must not end the process.
    installed.catch(() => {});
    dispatched.catch(() => {});
    void cdp.send('Page.getFrameTree', {}, sessionId).then((result) => learnTree((result as { frameTree: FrameTree }).frameTree)).catch(() => {});

    for (const wake of waiting.get(info.targetId) ?? []) wake();
    waiting.delete(info.targetId);
    if (!paused) return;
    // Chrome keeps a new page waiting for every session. Only a popup that knows its opener starts as soon as one session
    // says so, which must not be this one while a client is still setting it up.
    const goOn = opener === undefined || isolated ? target.ready : installed.then(() => letClientsGoFirst(info.targetId));
    goOn.then(() => release(info.targetId), () => {});
  }

  /** Resolves when no client is holding the popup. Clients hear of it a moment later than this does. */
  async function letClientsGoFirst(targetId: string): Promise<void> {
    const deadline = Date.now() + CLAIM_MS;
    while (claims.get(targetId) === 'held' || (options.clientsHold() && !claims.has(targetId) && Date.now() < deadline)) {
      await new Promise((resolve) => setTimeout(resolve, CLAIM_POLL_MS));
    }
  }

  function release(targetId: string): void {
    const target = targets.get(targetId);
    if (target) void attempt('Runtime.runIfWaitingForDebugger', {}, target.sessionId);
  }

  async function findTarget(targetId: string): Promise<Target | null> {
    const known = targets.get(targetId);
    if (known) return known;
    const { targetInfo } = await cdp.send<{ targetInfo: TargetInfo }>('Target.getTargetInfo', { targetId });
    if (!isGuarded(targetInfo.type)) return null;
    if (!targets.has(targetId)) {
      const attached = new Promise<void>((resolve) => {
        waiting.set(targetId, (waiting.get(targetId) ?? new Set()).add(resolve));
      });
      await within(attached, ATTACH_TIMEOUT_MS, 'domveil did not get to protect this page');
    }
    return targets.get(targetId)!;
  }

  // --- Frames ---

  interface FrameTree {
    readonly frame: { readonly id: string; readonly parentId?: string; readonly url: string };
    readonly childFrames?: readonly FrameTree[];
  }

  function learnTree({ frame, childFrames = [] }: FrameTree): void {
    const known = frames.get(frame.id);
    // An answer that was overtaken by a navigation is old news.
    if (!known?.url) learn(frame.id, frame.url, frame.parentId);
    childFrames.forEach(learnTree);
  }

  function learn(id: string, url: string, parent: string | undefined): void {
    const frame = frames.get(id) ?? { url };
    frame.url = url;
    delete frame.next;
    if (parent !== undefined) frame.parent = parent;
    frames.set(id, frame);
  }

  /** URL of the document a frame's requests act for: about:blank and srcdoc frames inherit from their parent. */
  function documentUrl(id: string): string | undefined {
    const frame = frames.get(id);
    if (!frame) return undefined;
    if (/^https?:/.test(frame.url)) return frame.url;
    if (frame.parent !== undefined) return documentUrl(frame.parent);
    return frame.opener ?? (frame.url || undefined);
  }

  const topFrame = (id: string): string => {
    const parent = frames.get(id)?.parent;
    return parent === undefined ? id : topFrame(parent);
  };

  /** Origin of the page that a target belongs to. */
  function pageOrigin(targetId: string): string | undefined {
    const url = documentUrl(topFrame(targetId));
    return url !== undefined && URL.canParse(url) ? (originOf(url) ?? undefined) : undefined;
  }

  // --- Taint ---

  async function observe(url: string, targetId: string, sendsCredentials = false): Promise<void> {
    const origin = URL.canParse(url) ? originOf(url) : null;
    if (origin === null || signedIn.has(origin)) return;
    let authenticated = sendsCredentials;
    if (!authenticated) {
      const session = targets.get(targetId)?.sessionId;
      if (session === undefined) throw new Error(`no session for ${targetId}`);
      const { cookies } = await cdp.send<{ cookies: readonly { httpOnly: boolean }[] }>('Network.getCookies', { urls: [url] }, session);
      authenticated = cookies.some(({ httpOnly }) => httpOnly);
    }
    const tainted = wall.recordVisit({ url, authenticated });
    if (authenticated) signedIn.add(origin);
    if (tainted && enforce) await restrictSockets();
  }

  async function restrictSockets(): Promise<void> {
    const next = createSocketPolicy(rules, wall.taintedOrigins());
    // Worker scripts carry their policy in a header, and few other responses share their resource type.
    if (!policy) await cdp.send('Fetch.enable', { patterns: [...PATTERNS, { urlPattern: '*', resourceType: 'Other', requestStage: 'Response' }] });
    policy = next;
    for (const target of targets.values()) applySocketPolicy(target, next);
  }

  /** Chrome answers only after a navigation that is under way, but by then the script is in the new document. */
  function applySocketPolicy(target: Target, { script }: SocketPolicy): void {
    const old = target.policyScript;
    const added = cdp.send<{ identifier: string }>(
      'Page.addScriptToEvaluateOnNewDocument',
      // Open pages get it too, but a policy that is in force cannot be widened, so only once.
      { source: script(SOCKET_BINDING), worldName: WORLD, runImmediately: old === undefined },
      target.sessionId,
    );
    target.policyScript = added.then(({ identifier }) => identifier);
    target.policyScript
      .then(async () => old && attempt('Page.removeScriptToEvaluateOnNewDocument', { identifier: await old }, target.sessionId))
      .catch(() => {
        // Without a guardian the proxy stops, which beats carrying on with a page that is only half protected.
        if (targets.get(target.info.targetId) === target) cdp.close();
      });
  }

  // --- Requests ---

  const PATTERNS = [{ urlPattern: '*' }, { urlPattern: '*', resourceType: 'Document', requestStage: 'Response' }];

  function initiatorOf(frameId: string, resourceType: string, referer: string | undefined): string | undefined {
    const current = documentUrl(frameId);
    const next = resourceType === 'Document' ? undefined : frames.get(frameId)?.next;
    const isOld = current !== undefined && referer !== undefined && originOf(referer) === originOf(current);
    return next !== undefined && !isOld ? next : (current ?? referer);
  }

  /** True to let it through. */
  function judge({ requestId, redirectedRequestId, request, resourceType, frameId }: Paused): boolean {
    let chain: readonly string[] = [];
    if (redirectedRequestId !== undefined) {
      // An evicted chain is unknown, so assume it passed through every tainted origin.
      chain = chains.get(redirectedRequestId) ?? wall.taintedOrigins();
      chains.delete(redirectedRequestId);
    }
    const initiator = chain.at(-1) ?? initiatorOf(frameId, resourceType, header(request.headers, 'referer'));
    const verdict = wall.check({
      url: request.url,
      method: request.method,
      navigation: resourceType === 'Document',
      redirectChain: chain,
      body: bodyOf(request.postDataEntries),
      ...(initiator === undefined ? {} : { initiator }),
    });
    if (verdict.action === 'block') onBlock({ ...(verdict satisfies EgressBlock), method: request.method });
    if (verdict.action === 'block' && enforce) return false;
    chains.set(requestId, [...chain, request.url]);
    const [oldest] = chains.keys();
    if (chains.size > MAX_TRACKED_REQUESTS && oldest !== undefined) chains.delete(oldest);
    return true;
  }

  async function onRequest(paused: Paused): Promise<void> {
    const { requestId, request, frameId } = paused;
    const top = frameId && topFrame(frameId);
    const page = top && documentUrl(top);
    if (page && targets.has(top) && header(request.headers, 'authorization') !== undefined) await observe(page, top, true);
    await visits;
    // "Aborted" leaves the agent on its current page.
    if (judge(paused)) await attempt('Fetch.continueRequest', { requestId });
    else await attempt('Fetch.failRequest', { requestId, errorReason: 'Aborted' });
  }

  /** A document is about to load: the last moment to decide what it will be allowed to do. */
  async function onDocument({ requestId, request, frameId, responseStatusCode = 200 }: Paused): Promise<void> {
    if (responseStatusCode < 300 || responseStatusCode >= 400) {
      const targetId = targets.has(frameId) ? frameId : topFrame(frameId);
      // Scripts sent before the document is let through are in it. Waiting for the answers would be waiting for the document.
      await findTarget(targetId);
      if (frames.get(frameId)?.parent === undefined) await observe(request.url, targetId);
      const frame = frames.get(frameId);
      if (frame) frame.next = request.url;
    }
    await attempt('Fetch.continueRequest', { requestId });
  }

  async function onWorker({ requestId, request, responseStatusCode, responseHeaders = [] }: Paused): Promise<void> {
    const isScript = responseHeaders.some(({ name, value }) => /^content-type$/i.test(name) && /javascript|ecmascript/i.test(value));
    const origin = originOf(request.url);
    if (!policy || !isScript || origin === null) return void (await attempt('Fetch.continueRequest', { requestId }));
    await attempt('Fetch.continueResponse', {
      requestId,
      responseCode: responseStatusCode,
      responseHeaders: [...responseHeaders, { name: 'Content-Security-Policy', value: policy.header(origin) }],
    });
  }

  function onPaused(paused: Paused): void {
    const isResponse = paused.responseStatusCode !== undefined || 'responseErrorReason' in paused;
    const work = !isResponse ? onRequest(paused) : paused.resourceType === 'Document' ? onDocument(paused) : onWorker(paused);
    // Whatever went wrong, a request that was not judged does not leave.
    work.catch(() => attempt('Fetch.failRequest', { requestId: paused.requestId, errorReason: 'Aborted' }));
  }

  function onBinding({ name, payload }: { readonly name: string; readonly payload: string }, target: Target | undefined): void {
    if (!target || target.reportsLeft <= 0) return;
    if (name === REPORT_BINDING) {
      const stripped = parseReport(payload);
      if (!stripped) return;
      target.reportsLeft -= 1;
      onStripped(stripped, pageOrigin(target.info.targetId));
    } else if (name === SOCKET_BINDING && URL.canParse(payload)) {
      target.reportsLeft -= 1;
      onBlock({ action: 'block', reason: 'cross-origin-write', destination: originOf(payload) ?? 'unknown', method: 'WEBSOCKET' });
    }
  }

  function handle({ method, params, sessionId }: CdpEvent): void {
    switch (method) {
      case 'Target.attachedToTarget':
        return attach(params['sessionId'] as string, params['targetInfo'] as TargetInfo, params['waitingForDebugger'] === true);
      case 'Target.detachedFromTarget': {
        const target = bySession.get(params['sessionId'] as string);
        if (!target) return;
        bySession.delete(target.sessionId);
        claims.delete(target.info.targetId);
        if (targets.get(target.info.targetId) === target) targets.delete(target.info.targetId);
        if (target.info.type === 'page') frames.delete(target.info.targetId);
        return;
      }
      case 'Page.frameAttached':
        return learn(params['frameId'] as string, frames.get(params['frameId'] as string)?.url ?? '', params['parentFrameId'] as string);
      case 'Page.frameDetached':
        // A frame that moves to another process keeps its id.
        if (params['reason'] !== 'swap') frames.delete(params['frameId'] as string);
        return;
      case 'Page.frameNavigated': {
        const frame = params['frame'] as FrameTree['frame'];
        learn(frame.id, frame.url, frame.parentId);
        const target = bySession.get(sessionId ?? '');
        if (!target || frame.id !== target.info.targetId) return;
        target.reportsLeft = MAX_REPORTS_PER_DOCUMENT;
        // Pages from a service worker or the back/forward cache never had a response to look at.
        if (target.info.type === 'page') visits = visits.then(() => observe(frame.url, frame.id)).catch(() => {});
        return;
      }
      case 'Runtime.bindingCalled':
        return onBinding(params as { name: string; payload: string }, bySession.get(sessionId ?? ''));
      case 'Fetch.requestPaused':
        return onPaused(params as unknown as Paused);
    }
  }

  await cdp.send('Fetch.enable', { patterns: PATTERNS });
  await cdp.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: GUARDED });

  return {
    async ready(targetId) {
      const target = await findTarget(targetId);
      if (target) await within(target.ready, ATTACH_TIMEOUT_MS, 'domveil did not get to protect this page');
    },
    claim: (targetId) => void claims.set(targetId, 'held'),
    release: (targetId) => void claims.set(targetId, 'released'),
    originOf: pageOrigin,
    close: () => cdp.close(),
    closed: cdp.closed,
  };
}
