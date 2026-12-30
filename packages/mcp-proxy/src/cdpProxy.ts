// Stands in for Chrome's DevTools endpoint. Clients talk to the browser through it, while the guardian protects the
// pages; what a client sends for a page waits until that page is protected.
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import { combineWalls, createTaintWall, isCdpMethodBlocked, type TaintWall } from '@domveil/core';
import { WebSocket, WebSocketServer } from 'ws';
import { auditOnly, logEgress, type Audit } from './audit.js';
import { MAX_MESSAGE_BYTES, openSocket, type Params } from './cdpConnection.js';
import { createGuardian, type PageScripts } from './cdpGuardian.js';
import type { CdpOptions } from './cdpOptions.js';
import { listen, refusal } from './localServer.js';

export interface CdpProxy {
  /** Where clients connect, with the port that was really taken. */
  readonly address: string;
  close(): Promise<void>;
  /** Settles when the browser is gone. True if a client asked it to close. */
  readonly ended: Promise<boolean>;
}

interface Message {
  readonly id?: unknown;
  readonly method?: unknown;
  readonly params?: Params;
  readonly sessionId?: string;
}

const REQUEST_TIMEOUT_MS = 10_000;
/** Above this much unsent data the faster side has to wait. */
const HIGH_WATER_BYTES = 64 * 1024 * 1024;
const TARGET_ID = /^[\w-]+$/;
const GUARDED_TYPES = new Set(['page', 'iframe']);
const REFUSED = -32000;

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Text a client puts into a page, by method. Typed keys arrive one at a time, so those are only seen when submitted. */
const TYPED: Readonly<Record<string, (params: Params) => unknown>> = {
  'Input.insertText': ({ text }) => text,
  'Input.imeSetComposition': ({ text }) => text,
  'DOM.setAttributeValue': ({ value }) => value,
  'DOM.setAttributesAsText': ({ text }) => text,
  'Runtime.callFunctionOn': (params) => params['arguments'],
  'Runtime.evaluate': ({ expression }) => expression,
};

const PLAYWRIGHT_UPLOAD = /^[^\n]{0,80}\binjected\.setInputFiles\(/;

const handsOverFiles = (method: string, params: Params): boolean => {
  if (method === 'DOM.setFileInputFiles') return Array.isArray(params['files']) && params['files'].length > 0;
  if (method === 'Runtime.callFunctionOn') {
    // Unless told that the browser is local, Playwright has a script of its own put the contents into the page.
    const values = (Array.isArray(params['arguments']) ? params['arguments'] : []).map((argument) => (isObject(argument) ? argument['value'] : undefined));
    return values.some((value) => typeof value === 'string' && PLAYWRIGHT_UPLOAD.test(value)) && values.some((value) => isObject(value) && JSON.stringify(value).includes('"buffer"'));
  }
  // What is dropped may be text as well.
  const data = method === 'Input.dispatchDragEvent' ? params['data'] : undefined;
  return isObject(data) && Array.isArray(data['files']) && data['files'].length > 0;
};

async function askBrowser(upstream: URL, path: string, method = 'GET'): Promise<Response> {
  try {
    return await fetch(new URL(path, upstream), { method, redirect: 'error', signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  } catch (cause) {
    throw new Error(`no DevTools endpoint at ${upstream.origin}: start Chrome with --remote-debugging-port=${upstream.port || '9222'}`, { cause });
  }
}

/** Passes a message on and slows the sender down if the receiver cannot keep up. */
function relay(from: WebSocket, to: WebSocket, data: Buffer | string): void {
  if (to.readyState !== WebSocket.OPEN) return;
  to.send(data, { binary: false }, () => {
    if (from.isPaused && to.bufferedAmount < HIGH_WATER_BYTES) from.resume();
  });
  if (to.bufferedAmount >= HIGH_WATER_BYTES) from.pause();
}

export async function startCdpProxy(options: CdpOptions, audit: Audit, scripts: PageScripts): Promise<CdpProxy> {
  const { upstream, policy, walls } = options;
  const enforce = policy.mode === 'enforce';
  const verdict = enforce ? audit : auditOnly(audit);

  const version: unknown = await (await askBrowser(upstream, '/json/version')).json();
  const browserUrl = isObject(version) ? version['webSocketDebuggerUrl'] : undefined;
  if (typeof browserUrl !== 'string') throw new Error(`${upstream.origin} is not a DevTools endpoint of a browser`);
  /** Chrome names itself by the address it was asked at, which behind a tunnel is not always how to reach it. */
  const upstreamSocket = (path: string): string => `${upstream.protocol === 'https:' ? 'wss' : 'ws'}://${upstream.host}${path}`;

  const memory = combineWalls(walls.map(createTaintWall));
  const wall: TaintWall = {
    ...memory,
    recordVisit(visit) {
      const tainted = memory.recordVisit(visit);
      if (tainted) audit('origin-tainted', { origin: new URL(visit.url).origin });
      return tainted;
    },
  };

  /** Clients that pause new pages to set them up. */
  const holding = new Set<WebSocket>();
  let closeRequested = false;
  const guardian = await createGuardian({
    browserUrl: upstreamSocket(new URL(browserUrl).pathname),
    wall,
    rules: walls,
    enforce,
    ...(enforce ? { scripts } : {}),
    onBlock: (blocked) => logEgress(verdict, blocked),
    onStripped: (stripped, origin) => audit('dom-stripped', { ...stripped, ...(origin === undefined ? {} : { origin }) }),
    clientsHold: () => holding.size > 0,
  });

  /** Why a command may not pass, or null. */
  function vet(message: Message, targetId: string | undefined): string | null {
    const { method, params = {} } = message;
    if (typeof method !== 'string') return null;
    if (isCdpMethodBlocked(policy, method)) {
      verdict('call-blocked', { tool: method, reason: 'blocked-cdp-method' });
      if (enforce) return `your policy blocks ${method}`;
    }
    if (method === 'Target.sendMessageToTarget' && typeof params['message'] === 'string') {
      // The older way to address a page wraps one command in another.
      const inner = parse(params['message']);
      return inner ? vet(inner, targetId) : 'the wrapped message is not valid JSON';
    }
    if (method === 'Target.exposeDevToolsProtocol' && policy.blockedCdpMethods.length > 0) {
      verdict('call-blocked', { tool: method, reason: 'blocked-cdp-method' });
      if (enforce) return `${method} would get around the methods your policy blocks`;
    }
    if (handsOverFiles(method, params)) {
      const origin = targetId === undefined ? undefined : guardian.originOf(targetId);
      if (!wall.allowsUpload(origin)) {
        verdict('action-blocked', { tool: method, reason: 'tainted-upload', destination: origin ?? 'unknown' });
        if (enforce) return 'this session has seen signed-in pages, and files may then only go to origins in trustedOrigins';
      }
    }
    const typed = Object.hasOwn(TYPED, method) ? TYPED[method]!(params) : undefined;
    if (typed === undefined) return null;
    const destination = targetId === undefined ? undefined : guardian.originOf(targetId);
    const kinds = wall.secretsIn(typeof typed === 'string' ? typed : JSON.stringify(typed), destination === undefined ? {} : { destination });
    if (kinds.length === 0) return null;
    verdict('egress-blocked', { reason: 'secret-leak', secrets: kinds, tool: method, ...(destination === undefined ? {} : { destination }) });
    return enforce ? `it contains a secret (${kinds.join(', ')}) that this page may not receive` : null;
  }

  function parse(text: string): Message | null {
    try {
      const value: unknown = JSON.parse(text);
      return isObject(value) ? value : null;
    } catch {
      return null;
    }
  }

  function serveClient(client: WebSocket, browser: WebSocket, pageId: string | undefined): void {
    /** Target of each session this client has. */
    const sessions = new Map<string, string>();
    const claims = new Set<string>();
    let queue: Promise<void> = Promise.resolve();
    let queued = 0;

    const targetOf = ({ sessionId, method, params }: Message): string | undefined => {
      const session = sessionId ?? (method === 'Target.sendMessageToTarget' ? (params?.['sessionId'] as string | undefined) : undefined);
      return session === undefined ? pageId : sessions.get(session);
    };
    const refuse = ({ id, sessionId, method, params = {} }: Message, reason: string): void => {
      const message = `domveil: ${reason}`;
      const exception = { type: 'object', subtype: 'error', className: 'Error', description: `Error: ${message}` };
      // Playwright takes a failed command here for a lost element and reports success, but passes on what a script throws.
      const outcome =
        method === 'Runtime.callFunctionOn' && handsOverFiles(method, params)
          ? { result: { result: exception, exceptionDetails: { exceptionId: 1, text: 'Uncaught', lineNumber: 0, columnNumber: 0, exception } } }
          : { error: { code: REFUSED, message } };
      client.send(JSON.stringify({ id: id ?? null, ...outcome, ...(sessionId === undefined ? {} : { sessionId }) }));
    };

    function forward(message: Message, data: string): void {
      const { method, params } = message;
      const target = targetOf(message);
      const reason = vet(message, target);
      if (reason !== null) return refuse(message, reason);
      if (method === 'Target.setAutoAttach') {
        if (params?.['autoAttach'] === true && params['waitForDebuggerOnStart'] === true) holding.add(client);
      }
      if (method === 'Browser.close') closeRequested = true;
      relay(client, browser, data);
      if (method === 'Runtime.runIfWaitingForDebugger' && target !== undefined && claims.delete(target)) guardian.release(target);
    }

    client.on('message', (raw) => {
      const data = String(raw);
      const message = parse(data);
      if (!message) return refuse({}, 'expected one JSON object per message');
      queued += 1;
      // One queue for everything, so that commands never overtake each other.
      queue = queue
        .then(async () => {
          const target = targetOf(message);
          if (target !== undefined) await guardian.ready(target);
          forward(message, data);
        })
        .catch((error: Error) => refuse(message, error.message))
        .finally(() => {
          queued -= 1;
          if (queued === 0) queue = Promise.resolve();
        });
    });

    browser.on('message', (raw) => {
      const data = raw as Buffer;
      // Quotes inside page text are escaped, so a page cannot forge these. Everything else passes unparsed.
      if (data.includes('"Target.attachedToTarget"')) {
        const { method, params = {} } = parse(data.toString()) ?? {};
        const info = params['targetInfo'];
        if (method === 'Target.attachedToTarget' && isObject(info) && GUARDED_TYPES.has(info['type'] as string)) {
          const targetId = info['targetId'] as string;
          sessions.set(params['sessionId'] as string, targetId);
          if (params['waitingForDebugger'] === true) {
            claims.add(targetId);
            guardian.claim(targetId);
          }
        }
      } else if (data.includes('"Target.detachedFromTarget"')) {
        const { method, params = {} } = parse(data.toString()) ?? {};
        if (method === 'Target.detachedFromTarget') sessions.delete(params['sessionId'] as string);
      }
      relay(browser, client, data);
    });

    const end = (): void => {
      holding.delete(client);
      claims.forEach(guardian.release);
      claims.clear();
      client.close();
      browser.close();
    };
    client.once('close', end);
    browser.once('close', end);
    client.on('error', () => client.terminate());
  }

  // --- HTTP discovery ---

  let address = '';
  const rewrite = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(rewrite);
    if (!isObject(value)) return value;
    const own = { ...value };
    const socket = own['webSocketDebuggerUrl'];
    if (typeof socket === 'string') {
      const url = new URL(socket);
      const { host } = url;
      // This proxy has no certificate and only listens on this machine, whatever the browser behind it does.
      url.protocol = 'ws:';
      url.host = address;
      url.search = '';
      own['webSocketDebuggerUrl'] = url.href;
      if (typeof own['devtoolsFrontendUrl'] === 'string') own['devtoolsFrontendUrl'] = own['devtoolsFrontendUrl'].replaceAll(host, address);
    }
    return own;
  };

  async function discover(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const reply = (status: number, type: string, body: string): void => {
      response.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }).end(body);
    };
    const refused = refusal(request);
    if (refused) return reply(403, 'text/plain', `domveil: ${refused}\n`);
    const { pathname, search } = new URL(request.url ?? '/', 'http://localhost');
    const path = pathname.replace(/(?<=.)\/$/, '');
    if (!/^\/json(?:\/(?:version|list|new|protocol|(?:activate|close)\/[\w-]+))?$/.test(path)) return reply(404, 'text/plain', 'domveil: unknown path\n');

    const answer = await askBrowser(upstream, `${path}${search}`, request.method);
    const text = await answer.text();
    if (!answer.ok || !/json/.test(answer.headers.get('content-type') ?? '')) return reply(answer.status, 'text/plain; charset=utf-8', text);
    const value: unknown = JSON.parse(text);
    if (path === '/json/new' && isObject(value)) await guardian.ready(String(value['id']));
    reply(answer.status, 'application/json; charset=utf-8', JSON.stringify(rewrite(value), null, 2));
  }

  const server = createServer((request, response) => {
    discover(request, response).catch((error: Error) => {
      if (response.headersSent) response.destroy();
      else response.writeHead(502, { 'content-type': 'text/plain' }).end(`domveil: ${error.message}\n`);
    });
  });

  const sockets = new WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: MAX_MESSAGE_BYTES });

  async function connect(request: IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
    const reject = (status: string): void => void socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    if (refusal(request)) return reject('403 Forbidden');
    const { pathname } = new URL(request.url ?? '/', 'http://localhost');
    const [, kind, id = ''] = /^\/devtools\/(browser|page)(?:\/([^/]+))?$/.exec(pathname) ?? [];
    if (!kind || (id !== '' && !TARGET_ID.test(id)) || (kind === 'page' && id === '')) return reject('404 Not Found');
    let browser: WebSocket;
    try {
      if (kind === 'page') await guardian.ready(id);
      browser = await openSocket(upstreamSocket(pathname));
    } catch {
      return reject('502 Bad Gateway');
    }
    // Nothing may be lost between the two handshakes.
    browser.pause();
    sockets.handleUpgrade(request, socket, head, (client) => {
      serveClient(client, browser, kind === 'page' ? id : undefined);
      browser.resume();
    });
    socket.once('close', () => browser.close());
  }

  server.on('upgrade', (request, socket, head) => {
    socket.on('error', () => socket.destroy());
    void connect(request, socket, head);
  });

  address = await listen(server, options).catch((error: unknown) => {
    guardian.close();
    throw error;
  });

  async function close(): Promise<void> {
    for (const client of sockets.clients) client.terminate();
    const stopped = new Promise((resolve) => server.close(resolve));
    server.closeAllConnections();
    guardian.close();
    await stopped;
  }

  return {
    address,
    close,
    // Without the guardian nothing is protected, so nobody stays connected.
    ended: guardian.closed.then(async () => {
      await close();
      return closeRequested;
    }),
  };
}
