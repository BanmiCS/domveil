// The proxy of `domveil egress`: HTTP requests and CONNECT tunnels of any program that is told to use it.
import { createServer, request as sendRequest, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import { connect, type LookupFunction } from 'node:net';
import type { Duplex } from 'node:stream';
import { promisify } from 'node:util';
import { brotliDecompress, gunzip, inflate } from 'node:zlib';
import { isLoopback } from '@domveil/core';
import { auditOnly, type Audit } from './audit.js';
import { judgeEgress, type EgressReason, type EgressVerdict } from './egressRules.js';
import { listen } from './localServer.js';
import type { Settings } from './options.js';

export interface EgressProxyOptions {
  readonly port: number;
  /** Reads the settings again, so that a new policy or a newly trusted origin counts at once. */
  readonly settings: () => Settings;
  readonly audit: Audit;
  /** Finds hosts in some other way than the system does. */
  readonly lookup?: LookupFunction;
}

export interface EgressProxy {
  /** "127.0.0.1:8788" */
  readonly address: string;
  close(): Promise<void>;
}

/** Only programs on this machine may use it. */
const HOST = '127.0.0.1';
const MAX_BODY_BYTES = 8 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 64 * 1024 * 1024;
/** How long a connection from before the taint may go on. */
const RECHECK_MS = 250;
const HOP_BY_HOP = new Set(['connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'expect']);

const SAYS: Readonly<Record<EgressReason, string>> = {
  'tainted-session': 'a browser session has met hostile or sensitive content, and nobody has vouched for this destination.\nTo lift that, the user runs in their own terminal: domveil taint clear, or for this destination only: domveil trust add <origin>',
  'blocked-origin': 'the policy blocks this destination',
  'secret-leak': 'the request holds a secret that does not belong there.\nIf it does, the user runs in their own terminal: domveil trust add <origin>',
  'too-large': `the body is larger than ${MAX_BODY_BYTES / 1024 / 1024} MB, too much to look for secrets in it.\nIf the destination is fine, the user runs in their own terminal: domveil trust add <origin>`,
  'unreadable-body': 'the body is packed in a way that cannot be searched for secrets',
  'not-checked': 'it could not be checked. "domveil doctor" shows what is wrong',
};
const explain = (reason: EgressReason): string => `domveil blocked this: ${SAYS[reason]}.\n`;

type Block = Extract<EgressVerdict, { action: 'block' }>;

/** The parts of an address that a tunnel is for, as a URL. Null if it is none. */
function tunnelUrl(authority: string): URL | null {
  const port = /^(?:\[[\da-f:.]+\]|[^\s:/?#@\\[\]]+):(\d{1,5})$/i.exec(authority)?.[1];
  if (port === undefined || Number(port) === 0) return null;
  const url = `${port === '80' ? 'http' : 'https'}://${authority}`;
  return URL.canParse(url) ? new URL(url) : null;
}

const portOf = ({ port, protocol }: URL): number => Number(port || (protocol === 'http:' ? 80 : 443));
const hostOf = ({ hostname }: URL): string => hostname.replace(/^\[|\]$/g, '');

/** Null if there is too much of it. */
async function readBody(request: IncomingMessage): Promise<Buffer | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

const UNPACK: Readonly<Record<string, (data: Buffer) => Promise<Buffer>>> = Object.fromEntries(
  Object.entries({ gzip: gunzip, 'x-gzip': gunzip, deflate: inflate, br: brotliDecompress }).map(([name, unpack]) => {
    const run = promisify(unpack as (data: Buffer, options: { maxOutputLength: number }, done: (error: Error | null, result: Buffer) => void) => void);
    return [name, (data: Buffer) => run(data, { maxOutputLength: MAX_UNPACKED_BYTES })];
  }),
);

/** The body as text, as it was sent and unpacked. Null if it cannot be unpacked. */
async function readable(body: Buffer, encodings: string | undefined): Promise<readonly string[] | null> {
  let data = body;
  for (const encoding of (encodings ?? '').toLowerCase().split(',').map((name) => name.trim()).filter((name) => name !== '' && name !== 'identity').reverse()) {
    const unpack = Object.hasOwn(UNPACK, encoding) ? UNPACK[encoding]! : null;
    if (!unpack) return null;
    try {
      data = await unpack(data);
    } catch {
      return null;
    }
  }
  // UTF-16 has a zero between the letters of a key.
  return [body.toString('latin1'), ...(data === body ? [] : [data.toString('latin1')]), ...(data.includes(0) ? [data.toString('latin1').replaceAll('\0', '')] : [])];
}

/** Headers as they came, repeated ones included, without those that are for the proxy. */
function passedOn({ rawHeaders, headers }: IncomingMessage): Record<string, string[]> {
  const own = new Set([...HOP_BY_HOP, ...String(headers.connection ?? '').toLowerCase().split(',').map((name) => name.trim())]);
  const kept: Record<string, string[]> = Object.create(null) as Record<string, string[]>;
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders[index]!.toLowerCase();
    if (!own.has(name)) (kept[name] ??= []).push(rawHeaders[index + 1]!);
  }
  return kept;
}

const responseHeaders = (headers: IncomingHttpHeaders): IncomingHttpHeaders => Object.fromEntries(Object.entries(headers).filter(([name]) => !HOP_BY_HOP.has(name)));

export async function startEgressProxy({ port, settings, audit, lookup }: EgressProxyOptions): Promise<EgressProxy> {
  /** Everything under way, so that it can be cut off. */
  const open = new Map<object, { readonly url: string; readonly method: string; readonly cut: () => void }>();
  let ownPort = port;

  /** Never throws: what cannot be judged is refused. */
  function judge(url: URL, texts: readonly string[] = []): { readonly verdict: EgressVerdict; readonly enforce: boolean } {
    try {
      const now = settings();
      return { verdict: judgeEgress(now, url.href, texts), enforce: now.policy.mode === 'enforce' };
    } catch {
      return { verdict: { action: 'block', reason: 'not-checked', destination: url.origin }, enforce: true };
    }
  }

  /** Logs it, and says what to answer. A decision that cannot be logged is a refusal. */
  function decide(url: URL, method: string, texts?: readonly string[], extra: Readonly<Record<string, unknown>> = {}): Block | null {
    const { verdict, enforce } = judge(url, texts);
    try {
      if (verdict.action === 'allow') audit('network-allowed', { destination: verdict.destination, method, why: verdict.why, ...extra });
      else {
        const { reason, destination, secrets } = verdict;
        (enforce ? audit : auditOnly(audit))('network-blocked', { reason, destination, method, ...(secrets ? { secrets } : {}), ...extra });
      }
    } catch (error) {
      console.error(`domveil: the decision could not be logged, so the request was refused: ${(error as Error).message}`);
      return { action: 'block', reason: 'not-checked', destination: url.origin };
    }
    return verdict.action === 'block' && enforce ? verdict : null;
  }

  const isOwn = (url: URL): boolean => isLoopback(url.href) && portOf(url) === ownPort;

  function refuse(response: ServerResponse, status: number, text: string, reason = 'bad-request'): void {
    response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'x-domveil-blocked': reason, connection: 'close' });
    response.end(text);
  }

  async function forward(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const address = request.url ?? '';
    const url = /^http:\/\//i.test(address) && URL.canParse(address) ? new URL(address) : null;
    // Also what a web page would send that found the port.
    if (!url) return refuse(response, 400, 'This is the proxy of "domveil egress". It takes http:// addresses, and CONNECT for everything else.\n');
    if (isOwn(url)) return refuse(response, 508, 'domveil egress does not connect to itself.\n');
    const method = request.method ?? 'GET';
    const block = (reason: EgressReason): void => refuse(response, reason === 'too-large' ? 413 : 403, explain(reason), reason);

    const head = Object.entries(passedOn(request)).map(([name, values]) => `${name}: ${values.join(' ')}`).join('\n');
    const early = judge(url, [head]);
    // Whoever may have anything gets it as it comes.
    const isExempt = early.verdict.action === 'allow' && early.verdict.why !== 'clean-session';
    let body: Buffer | null = null;
    if (!isExempt && !(early.verdict.action === 'block' && early.enforce)) {
      body = await readBody(request);
      const texts = body && (await readable(body, request.headers['content-encoding']));
      const reason = body === null ? 'too-large' : texts === null ? 'unreadable-body' : null;
      if (reason !== null) {
        const { enforce } = judge(url);
        (enforce ? audit : auditOnly(audit))('network-blocked', { reason, destination: url.origin, method });
        // With only part of the body at hand, it cannot be passed on in audit mode either.
        if (enforce || body === null) return block(reason);
      } else {
        const refused = decide(url, method, [head, ...texts!]);
        if (refused) return block(refused.reason);
      }
    } else {
      const refused = decide(url, method, [head]);
      if (refused) return block(refused.reason);
    }

    const headers = passedOn(request);
    if (body !== null && (body.length > 0 || request.headers['transfer-encoding'] !== undefined)) headers['content-length'] = [String(body.length)];
    const upstream = sendRequest({ host: hostOf(url), port: portOf(url), method, path: `${url.pathname}${url.search}`, headers: { ...headers, host: url.host }, agent: false, ...(lookup ? { lookup } : {}) });
    const key = {};
    open.set(key, {
      url: url.href,
      method,
      cut: () => {
        upstream.destroy();
        response.destroy();
      },
    });
    const done = (): void => void open.delete(key);
    upstream.on('response', (answer) => {
      response.writeHead(answer.statusCode ?? 502, answer.statusMessage, responseHeaders(answer.headers));
      answer.pipe(response);
      answer.on('error', () => response.destroy());
    });
    upstream.on('error', (error: NodeJS.ErrnoException) => {
      done();
      if (response.headersSent) response.destroy();
      else refuse(response, 502, `domveil egress: the destination could not be reached (${error.code ?? 'error'}).\n`, 'unreachable');
    });
    response.on('close', () => {
      done();
      upstream.destroy();
    });
    if (body !== null) upstream.end(body);
    else request.pipe(upstream);
  }

  function tunnel(request: IncomingMessage, socket: Duplex, head: Buffer): void {
    socket.on('error', () => socket.destroy());
    const answer = (status: string, text: string, reason: string): void => {
      socket.end(`HTTP/1.1 ${status}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ${Buffer.byteLength(text)}\r\nx-domveil-blocked: ${reason}\r\nconnection: close\r\n\r\n${text}`);
    };
    const url = tunnelUrl(request.url ?? '');
    if (!url) return answer('400 Bad Request', 'CONNECT needs host:port.\n', 'bad-request');
    if (isOwn(url)) return answer('508 Loop Detected', 'domveil egress does not connect to itself.\n', 'bad-request');
    // Nothing is looked up before the decision: the name of a host can carry data as well.
    const refused = decide(url, 'CONNECT');
    if (refused) return answer('403 Forbidden', explain(refused.reason), refused.reason);

    const upstream = connect({ host: hostOf(url), port: portOf(url), ...(lookup ? { lookup } : {}) });
    const cut = (): void => {
      upstream.destroy();
      socket.destroy();
    };
    open.set(socket, { url: url.href, method: 'CONNECT', cut });
    let isConnected = false;
    upstream.on('connect', () => {
      isConnected = true;
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on('error', (error: NodeJS.ErrnoException) => {
      if (isConnected) socket.destroy();
      else answer('502 Bad Gateway', `domveil egress: the destination could not be reached (${error.code ?? 'error'}).\n`, 'unreachable');
    });
    upstream.on('close', () => {
      open.delete(socket);
      if (isConnected) socket.end();
    });
    socket.on('close', () => {
      open.delete(socket);
      upstream.destroy();
    });
  }

  const server = createServer((request, response) => {
    forward(request, response).catch((error: unknown) => {
      // The program hung up in the middle, or the log cannot be written.
      if (!request.destroyed) console.error(`domveil: a request was refused: ${error instanceof Error ? error.message : String(error)}`);
      if (response.headersSent) response.destroy();
      else refuse(response, 403, explain('not-checked'), 'not-checked');
    });
  });
  server.on('connect', tunnel);
  server.on('clientError', (_error, socket) => void (socket.writable ? socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n') : socket.destroy()));
  const address = await listen(server, { host: HOST, port }).catch((error: Error) => {
    throw new Error(error.message.replace('--listen address', '--port'));
  });
  ownPort = Number(address.split(':').at(-1));

  // What was opened before the taint must not outlive it.
  const timer = setInterval(() => {
    for (const { url: text, method, cut } of [...open.values()]) {
      const url = new URL(text);
      const { verdict, enforce } = judge(url);
      if (verdict.action !== 'block' || !enforce) continue;
      cut();
      decide(url, method, [], { cut: true });
    }
  }, RECHECK_MS);
  timer.unref();

  return {
    address,
    async close() {
      clearInterval(timer);
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      for (const { cut } of [...open.values()]) cut();
      server.closeAllConnections();
      await closed;
    },
  };
}
