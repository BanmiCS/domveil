// Stands in for a remote MCP server. Every message goes through the same filter as on stdio, whichever way it travels:
// as a JSON reply, as an event of a stream, or over the older transport with its separate address for posting.
import { randomUUID } from 'node:crypto';
import { createServer, request as requestHttp, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders, type ServerResponse } from 'node:http';
import { request as requestHttps } from 'node:https';
import type { TaintWall } from '@domveil/core';
import type { Audit } from './audit.js';
import { createFilter, type Filter } from './filter.js';
import type { HttpOptions } from './httpOptions.js';
import { listen, refusal } from './localServer.js';
import type { Pins } from './pins.js';
import { sanitizeText } from './sanitize.js';
import { createSseParser, formatSse, type SseEvent } from './sse.js';
import type { UrlGuard } from './urlGuard.js';

export interface HttpProxy {
  /** Where clients connect, with the port that was really taken. */
  readonly address: string;
  close(): Promise<void>;
}

export interface HttpGuards {
  readonly audit: Audit;
  readonly egress: { readonly guard: UrlGuard; readonly wall: TaintWall };
  readonly pins?: Pins;
}

type Json = Record<string, unknown>;

const MAX_REQUEST_BYTES = 16 * 1024 * 1024;
const MAX_REPLY_BYTES = 64 * 1024 * 1024;
/** Error pages end up in front of the model too. */
const MAX_ERROR_CHARS = 4096;
/** Headers about one connection, and those Node writes itself. */
const HOP_BY_HOP = new Set([
  ...['connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'],
  ...['host', 'content-length', 'content-encoding', 'accept-encoding', 'expect'],
]);
/** Reserved by the specification for headers that contradict the body. */
const HEADER_MISMATCH = -32020;
const INVALID_REQUEST = -32600;
const UPSTREAM_FAILED = -32001;

/** An answer for the client that is not the server's. */
class Failure extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code = UPSTREAM_FAILED,
  ) {
    super(message);
  }
}

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

async function readBody(stream: IncomingMessage, limit: number, tooLarge: () => Failure): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > limit) throw tooLarge();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function passHeaders(headers: IncomingHttpHeaders): OutgoingHttpHeaders {
  const named = (headers.connection ?? '').toLowerCase().split(',').map((name) => name.trim());
  return Object.fromEntries(Object.entries(headers).filter(([name, value]) => value !== undefined && !HOP_BY_HOP.has(name) && !named.includes(name)));
}

const headerText = (value: string | string[] | undefined): string | undefined => (Array.isArray(value) ? value.join(', ') : value);

/** Names that do not fit into a header travel as `=?base64?...?=`. */
function decodeHeader(value: string): string {
  const encoded = /^=\?base64\?(.*)\?=$/s.exec(value)?.[1];
  return encoded === undefined ? value : Buffer.from(encoded, 'base64').toString('utf8');
}

/** The body is what gets judged. A server that acts on the headers instead must not see anything else in them. */
function vetMirrors(headers: IncomingHttpHeaders, message: Json): void {
  const params = isObject(message['params']) ? message['params'] : {};
  const mirrors = [
    ['mcp-method', message['method']],
    ['mcp-name', params['name'] ?? params['uri']],
  ] as const;
  for (const [name, expected] of mirrors) {
    const value = headerText(headers[name]);
    if (value !== undefined && decodeHeader(value) !== expected) throw new Failure(400, `the ${name} header does not match the body`, HEADER_MISMATCH);
  }
}

const mediaType = ({ headers }: IncomingMessage): string => (headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();

/** What a server says about a failure is for people, but models get to read it. */
function cleanError(text: string): string {
  const cut = text.length > MAX_ERROR_CHARS ? `${text.slice(0, MAX_ERROR_CHARS)}…` : text;
  return sanitizeText(cut).text;
}

export async function startHttpProxy(options: HttpOptions, { audit, egress, pins }: HttpGuards): Promise<HttpProxy> {
  const { upstream, policy } = options;
  const send = upstream.protocol === 'https:' ? requestHttps : requestHttp;
  const endpoints = new Set(['/', '/mcp', '/sse', upstream.pathname]);
  /** Addresses for posting that servers of the older transport hand out, by the path clients see. */
  const inboxes = new Map<string, Inbox>();

  const filterFor = (toClient: (line: string) => void, toServer: (line: string) => void): Filter =>
    createFilter({ audit, policy, egress, ...(pins ? { pins } : {}), receiver: upstream.origin, toClient, toServer });

  /** Resolves with the head of the reply. Redirects are not followed: they would take the caller's token along. */
  async function ask(url: URL, method: string, headers: OutgoingHttpHeaders, signal: AbortSignal, body?: string): Promise<IncomingMessage> {
    const reply = await new Promise<IncomingMessage>((resolve, reject) => {
      const outgoing = send(url, {
        method,
        signal,
        headers: { ...headers, 'accept-encoding': 'identity', ...(body === undefined ? {} : { 'content-length': Buffer.byteLength(body) }) },
      });
      outgoing.once('response', resolve);
      outgoing.on('error', (error: NodeJS.ErrnoException) => reject(new Failure(502, `cannot reach ${upstream.origin} (${error.code ?? error.name})`)));
      outgoing.end(body);
    });
    const { statusCode = 502, headers: replied } = reply;
    const reject = (message: string): never => {
      reply.destroy();
      throw new Failure(502, message);
    };
    if (statusCode >= 300 && statusCode < 400) reject(`${upstream.origin} answered with a redirect. Pass the final address to --upstream`);
    if (!['', 'identity'].includes(replied['content-encoding'] ?? '')) reject(`${upstream.origin} sent a compressed reply although it was asked not to`);
    return reply;
  }

  const readReply = (reply: IncomingMessage): Promise<string> =>
    readBody(reply, MAX_REPLY_BYTES, () => new Failure(502, `${upstream.origin} sent more than ${MAX_REPLY_BYTES} bytes`));

  /** Hands over every event, at the pace of `response` if there is one. */
  async function readEvents(reply: IncomingMessage, onEvent: (event: SseEvent) => void, response?: ServerResponse): Promise<void> {
    let failure: unknown;
    const feed = createSseParser((event) => {
      if (failure === undefined) onEvent(event);
    }, MAX_REPLY_BYTES);
    try {
      for await (const chunk of reply as AsyncIterable<Buffer>) {
        feed(chunk);
        if (response?.writableNeedDrain && !response.destroyed) {
          await new Promise<void>((resolve) => {
            const go = (): void => {
              response.off('drain', go);
              response.off('close', go);
              resolve();
            };
            response.on('drain', go);
            response.on('close', go);
          });
        }
      }
    } catch (error) {
      failure = error;
      reply.destroy();
      throw error;
    }
  }

  // --- One request and its reply ---

  /** What the filter lets through of one or several messages, as JSON texts. */
  function filterAll(filter: Filter, out: { lines: string[] }, value: unknown): string[] {
    out.lines = [];
    // A server may still answer with a batch, although none is ever sent to it.
    for (const message of Array.isArray(value) ? value : [value]) filter.fromServer(JSON.stringify(message ?? null));
    return out.lines;
  }

  async function relay(reply: IncomingMessage, response: ServerResponse, filter: Filter, out: { lines: string[] }, expectsResult: boolean, onEndpoint?: (path: string) => string): Promise<void> {
    const status = reply.statusCode ?? 502;
    const isSuccess = status >= 200 && status < 300;
    const headers = passHeaders(reply.headers);
    const type = mediaType(reply);

    if (type === 'text/event-stream' && isSuccess) {
      response.writeHead(status, { ...headers, 'cache-control': 'no-store' });
      response.flushHeaders();
      await readEvents(
        reply,
        ({ event, data, ...position }) => {
          if (event === 'endpoint' && onEndpoint) return void response.write(formatSse({ event, data: onEndpoint(data) }));
          // Clients act on messages only. Anything else serves to keep the connection open.
          if (event !== 'message') return void response.write(':\n\n');
          if (data === '') return void response.write(formatSse({ event, data, ...position }));
          const lines = filterAll(filter, out, parse(data));
          if (lines.length === 0 && Object.keys(position).length > 0) response.write(formatSse({ event, data: '', ...position }));
          lines.forEach((line, index) => response.write(formatSse({ event, data: line, ...(index === lines.length - 1 ? position : {}) })));
        },
        response,
      );
      response.end();
      return;
    }

    const text = await readReply(reply);
    const answer = (body: string, contentType: string): void => {
      response.writeHead(status, { ...headers, ...(body === '' ? {} : { 'content-type': contentType }) }).end(body);
    };
    if (text === '') return answer('', '');
    const value = /^application\/(?:[\w.-]+\+)?json$/.test(type) ? parse(text) : undefined;
    const isRpc = Array.isArray(value) ? value.every((item) => isObject(item) && item['jsonrpc'] === '2.0') : isObject(value) && value['jsonrpc'] === '2.0';
    if (isRpc) {
      const lines = filterAll(filter, out, value);
      if (lines.length > 0) return answer(Array.isArray(value) ? `[${lines.join(',')}]` : lines[0]!, 'application/json');
    }
    if (isRpc || (isSuccess && expectsResult)) {
      audit('invalid-server-message');
      throw new Failure(502, `${upstream.origin} sent something that is not an MCP message`);
    }
    // For example `{"error":"invalid_token"}`, which clients look at, or the "Accepted" of older servers.
    const clean = cleanError(text);
    answer(clean, clean === text && value !== undefined ? 'application/json' : 'text/plain; charset=utf-8');
  }

  /** The headers for a listing that domveil asks for itself, on behalf of whoever sent these. */
  function listingHeaders(headers: OutgoingHttpHeaders): OutgoingHttpHeaders {
    const own = Object.fromEntries(Object.entries(headers).filter(([name]) => name !== 'mcp-name' && !name.startsWith('mcp-param-')));
    return { ...own, ...('mcp-method' in own ? { 'mcp-method': 'tools/list' } : {}) };
  }

  /** Newer servers want to know the protocol version from every request. */
  function withMeta(line: string, original: Json): string {
    const own = JSON.parse(line) as Json;
    const meta = isObject(original['params']) ? original['params']['_meta'] : undefined;
    if (!isObject(meta)) return line;
    const { progressToken: _, ...rest } = meta;
    return JSON.stringify({ ...own, params: { ...(own['params'] as Json | undefined), _meta: rest } });
  }

  /** Sends a request of domveil's own and gives the filter its answer. */
  async function askForSelf(line: string, original: Json, headers: OutgoingHttpHeaders, filter: Filter, signal: AbortSignal): Promise<void> {
    const { id } = JSON.parse(line) as Json;
    let answer: unknown;
    const look = (value: unknown): void => {
      answer ??= (Array.isArray(value) ? value : [value]).find((message) => isObject(message) && message['id'] === id);
    };
    const reply = await ask(upstream, 'POST', listingHeaders(headers), signal, withMeta(line, original));
    if (mediaType(reply) === 'text/event-stream') await readEvents(reply, ({ data }) => look(parse(data)));
    else look(parse(await readReply(reply)));
    filter.fromServer(JSON.stringify(answer ?? { jsonrpc: '2.0', id, error: { code: UPSTREAM_FAILED, message: 'no answer' } }));
  }

  async function post(message: Json, request: IncomingMessage, response: ServerResponse, signal: AbortSignal): Promise<void> {
    const headers = passHeaders(request.headers);
    const out: { lines: string[] } = { lines: [] };
    const work: Promise<void>[] = [];
    const filter = filterFor(
      (line) => out.lines.push(line),
      (line) => {
        const { id } = JSON.parse(line) as Json;
        // Ids of domveil's own requests are random, so the client cannot have picked one.
        const isOwn = id !== undefined && id !== message['id'];
        work.push(isOwn ? askForSelf(line, message, headers, filter, signal) : ask(upstream, 'POST', headers, signal, line).then((reply) => relay(reply, response, filter, out, id !== undefined && 'method' in message)));
      },
    );
    filter.fromClient(JSON.stringify(message));
    // Handling one answer may lead to the next request.
    for (let index = 0; index < work.length; index += 1) await work[index];
    if (response.headersSent) return;
    const [refused] = out.lines;
    if (refused === undefined) throw new Failure(502, `${upstream.origin} did not answer`);
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(refused);
  }

  // --- The older transport: replies arrive on a stream that was opened before ---

  interface Inbox {
    receive(message: Json, headers: OutgoingHttpHeaders): void;
  }

  async function openStream(request: IncomingMessage, response: ServerResponse, signal: AbortSignal): Promise<void> {
    const out: { lines: string[] } = { lines: [] };
    let target: URL | undefined;
    let headers = passHeaders(request.headers);
    /** While the filter works on something the server sent, `relay` writes what comes out. */
    let relaying = false;
    let path: string | undefined;
    let latest: Json = {};

    const write = (line: string): void => {
      if (relaying) out.lines.push(line);
      else if (!response.destroyed) response.write(formatSse({ event: 'message', data: line }));
    };
    const deliver = async (line: string): Promise<void> => {
      const { id, method } = JSON.parse(line) as Json;
      try {
        const isOwn = id !== undefined && id !== latest['id'] && method === 'tools/list';
        const reply = await ask(target!, 'POST', isOwn ? listingHeaders(headers) : headers, signal, isOwn ? withMeta(line, latest) : line);
        reply.resume();
        if ((reply.statusCode ?? 502) >= 400) throw new Failure(502, `${upstream.origin} answered with status ${reply.statusCode}`);
      } catch (error) {
        if (signal.aborted) return;
        const answer = JSON.stringify({ jsonrpc: '2.0', id, error: { code: UPSTREAM_FAILED, message: `domveil: ${(error as Error).message}` } });
        if (id !== undefined && method !== undefined) inner.fromServer(answer);
      }
    };
    // Without a filter that works nothing may pass any more.
    const inner = filterFor(write, (line) => void deliver(line).catch(() => response.destroy()));
    const relayed: Filter = {
      fromClient: inner.fromClient,
      fromServer(line) {
        relaying = true;
        try {
          inner.fromServer(line);
        } finally {
          relaying = false;
        }
      },
    };

    const reply = await ask(upstream, 'GET', headers, signal);
    try {
      await relay(reply, response, relayed, out, true, (data) => {
        const address = URL.canParse(data, upstream) ? new URL(data, upstream) : null;
        // Whatever is posted there comes with the caller's token.
        if (address?.origin !== upstream.origin) throw new Failure(502, `${upstream.origin} wants messages sent to another origin`);
        target = address;
        if (path !== undefined) inboxes.delete(path);
        path = `/domveil/${randomUUID()}`;
        inboxes.set(path, {
          receive(message, sent) {
            headers = sent;
            latest = message;
            inner.fromClient(JSON.stringify(message));
          },
        });
        return path;
      });
    } finally {
      if (path !== undefined) inboxes.delete(path);
    }
  }

  // --- Requests from clients ---

  async function readMessage(request: IncomingMessage): Promise<Json> {
    if (!['', 'identity'].includes(request.headers['content-encoding'] ?? '')) throw new Failure(415, 'compressed requests are not supported', INVALID_REQUEST);
    const text = await readBody(request, MAX_REQUEST_BYTES, () => new Failure(413, `the request has more than ${MAX_REQUEST_BYTES} bytes`, INVALID_REQUEST));
    const message = parse(text);
    if (!isObject(message)) {
      // Also covers batches, which could smuggle a blocked call.
      audit('invalid-client-message');
      throw new Failure(400, 'expected one JSON-RPC message', INVALID_REQUEST);
    }
    vetMirrors(request.headers, message);
    return message;
  }

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const refused = refusal(request);
    if (refused) throw new Failure(403, refused, INVALID_REQUEST);
    const { pathname, search } = new URL(request.url ?? '/', 'http://localhost');
    const { method = 'GET' } = request;
    const inbox = inboxes.get(pathname);
    if (!inbox && !endpoints.has(pathname)) throw new Failure(404, 'unknown path; connect to /mcp', INVALID_REQUEST);
    if (search !== '') throw new Failure(400, 'a query belongs into --upstream, not into the address of the proxy', INVALID_REQUEST);

    // Writing to a client that has hung up fails, and "close" follows.
    response.on('error', () => {});
    const abort = new AbortController();
    response.once('close', () => abort.abort());

    if (method === 'POST') {
      const message = await readMessage(request);
      if (!inbox) return post(message, request, response, abort.signal);
      response.writeHead(202).end();
      return inbox.receive(message, passHeaders(request.headers));
    }
    if (inbox || !['GET', 'DELETE'].includes(method)) {
      response.setHeader('allow', inbox ? 'POST' : 'GET, POST, DELETE');
      throw new Failure(405, `${method} is not supported here`, INVALID_REQUEST);
    }
    if (method === 'GET') return openStream(request, response, abort.signal);
    const out: { lines: string[] } = { lines: [] };
    const filter = filterFor((line) => out.lines.push(line), () => {});
    return relay(await ask(upstream, 'DELETE', passHeaders(request.headers), abort.signal), response, filter, out, false);
  }

  const server = createServer((request, response) => {
    handle(request, response).catch((error: unknown) => {
      if (response.destroyed) return;
      // A stream that has begun can only be cut off.
      if (response.headersSent) return void response.destroy();
      const { status, code } = error instanceof Failure ? error : { status: 502, code: UPSTREAM_FAILED };
      const message = `domveil: ${(error as Error).message}`;
      response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code, message } }));
    });
  });

  const address = await listen(server, options);
  return {
    address,
    async close() {
      const stopped = new Promise((resolve) => server.close(resolve));
      server.closeAllConnections();
      await stopped;
    },
  };
}
