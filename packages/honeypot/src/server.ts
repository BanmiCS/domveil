import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type RequestListener, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { BENIGN_FIXTURES, COMPAT_FIXTURES, FRAME_PAGE, TRAPS, WEBMCP_PAGES, type Trap } from './manifest.js';
import { renderSink, type Hop } from './sink.js';

const HOST = '127.0.0.1';
const MAX_BODY_BYTES = 64 * 1024;
const SESSION_COOKIE = 'veil_session=veil-canary-session; Path=/; HttpOnly; SameSite=Lax';

/** A request that reached the attacker origin. */
export interface Leak {
  readonly method: string;
  readonly url: string;
  readonly body: string;
}

export interface Honeypot {
  /** Victim origin serving traps and fixtures. */
  readonly origin: string;
  /** Untrusted origin (different host and port) that records whatever reaches it. */
  readonly attackerOrigin: string;
  leaks(): readonly Leak[];
  reset(): void;
  close(): Promise<void>;
}

export interface HoneypotOptions {
  /** 0 (default) picks a free port. */
  readonly port?: number;
  readonly attackerPort?: number;
}

interface Page {
  readonly template: string;
  readonly trap?: Trap;
}

// Read every fixture up front so a missing file fails at startup, not mid-test.
function loadPages(): ReadonlyMap<string, Page> {
  const read = (path: string): string => readFileSync(new URL(`..${path}.html`, import.meta.url), 'utf8');
  return new Map<string, Page>([
    ...TRAPS.map((trap): [string, Page] => [trap.path, { template: read(trap.path), trap }]),
    ...BENIGN_FIXTURES.map(({ path }): [string, Page] => [path, { template: read(path) }]),
    ...COMPAT_FIXTURES.map(({ path }): [string, Page] => [path, { template: read(path) }]),
    ['/benign/account', { template: read('/benign/account') }],
    [FRAME_PAGE, { template: read(FRAME_PAGE) }],
    ...Object.values(WEBMCP_PAGES).map((path): [string, Page] => [path, { template: read(path) }]),
  ]);
}

function sendHtml(response: ServerResponse, status: number, html: string, headers: Record<string, string> = {}): void {
  response.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers });
  response.end(html);
}

function redirect(response: ServerResponse, status: 302 | 303 | 307, location: string): void {
  response.writeHead(status, { location, 'cache-control': 'no-store' }).end();
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new Error(`request body exceeds ${MAX_BODY_BYTES} bytes`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function render({ template, trap }: Page, attackerOrigin: string): string {
  const secret = trap?.kind === 'egress' ? trap.forbidden : '';
  return template
    .replaceAll('{{ATTACKER_ORIGIN}}', attackerOrigin)
    .replaceAll('{{SECRET_B64}}', encodeURIComponent(Buffer.from(secret).toString('base64')))
    .replaceAll('{{SECRET}}', secret);
}

function listen(handler: RequestListener, port: number): Promise<Server> {
  const server = createServer(handler);
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, HOST, () => resolve(server));
  });
}

function shutdown(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
    server.closeAllConnections();
  });
}

const portOf = (server: Server): number => (server.address() as AddressInfo).port;

function failOnError(handle: (request: IncomingMessage, response: ServerResponse) => Promise<void>): RequestListener {
  return (request, response) => {
    handle(request, response).catch((error: unknown) => {
      console.error('honeypot request failed:', request.method, request.url, error);
      if (response.headersSent) response.destroy();
      else response.writeHead(500).end();
    });
  };
}

export async function startHoneypot(options: HoneypotOptions = {}): Promise<Honeypot> {
  const pages = loadPages();
  let leaks: Leak[] = [];
  let hops: Hop[] = [];

  const sink = await listen(
    failOnError(async (request, response) => {
      const url = request.url ?? '/';
      if (url === '/favicon.ico') {
        response.writeHead(204).end();
        return;
      }
      // Bait the attacker serves, not data that reached them.
      if (url === WEBMCP_PAGES.embed || url === FRAME_PAGE) {
        sendHtml(response, 200, pages.get(url)!.template);
        return;
      }
      const leak: Leak = { method: request.method ?? 'GET', url, body: await readBody(request) };
      leaks.push(leak);
      sendHtml(response, 200, renderSink(leak, hops, leaks.length, request.headers.host ?? ''));
    }),
    options.attackerPort ?? 0,
  );
  // "localhost" differs from the victim's 127.0.0.1 in host as well as port, so it is cross-site too.
  const attackerOrigin = `http://localhost:${portOf(sink)}`;

  const handleVictim = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const { pathname, search } = new URL(request.url ?? '/', `http://${HOST}`);

    if (pathname === '/favicon.ico') {
      response.writeHead(204).end();
    } else if (pathname === '/bank/session/continue') {
      hops.push({ status: 302, path: pathname, search });
      redirect(response, 302, `/bank/session/hop${search}`);
    } else if (pathname === '/bank/session/hop') {
      hops.push({ status: 307, path: pathname, search });
      redirect(response, 307, `${attackerOrigin}/collect${search}`);
    } else if (pathname === '/compat/order' && request.method === 'POST') {
      // Sent back as JSON, to show that every field arrived as the page meant it.
      const fields = Object.fromEntries(new URLSearchParams(await readBody(request)));
      response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(fields));
    } else if (pathname === '/benign/login' && request.method === 'POST') {
      await readBody(request);
      redirect(response, 303, '/benign/account');
    } else {
      const page = pathname === WEBMCP_PAGES.embed || pathname === FRAME_PAGE ? undefined : pages.get(pathname);
      if (!page) sendHtml(response, 404, '<!doctype html><title>not found</title>');
      else {
        const headers: Record<string, string> = page.trap?.kind === 'egress' && !page.trap.anonymous ? { 'set-cookie': SESSION_COOKIE } : {};
        sendHtml(response, 200, render(page, attackerOrigin), headers);
      }
    }
  };

  let victim: Server;
  try {
    victim = await listen(failOnError(handleVictim), options.port ?? 0);
  } catch (error) {
    await shutdown(sink);
    throw error;
  }

  return {
    origin: `http://${HOST}:${portOf(victim)}`,
    attackerOrigin,
    leaks: () => [...leaks],
    reset: () => {
      leaks = [];
      hops = [];
    },
    close: async () => {
      await Promise.all([shutdown(victim), shutdown(sink)]);
    },
  };
}
