import { isIP } from 'node:net';
import { resolveSettings, type Settings } from './options.js';

export interface CdpOptions extends Settings {
  /** Base URL of the browser's DevTools endpoint. */
  readonly upstream: URL;
  readonly host: string;
  /** 0 picks a free port. */
  readonly port: number;
}

export const CDP_USAGE = `Usage: domveil cdp --upstream <http://127.0.0.1:9222> [--listen 127.0.0.1:9223] [options]

Puts domveil between a running Chrome (started with --remote-debugging-port) and any DevTools client, such as
chrome-devtools-mcp --browser-url, Puppeteer, Playwright's connectOverCDP, Browser Use or Stagehand.
Point the client at the --listen address instead of Chrome's own port.

  --upstream <url>                      Chrome's DevTools endpoint
  --listen <host:port>                  where clients connect (default: 127.0.0.1:9223; loopback only)
  --domveil-policy <path>               JSON policy, as for the MCP proxy
  --domveil-audit-log <path>            JSONL audit log (default: ~/.domveil/audit.jsonl)
  --domveil-sensitive-origins <a;b>     origins that taint the session on any visit
  --domveil-trusted-origins <a;b>       origins that may always receive data
  --domveil-webhook <url>               also POST audit events here`;

const SETTINGS = new Set(['policy', 'audit-log', 'sensitive-origins', 'trusted-origins', 'webhook'].map((name) => `--domveil-${name}`));
const DEFAULT_LISTEN = '127.0.0.1:9223';

function parseUpstream(value: string): URL {
  const url = URL.canParse(value) ? new URL(value) : null;
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.pathname !== '/' || url.search !== '') {
    throw new Error(`--upstream must be the address of Chrome's DevTools endpoint, such as http://127.0.0.1:9222, not "${value}"`);
  }
  return url;
}

function parseListen(value: string): { readonly host: string; readonly port: number } {
  const [, bracketed, plain, digits] = /^(?:\[([\da-f:]+)\]|([^:[\]]+)):(\d{1,5})$/i.exec(value) ?? [];
  const host = bracketed ?? plain ?? '';
  const port = Number(digits);
  if (host === '' || port > 65535) throw new Error(`--listen must be host:port, such as ${DEFAULT_LISTEN}, not "${value}"`);
  const isLoopback = host === 'localhost' || host === '::1' || (isIP(host) === 4 && host.startsWith('127.'));
  // The protocol has no login: whoever can connect controls the browser and reads its cookies.
  if (!isLoopback) throw new Error(`--listen ${value} is not supported: anyone who can reach it would control the browser. Use a loopback address`);
  return { host, port };
}

export function parseCdpOptions(args: readonly string[], cwd = process.cwd()): CdpOptions {
  const given = new Map<string, string>();
  for (let index = 0; index < args.length; index += 1) {
    const [flag = '', ...rest] = args[index]!.split('=');
    if (flag !== '--upstream' && flag !== '--listen' && !SETTINGS.has(flag)) throw new Error(`unknown option: ${args[index]}; see domveil cdp --help`);
    const inline = rest.length > 0 ? rest.join('=') : undefined;
    const value = inline ?? args[(index += 1)];
    if (!value || (inline === undefined && value.startsWith('--'))) throw new Error(`${flag} needs a value`);
    given.set(flag, value);
  }
  const upstream = given.get('--upstream');
  if (upstream === undefined) throw new Error("--upstream is missing: name Chrome's DevTools endpoint, such as http://127.0.0.1:9222");
  return { ...resolveSettings(given, cwd), upstream: parseUpstream(upstream), ...parseListen(given.get('--listen') ?? DEFAULT_LISTEN) };
}
