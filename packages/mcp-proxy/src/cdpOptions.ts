import { parseListen, readFlags, SETTING_FLAGS, type Address } from './flags.js';
import { resolveSettings, type Settings } from './options.js';

export interface CdpOptions extends Settings, Address {
  /** Base URL of the browser's DevTools endpoint. */
  readonly upstream: URL;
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
  --domveil-webhook <url>               also POST audit events here
  --domveil-otlp <url>                  also send them as OpenTelemetry logs to this OTLP/HTTP collector
  --domveil-taint-file <path>           taint record for domveil hook (default: ~/.domveil/taint-state.json)`;

const VALUES = new Set(['--upstream', '--listen', ...SETTING_FLAGS]);
const DEFAULT_LISTEN = '127.0.0.1:9223';

function parseUpstream(value: string): URL {
  const url = URL.canParse(value) ? new URL(value) : null;
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.pathname !== '/' || url.search !== '') {
    throw new Error(`--upstream must be the address of Chrome's DevTools endpoint, such as http://127.0.0.1:9222, not "${value}"`);
  }
  return url;
}

export function parseCdpOptions(args: readonly string[], cwd = process.cwd()): CdpOptions {
  const given = readFlags(args, { values: VALUES, command: 'domveil cdp' });
  const upstream = given.get('--upstream');
  if (upstream === undefined) throw new Error("--upstream is missing: name Chrome's DevTools endpoint, such as http://127.0.0.1:9222");
  return {
    ...resolveSettings(given, cwd),
    upstream: parseUpstream(upstream),
    // Whoever controls the browser also reads its cookies.
    ...parseListen(given.get('--listen') ?? DEFAULT_LISTEN, DEFAULT_LISTEN, 'control the browser'),
  };
}
