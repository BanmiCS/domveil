import { parseListen, readFlags, SETTING_FLAGS, type Address } from './flags.js';
import { pinsPath, resolveSettings, vetLocalOnly, type Settings } from './options.js';

export interface HttpOptions extends Settings, Address {
  /** The remote MCP endpoint. Its path and query may hold a token, so only the origin is ever shown. */
  readonly upstream: URL;
  readonly pins?: string;
}

export const HTTP_USAGE = `Usage: domveil http --upstream <https://example.com/mcp> [--listen 127.0.0.1:8787] [options]

Puts domveil between an MCP client and a remote server that speaks Streamable HTTP or the older HTTP+SSE transport.
Point the client at http://127.0.0.1:8787/mcp and leave its headers as they are: they are passed on and never logged.

  --upstream <url>                      address of the remote MCP server
  --listen <host:port>                  where clients connect (default: 127.0.0.1:8787; loopback only)
  --domveil-policy <path>               JSON policy, as for the stdio proxy
  --domveil-audit-log <path>            JSONL audit log (default: ~/.domveil/audit.jsonl)
  --domveil-pins <path>                 where tools are pinned (default: ~/.domveil/tool-pins.json)
  --domveil-no-pin                      do not block tools that changed since they were first offered
  --domveil-sensitive-origins <a;b>     origins that taint the session when a tool opens them
  --domveil-trusted-origins <a;b>       origins that may always receive data
  --domveil-webhook <url>               also POST audit events here
  --domveil-otlp <url>                  also send them as OpenTelemetry logs to this OTLP/HTTP collector
  --domveil-taint-file <path>           taint record for domveil hook (default: ~/.domveil/taint-state.json)

Clients that sign in with OAuth cannot do so through a proxy. Give them a token in a header instead.`;

const VALUES = new Set(['--upstream', '--listen', '--domveil-pins', ...SETTING_FLAGS]);
const SWITCHES = new Set(['--domveil-no-pin']);
export const DEFAULT_HTTP_LISTEN = '127.0.0.1:8787';

function parseUpstream(value: string): URL {
  const url = URL.canParse(value) ? new URL(value) : null;
  // The value is not quoted: it may hold a token.
  if (!url || !['http:', 'https:'].includes(url.protocol)) throw new Error('--upstream must be the http(s) address of an MCP server, such as https://example.com/mcp');
  if (url.username || url.password) throw new Error('--upstream must not contain a user name or password; send them in an Authorization header');
  url.hash = '';
  return url;
}

export function parseHttpOptions(args: readonly string[], cwd = process.cwd()): HttpOptions {
  const given = readFlags(args, { values: VALUES, switches: SWITCHES, command: 'domveil http' });
  const upstream = given.get('--upstream');
  if (upstream === undefined) throw new Error('--upstream is missing: name the remote MCP server, such as https://example.com/mcp');
  const settings = resolveSettings(given, cwd);
  const url = parseUpstream(upstream);
  vetLocalOnly(settings.policy, url.href, 'the upstream server');
  return {
    ...settings,
    ...pinsPath(given, cwd, settings.policy),
    upstream: url,
    ...parseListen(given.get('--listen') ?? DEFAULT_HTTP_LISTEN, DEFAULT_HTTP_LISTEN, 'be able to use the remote server'),
  };
}
