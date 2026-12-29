import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createTaintWall } from '@domveil/core';

export interface CliOptions {
  readonly auditLog: string;
  readonly allowUnsafeTools: boolean;
  readonly sensitiveOrigins: readonly string[];
  readonly trustedOrigins: readonly string[];
  /** Path to a pinned `@playwright/mcp` cli.js; npx fetches the latest release when unset. */
  readonly server?: string;
  /** Arguments for `@playwright/mcp`. */
  readonly passthrough: readonly string[];
}

/** Handed to `init-page.ts`, which runs in the server process, as JSON in `CONFIG_VARIABLE`. */
export interface InitPageConfig {
  readonly auditLog: string;
  readonly session: string;
  readonly sensitiveOrigins: readonly string[];
  readonly trustedOrigins: readonly string[];
}

export const CONFIG_VARIABLE = 'DOMVEIL_CONFIG';

export const USAGE = `Usage: domveil [domveil options] [@playwright/mcp options]

  --domveil-audit-log=<path>            JSONL audit log (default: ~/.domveil/audit.jsonl)
  --domveil-sensitive-origins=<a;b>     origins that taint the session on any visit
  --domveil-trusted-origins=<a;b>       origins that may always receive data, e.g. your identity provider
  --domveil-server=<path>               run this @playwright/mcp cli.js instead of npx @playwright/mcp@latest
  --domveil-allow-unsafe-tools          expose browser_run_code_unsafe and browser_route, which bypass the firewall
  --version                             print the domveil version

All other options are passed to @playwright/mcp.`;

const NOT_STDIO = 'domveil only filters stdio';
const FOREIGN_BROWSER = 'pages already open in your browser are not protected';
const SHARED_BROWSER = 'other clients could drive the guarded browser';

/** Upstream options under which the firewall cannot see or stop traffic. */
const REFUSED: Readonly<Record<string, string>> = {
  '--port': NOT_STDIO,
  '--host': NOT_STDIO,
  '--extension': FOREIGN_BROWSER,
  '--cdp-endpoint': FOREIGN_BROWSER,
  '--endpoint': FOREIGN_BROWSER,
  '--bind': SHARED_BROWSER,
};
/** The same settings in an upstream `--config` file. */
const REFUSED_CONFIG: Readonly<Record<string, string>> = {
  'server.port': NOT_STDIO,
  'server.host': NOT_STDIO,
  extension: FOREIGN_BROWSER,
  'browser.cdpEndpoint': FOREIGN_BROWSER,
  'browser.remoteEndpoint': FOREIGN_BROWSER,
  'browser.bind': SHARED_BROWSER,
};
const UNSUPPORTED_BROWSER = /^(?:firefox|webkit)/i;

const isOn = (value: string | undefined): value is string => value !== undefined && !['', '0', 'false'].includes(value);

const originList = (value: string): string[] => value.split(/[;,]/).map((origin) => origin.trim()).filter(Boolean);

/** 0 counts: upstream takes it as "any free port". */
const isSet = (value: unknown): boolean => value !== undefined && value !== null && value !== false && value !== '';

function refuseBrowser(name: unknown): void {
  if (typeof name === 'string' && UNSUPPORTED_BROWSER.test(name)) {
    throw new Error(`${name} is not supported: redirects can only be stopped in Chromium`);
  }
}

/** Upstream reads the file again when it starts, so this catches mistakes, not a file swapped in between. */
function vetConfigFile(path: string): void {
  const text = readFileSync(path, 'utf8').replace(/^\uFEFF/, '');
  let config: unknown;
  try {
    // Upstream also reads INI files, whose keys are not checked here.
    if (path.endsWith('.ini')) throw new Error('INI file');
    config = JSON.parse(text);
  } catch (cause) {
    throw new Error(`${path} must be a JSON file, so that domveil can check it`, { cause });
  }
  const setting = (key: string): unknown =>
    key.split('.').reduce<unknown>((value, part) => (value as Record<string, unknown> | null | undefined)?.[part], config);
  for (const [key, reason] of Object.entries(REFUSED_CONFIG)) {
    if (isSet(setting(key))) throw new Error(`"${key}" in ${path} is not supported: ${reason}`);
  }
  refuseBrowser(setting('browser.browserName'));
}

export function parseOptions(args: readonly string[], env: NodeJS.ProcessEnv): CliOptions {
  const veil = new Map<string, string>();
  const passthrough: string[] = [];
  const upstream = new Map<string, string>();

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    const [flag = '', ...rest] = arg.split('=');
    const inline = rest.length > 0 ? rest.join('=') : undefined;
    if (!flag.startsWith('--domveil-')) {
      passthrough.push(arg);
      if (flag.startsWith('--')) upstream.set(flag, inline ?? args[index + 1] ?? '');
    } else if (flag === '--domveil-allow-unsafe-tools' && inline === undefined) {
      veil.set(flag, 'true');
    } else if (['--domveil-audit-log', '--domveil-sensitive-origins', '--domveil-trusted-origins', '--domveil-server'].includes(flag)) {
      const value = inline ?? args[(index += 1)];
      if (!value || (inline === undefined && value.startsWith('--'))) throw new Error(`${flag} needs a value`);
      veil.set(flag, value);
    } else {
      throw new Error(`unknown option: ${arg}`);
    }
  }

  for (const [flag, reason] of Object.entries(REFUSED)) {
    const variable = `PLAYWRIGHT_MCP_${flag.slice(2).replaceAll('-', '_').toUpperCase()}`;
    if (upstream.has(flag)) throw new Error(`${flag} is not supported: ${reason}`);
    if (isOn(env[variable])) throw new Error(`${variable} is not supported: ${reason}`);
  }
  refuseBrowser(upstream.get('--browser') ?? env['PLAYWRIGHT_MCP_BROWSER']);
  const configFile = upstream.get('--config') ?? env['PLAYWRIGHT_MCP_CONFIG'];
  if (configFile) vetConfigFile(configFile);

  const sensitiveOrigins = originList(veil.get('--domveil-sensitive-origins') ?? '');
  const trustedOrigins = originList(veil.get('--domveil-trusted-origins') ?? '');
  // Throws on an invalid origin now rather than on the first page.
  createTaintWall({ sensitiveOrigins, trustedOrigins });

  const server = veil.get('--domveil-server');
  return {
    auditLog: resolve(veil.get('--domveil-audit-log') ?? join(homedir(), '.domveil', 'audit.jsonl')),
    allowUnsafeTools: veil.has('--domveil-allow-unsafe-tools'),
    sensitiveOrigins,
    trustedOrigins,
    ...(server === undefined ? {} : { server: resolve(server) }),
    passthrough,
  };
}
