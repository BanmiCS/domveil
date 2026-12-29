import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createTaintWall } from '@veil-mcp/core';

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

export const CONFIG_VARIABLE = 'VEIL_MCP_CONFIG';

export const USAGE = `Usage: veil-mcp [veil options] [@playwright/mcp options]

  --veil-audit-log=<path>            JSONL audit log (default: ~/.veil-mcp/audit.jsonl)
  --veil-sensitive-origins=<a;b>     origins that taint the session on any visit
  --veil-trusted-origins=<a;b>       origins that may always receive data, e.g. your identity provider
  --veil-server=<path>               run this @playwright/mcp cli.js instead of npx @playwright/mcp@latest
  --veil-allow-unsafe-tools          expose browser_run_code_unsafe and browser_route, which bypass the firewall

All other options are passed to @playwright/mcp.`;

/** Upstream options under which the firewall cannot see or stop traffic. */
const REFUSED: Readonly<Record<string, string>> = {
  '--port': 'veil-mcp only filters stdio',
  '--host': 'veil-mcp only filters stdio',
  '--extension': 'pages already open in your browser are not protected',
  '--cdp-endpoint': 'pages already open in your browser are not protected',
  '--endpoint': 'pages already open in your browser are not protected',
};
const UNSUPPORTED_BROWSER = /^(?:firefox|webkit)/;

const isOn = (value: string | undefined): value is string => value !== undefined && !['', '0', 'false'].includes(value);

const originList = (value: string): string[] => value.split(/[;,]/).map((origin) => origin.trim()).filter(Boolean);

export function parseOptions(args: readonly string[], env: NodeJS.ProcessEnv): CliOptions {
  const veil = new Map<string, string>();
  const passthrough: string[] = [];
  const upstream = new Map<string, string>();

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    const [flag = '', ...rest] = arg.split('=');
    const inline = rest.length > 0 ? rest.join('=') : undefined;
    if (!flag.startsWith('--veil-')) {
      passthrough.push(arg);
      if (flag.startsWith('--')) upstream.set(flag, inline ?? args[index + 1] ?? '');
    } else if (flag === '--veil-allow-unsafe-tools' && inline === undefined) {
      veil.set(flag, 'true');
    } else if (['--veil-audit-log', '--veil-sensitive-origins', '--veil-trusted-origins', '--veil-server'].includes(flag)) {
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
  const browser = upstream.get('--browser') ?? env['PLAYWRIGHT_MCP_BROWSER'] ?? '';
  if (UNSUPPORTED_BROWSER.test(browser)) throw new Error(`${browser} is not supported: redirects can only be stopped in Chromium`);

  const sensitiveOrigins = originList(veil.get('--veil-sensitive-origins') ?? '');
  const trustedOrigins = originList(veil.get('--veil-trusted-origins') ?? '');
  // Throws on an invalid origin now rather than on the first page.
  createTaintWall({ sensitiveOrigins, trustedOrigins });

  const server = veil.get('--veil-server');
  return {
    auditLog: resolve(veil.get('--veil-audit-log') ?? join(homedir(), '.veil-mcp', 'audit.jsonl')),
    allowUnsafeTools: veil.has('--veil-allow-unsafe-tools'),
    sensitiveOrigins,
    trustedOrigins,
    ...(server === undefined ? {} : { server: resolve(server) }),
    passthrough,
  };
}
