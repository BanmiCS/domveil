import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { DEFAULT_PINS } from './pins.js';
import { readTrust, trustPath } from './trust.js';
import { TAINT_VARIABLE, taintPath, type TaintFileOptions } from './taintFile.js';
import { compileOrigins, DEFAULT_POLICY, isLoopback, originOf, parseOtlpEndpoint, parsePolicy, parseWebhook, tightenPolicy, type Policy, type TaintWallOptions } from '@domveil/core';

/** `generic` is any stdio MCP server; only what crosses stdio can be guarded there. */
export type Preset = 'playwright' | 'chrome-devtools' | 'generic';

export interface CliOptions {
  readonly auditLog: string;
  readonly taint: TaintFileOptions;
  readonly allowUnsafeTools: boolean;
  readonly sensitiveOrigins: readonly string[];
  readonly trustedOrigins: readonly string[];
  readonly preset: Preset;
  /** The policy in force: command-line options and the policy file combined. */
  readonly policy: Policy;
  /** Egress needs the consent of each. An auto-detected file adds one instead of changing the user's own. */
  readonly walls: readonly TaintWallOptions[];
  readonly ownOrigins: readonly string[];
  /** Fields of an auto-detected file that would have weakened protection. */
  readonly ignoredFields: readonly string[];
  /** Where the policy came from, when there was a file. */
  readonly policyPath?: string;
  readonly userPolicy?: string;
  /** File that remembers the tools of each server; unset with `--domveil-no-pin`. */
  readonly pins?: string;
  /** Path to a pinned cli.js for the preset; npx fetches the latest release when unset. */
  readonly server?: string;
  /** Upstream command given after `--`. */
  readonly command?: readonly string[];
  /** Arguments for the upstream server. */
  readonly passthrough: readonly string[];
}

/** Handed to `init-page.ts`, which runs in the server process, as JSON in `CONFIG_VARIABLE`. */
export interface InitPageConfig {
  readonly auditLog: string;
  readonly taint: TaintFileOptions;
  readonly session: string;
  readonly walls: readonly TaintWallOptions[];
  readonly mode: Policy['mode'];
}

export const CONFIG_VARIABLE = 'DOMVEIL_CONFIG';

export const POLICY_FILE = 'domveil.policy.json';
export const POLICY_VARIABLE = 'DOMVEIL_POLICY_FILE';

/** The user's own policy. Unlike a file that is found in a repository, it may loosen things too. */
export const userPolicyPath = (env: NodeJS.ProcessEnv, cwd: string): string => resolve(cwd, env[POLICY_VARIABLE] || join(homedir(), '.domveil', 'policy.json'));

/** What every way of running domveil has in common. */
export interface Settings {
  readonly auditLog: string;
  /** Where other tools of the same agent learn that it may have been misled. */
  readonly taint: TaintFileOptions;
  readonly policy: Policy;
  readonly walls: readonly TaintWallOptions[];
  /** Origins that the user, and nobody else, vouches for. A file found in a repository cannot add to these. */
  readonly ownOrigins: readonly string[];
  readonly ignoredFields: readonly string[];
  readonly policyPath?: string;
  /** The user's own policy, if it is in force. */
  readonly userPolicy?: string;
}

export const USAGE = `Usage: domveil [domveil options] [@playwright/mcp options]
       domveil <command> [options]                     most commands explain themselves with --help

Protect & Audit
  protect [--apply | --undo latest]     wrap your MCP servers and install the hook; shows what it would do first
  scan [--config <path>] [--json]       look for unprotected MCP servers in your client configs
  scan --ci [--fail-on <high|medium>]   the same for CI and device management: exits 1 if there are any
  doctor [--json]                       check that all of it works, and how fast
  watch [--audit-log <path>] [--once]   follow the audit log in the terminal
  report [--log <path>] [--json]        summarize the audit log
  report --verify [--log <path>]        check its hash chain; exits 1 if it was changed
  bench-public [--out <path>]           run the public benchmark (in a checkout of the repository)

Proxies & Hooks
  [options]                             wrap @playwright/mcp; this is what runs without a command
  [options] -- <command> [args]         wrap any stdio MCP server
  http --upstream <url>                 protect a remote MCP server
  cdp --upstream <url>                  protect any DevTools client
  hook --client <claude|cursor>         PreToolUse/PostToolUse hook for coding agents
  egress [--port <port>]                network proxy that lets tainted programs reach trusted origins only
  egress --exec -- <command> [args]     run a command behind it

Manage State
  policy show | preset <name>           your own policy: default, strict, enterprise or sovereign-ksa
  init [--force]                        write a starter ${POLICY_FILE}
  trust list | add | remove             origins that may always receive data
  pins list | diff | approve | reset    review tools that changed
  taint status | clear                  whether a browser session has tainted your coding agents

Options
  --domveil-preset=<name>               playwright (default), chrome-devtools or generic
  --domveil-policy=<path>               JSON policy (default: ~/.domveil/policy.json, if there is one).
                                        ./${POLICY_FILE} is found by itself, but can then only
                                        tighten protection, not loosen it
  --domveil-webhook=<url>               also POST audit events here
  --domveil-otlp=<url>                  also send them as OpenTelemetry logs to this OTLP/HTTP collector
  --domveil-audit-log=<path>            JSONL audit log (default: ~/.domveil/audit.jsonl)
  --domveil-sensitive-origins=<a;b>     origins that taint the session on any visit
  --domveil-trusted-origins=<a;b>       origins that may always receive data, e.g. your identity provider
  --domveil-server=<path>               run this cli.js instead of fetching the preset's latest release with npx
  --domveil-pins=<path>                 where tools are pinned (default: ~/.domveil/tool-pins.json)
  --domveil-no-pin                      do not block tools that changed since they were first offered
  --domveil-taint-file=<path>           taint record for domveil hook (default: $${TAINT_VARIABLE} or
                                        ~/.domveil/taint-state.json)
  --domveil-allow-unsafe-tools          expose tools that run arbitrary code and bypass the firewall
  --version                             print the domveil version

These options override a policy file you name. All others are passed to the wrapped server.`;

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

const VALUE_FLAGS = new Set(
  ['audit-log', 'sensitive-origins', 'trusted-origins', 'server', 'preset', 'policy', 'webhook', 'otlp', 'pins', 'taint-file'].map((name) => `--domveil-${name}`),
);
const SWITCHES = new Set(['--domveil-allow-unsafe-tools', '--domveil-no-pin']);

const PACKAGES: Readonly<Record<Exclude<Preset, 'generic'>, string>> = {
  playwright: '@playwright/mcp',
  'chrome-devtools': 'chrome-devtools-mcp',
};

/** Recognises a known server in a command, so spelling it out does not silently drop the deeper protection. */
function detectPreset(command: readonly string[]): Preset {
  const names = (pattern: RegExp): boolean => command.some((word) => pattern.test(word.replaceAll('\\', '/')));
  if (names(/(?:^|\/)(?:@playwright\/mcp|playwright-mcp|mcp-server-playwright)(?:$|[@/.])/)) return 'playwright';
  if (names(/(?:^|\/)chrome-devtools-mcp(?:$|[@/.])/)) return 'chrome-devtools';
  return 'generic';
}

function parsePreset(value: string): Preset {
  if (value === 'playwright' || value === 'chrome-devtools' || value === 'generic') return value;
  throw new Error(`--domveil-preset must be playwright, chrome-devtools or generic, not "${value}"`);
}

const wallOptions = ({ sensitiveOrigins, trustedOrigins, blockedOrigins, allowedSecrets, canaries, extraSecrets, blockedActions, requireApprovalPatterns }: Policy): TaintWallOptions => ({
  sensitiveOrigins,
  trustedOrigins,
  blockedOrigins,
  allowedSecrets,
  canaries,
  extraSecrets,
  blockedActions,
  requireApprovalPatterns,
});

export function loadPolicy(path: string): Policy {
  const text = readFileSync(path, 'utf8').replace(/^\uFEFF/, '');
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    // The parser's message quotes the file, which may hold webhook credentials.
    throw new Error(`the policy ${path} is not valid JSON`);
  }
  try {
    return parsePolicy(value);
  } catch (error) {
    throw new Error(`${path}: ${(error as Error).message}`, { cause: error });
  }
}

/** Refuses settings under which the in-browser protection would not see the traffic. */
function vetPlaywright(args: readonly string[], env: NodeJS.ProcessEnv): void {
  const upstream = new Map<string, string>();
  args.forEach((arg, index) => {
    const [flag = '', ...rest] = arg.split('=');
    if (flag.startsWith('--')) upstream.set(flag, rest.length > 0 ? rest.join('=') : (args[index + 1] ?? ''));
  });
  for (const [flag, reason] of Object.entries(REFUSED)) {
    const variable = `PLAYWRIGHT_MCP_${flag.slice(2).replaceAll('-', '_').toUpperCase()}`;
    if (upstream.has(flag)) throw new Error(`${flag} is not supported: ${reason}`);
    if (isOn(env[variable])) throw new Error(`${variable} is not supported: ${reason}`);
  }
  refuseBrowser(upstream.get('--browser') ?? env['PLAYWRIGHT_MCP_BROWSER']);
  const configFile = upstream.get('--config') ?? env['PLAYWRIGHT_MCP_CONFIG'];
  if (configFile) vetConfigFile(configFile);
}

export function parseOptions(args: readonly string[], env: NodeJS.ProcessEnv, cwd = process.cwd()): CliOptions {
  const separator = args.indexOf('--');
  const command = separator === -1 ? undefined : args.slice(separator + 1);
  const own = separator === -1 ? args : args.slice(0, separator);
  const veil = new Map<string, string>();
  const passthrough: string[] = [];

  for (let index = 0; index < own.length; index += 1) {
    const arg = own[index]!;
    const [flag = '', ...rest] = arg.split('=');
    const inline = rest.length > 0 ? rest.join('=') : undefined;
    if (!flag.startsWith('--domveil-')) {
      passthrough.push(arg);
    } else if (SWITCHES.has(flag) && inline === undefined) {
      veil.set(flag, 'true');
    } else if (VALUE_FLAGS.has(flag)) {
      const value = inline ?? own[(index += 1)];
      if (!value || (inline === undefined && value.startsWith('--'))) throw new Error(`${flag} needs a value`);
      veil.set(flag, value);
    } else {
      throw new Error(`unknown option: ${arg}`);
    }
  }

  const server = veil.get('--domveil-server');
  if (command) {
    if (command.length === 0) throw new Error('"--" needs a command to run, e.g. domveil -- npx -y chrome-devtools-mcp@latest');
    if (server !== undefined) throw new Error('--domveil-server and a command after "--" both name the server; use one');
    if (passthrough.length > 0) throw new Error(`unknown option: ${passthrough[0]}; put options for the server after its command`);
  }
  const named = veil.get('--domveil-preset');
  const preset = named !== undefined ? parsePreset(named) : command ? detectPreset(command) : 'playwright';
  if (preset === 'generic' && !command) throw new Error('--domveil-preset=generic needs a command after "--"');
  if (preset === 'playwright') vetPlaywright(command ?? passthrough, env);

  const { policy, ...settings } = resolveSettings(veil, cwd, env);
  return {
    ...settings,
    policy,
    allowUnsafeTools: veil.has('--domveil-allow-unsafe-tools'),
    sensitiveOrigins: policy.sensitiveOrigins,
    trustedOrigins: policy.trustedOrigins,
    ...pinsPath(veil, cwd, policy),
    preset,
    ...(server === undefined ? {} : { server: resolve(cwd, server) }),
    ...(command === undefined ? {} : { command }),
    passthrough,
  };
}

/** Where to keep pins, unless they are turned off. */
export function pinsPath(veil: ReadonlyMap<string, string>, cwd: string, { requirePins }: Policy): { readonly pins?: string } {
  const path = veil.get('--domveil-pins');
  if (requirePins && veil.has('--domveil-no-pin')) throw new Error('--domveil-no-pin is not allowed: the policy says "requirePins"');
  if (!veil.has('--domveil-no-pin')) return { pins: path === undefined ? DEFAULT_PINS : resolve(cwd, path) };
  if (path !== undefined) throw new Error('--domveil-pins and --domveil-no-pin contradict each other; use one');
  return {};
}

function otlpFlag(value: string): string {
  try {
    return parseOtlpEndpoint(value);
  } catch {
    // The value is not quoted: it may hold a token.
    throw new Error('--domveil-otlp must be the http(s) address of an OTLP collector, such as http://127.0.0.1:4318, without credentials');
  }
}

/** With `localOnly`, throws for an address that is neither on this machine nor trusted. `what` names it, because it may hold a token. */
export function vetLocalOnly({ localOnly, trustedOrigins, blockedOrigins }: Policy, url: string | undefined, what: string): void {
  if (!localOnly || url === undefined) return;
  const origin = originOf(url)!;
  if ((isLoopback(url) || compileOrigins(trustedOrigins)(origin)) && !compileOrigins(blockedOrigins)(origin)) return;
  throw new Error(`the policy says "localOnly", but ${what} is ${origin}, which is neither on this machine nor in trustedOrigins`);
}

/** Combines the `--domveil-*` options with the policy file. */
export function resolveSettings(
  veil: ReadonlyMap<string, string>,
  cwd: string,
  env: NodeJS.ProcessEnv = process.env,
  /** Takes the problem with a file that nobody named, which then counts for nothing. Without this it throws. */
  onUnusable?: (problem: Error) => void,
): Settings {
  const explicit = veil.get('--domveil-policy');
  const policyPath = resolve(cwd, explicit ?? POLICY_FILE);
  const own = userPolicyPath(env, cwd);
  const usesOwn = explicit === undefined && existsSync(own);
  const file = explicit !== undefined ? loadPolicy(policyPath) : usesOwn ? loadPolicy(own) : DEFAULT_POLICY;

  const originFlag = (flag: string): string[] | undefined => {
    const value = veil.get(flag);
    if (value === undefined) return undefined;
    const patterns = originList(value);
    // Throws on an invalid origin now rather than on the first page.
    compileOrigins(patterns);
    return patterns;
  };
  const url = veil.get('--domveil-webhook');
  // Headers belong to the URL they were written for: they usually hold its token.
  const minSeverity = file.webhook?.minSeverity;
  const webhook = url === undefined ? file.webhook : parseWebhook({ url, ...(minSeverity === undefined ? {} : { minSeverity }) });
  const collector = veil.get('--domveil-otlp');
  const { otlpEndpoint: _endpoint, otlpHeaders: _headers, ...rest } = file;
  const chosen: Policy = {
    // The same goes for the headers of the collector.
    ...(collector === undefined ? file : { ...rest, otlpEndpoint: otlpFlag(collector) }),
    sensitiveOrigins: originFlag('--domveil-sensitive-origins') ?? file.sensitiveOrigins,
    trustedOrigins: [...new Set([...(originFlag('--domveil-trusted-origins') ?? file.trustedOrigins), ...readTrust(trustPath(env, cwd))])],
    ...(webhook === undefined ? {} : { webhook }),
  };
  // Nobody asked for this file by name: it may have come with a cloned repository.
  const discover = (): ReturnType<typeof tightenPolicy> | undefined => {
    if (explicit !== undefined || policyPath === own || !existsSync(policyPath)) return undefined;
    try {
      return tightenPolicy(chosen, loadPolicy(policyPath));
    } catch (error) {
      if (!onUnusable) throw error;
      onUnusable(error as Error);
      return undefined;
    }
  };
  const found = discover();
  const policy = found?.policy ?? chosen;
  vetLocalOnly(policy, policy.webhook?.url, 'the webhook');
  vetLocalOnly(policy, policy.otlpEndpoint, 'the OTLP collector');

  return {
    auditLog: resolve(cwd, veil.get('--domveil-audit-log') ?? join(homedir(), '.domveil', 'audit.jsonl')),
    taint: { path: taintPath(veil.get('--domveil-taint-file'), env, cwd), ttlMs: policy.taintTtlMinutes * 60_000 },
    policy,
    walls: found ? [chosen, policy].map(wallOptions) : [wallOptions(policy)],
    ownOrigins: [...chosen.trustedOrigins, ...chosen.sensitiveOrigins],
    ignoredFields: found?.ignored ?? [],
    ...(explicit !== undefined || found ? { policyPath } : {}),
    ...(usesOwn ? { userPolicy: own } : {}),
  };
}

/** The wrapped server as the user configured it, without what domveil adds. */
export function serverCommand({ command, preset, server, passthrough }: Pick<CliOptions, 'command' | 'preset' | 'server' | 'passthrough'>): readonly string[] {
  return (
    command ?? [
      ...(server ? [process.execPath, server] : ['npx', '-y', `${PACKAGES[preset as keyof typeof PACKAGES]}@latest`]),
      ...passthrough,
    ]
  );
}

/** The process to start. `scripts` are the files that `@playwright/mcp` loads to protect the browser. */
export function upstreamCommand(options: CliOptions, scripts: { readonly initScript: string; readonly initPage: string }): string[] {
  const { preset, policy } = options;
  const base = serverCommand(options);
  if (preset !== 'playwright') return [...base];
  return [
    ...base,
    // Audit mode leaves pages as they are.
    ...(policy.mode === 'enforce' ? [`--init-script=${scripts.initScript}`] : []),
    `--init-page=${scripts.initPage}`,
    // Last, so it wins: the proxy must be able to find snapshot files to scrub them.
    '--file-paths=absolute',
  ];
}
