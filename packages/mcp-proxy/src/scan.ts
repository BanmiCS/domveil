// Reads the MCP settings of the clients on this machine and says which servers run without protection. It never
// writes, and never looks at "env" or "headers", which is where people keep their tokens.
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { redactSecrets } from '@domveil/core';
import { DEFAULT_HTTP_LISTEN } from './httpOptions.js';
import { parseOptions, serverCommand, type CliOptions } from './options.js';
import { readPins } from './pins.js';
import { commandId, programOf } from './serverId.js';
import { formatTable, printable } from './table.js';

export const SCAN_USAGE = `Usage: domveil scan [--config <path>] [--json]
       domveil scan --ci [--fail-on <high|medium>] [--config <path>] [--json]

Lists the MCP servers in the settings of Claude Desktop, Claude Code, Cursor and Windsurf, and flags those that run
without protection. Nothing is changed, and the values of "env" and "headers" are never read out.

  --config <path>                       look at this file instead; can be given more than once
  --json                                print the result as JSON
  --ci                                  exit 1 if a server is at risk, 0 if none is, and 2 if that cannot be told
                                        because a file is unreadable, or one named with --config is missing
  --fail-on <high|medium>               risk that counts with --ci (default: "scanFailOn" of your policy, else
                                        high). High: a browser or shell without domveil, or unsafe tools allowed.
                                        Medium: also remote servers and file systems without domveil, and browsers
                                        without their sandbox`;

export interface ScanOptions {
  /** Unset for the usual places. */
  readonly configs?: readonly string[];
  readonly json: boolean;
  /** Set with --ci: the lowest risk that fails. */
  readonly failOn?: FailOn;
}

export type FailOn = 'high' | 'medium';

export type RiskFlag =
  | 'unwrapped-browser'
  | 'unwrapped-shell'
  | 'unwrapped-filesystem'
  | 'remote-without-proxy'
  | 'unsafe-tools'
  | 'no-sandbox'
  /** Nothing remembers what the tools of this server looked like. */
  | 'unpinned-tools';

type Kind = 'browser' | 'shell' | 'filesystem' | 'other';

export interface ScannedServer {
  readonly client: string;
  readonly config: string;
  /** For settings of Claude Code that belong to one directory. */
  readonly project?: string;
  readonly name: string;
  readonly transport: 'stdio' | 'http' | 'sse';
  /** Program or host. Arguments and paths may hold secrets, so they are left out. */
  readonly runs: string;
  readonly kind: Kind;
  readonly highRisk: boolean;
  /** Null for an address on this machine, which may or may not be `domveil http`. */
  readonly wrapped: boolean | null;
  readonly risk: 'high' | 'medium' | 'low' | 'none';
  readonly flags: readonly RiskFlag[];
}

export interface Suggestion {
  readonly client: string;
  readonly config: string;
  readonly name: string;
  /** To run first, for a remote server. */
  readonly run?: string;
  /** What to put into the client's settings. */
  readonly entry: Readonly<Record<string, unknown>>;
  /** Some argument looked like a secret and was replaced. */
  readonly hidden: boolean;
  /** Why domveil would not start with these arguments. */
  readonly problem?: string;
}

export interface ScanResult {
  readonly servers: readonly ScannedServer[];
  readonly files: readonly { readonly path: string; readonly status: 'read' | 'missing' | 'unreadable'; readonly problem?: string }[];
  readonly suggestion?: Suggestion;
}

type Json = Readonly<Record<string, unknown>>;

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);

/** `defaultFailOn` asks the policy, and only if that matters. */
export function parseScanArgs(args: readonly string[], defaultFailOn: () => FailOn = () => 'high'): ScanOptions {
  const configs: string[] = [];
  let json = false;
  let ci = false;
  let failOn: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (arg === '--json') json = true;
    else if (arg === '--ci') ci = true;
    else if (arg === '--fail-on' || arg.startsWith('--fail-on=')) failOn = arg === '--fail-on' ? (args[(index += 1)] ?? '') : arg.slice('--fail-on='.length);
    else if (arg === '--config' || arg.startsWith('--config=')) {
      const value = arg === '--config' ? args[(index += 1)] : arg.slice('--config='.length);
      if (!value || value.startsWith('--')) throw new Error('--config needs a path');
      configs.push(resolve(value));
    } else throw new Error(`unknown option: ${arg}; see domveil scan --help`);
  }
  if (failOn !== undefined && !ci) throw new Error('--fail-on only means something together with --ci');
  if (failOn !== undefined && failOn !== 'high' && failOn !== 'medium') throw new Error(`--fail-on must be high or medium, not "${failOn}"`);
  return { json, ...(configs.length > 0 ? { configs } : {}), ...(ci ? { failOn: failOn ?? defaultFailOn() } : {}) };
}

// --- Settings files ---

export interface ConfigFile {
  readonly client: string;
  readonly path: string;
  /** Belongs to a directory, and often to everyone who works on what is in it. */
  readonly isProject?: true;
}

/** Where the clients keep their settings on macOS and Linux. */
export function clientConfigs(home = homedir(), cwd = process.cwd()): readonly ConfigFile[] {
  const files: readonly ConfigFile[] = [
    { client: 'Claude Desktop', path: join(home, 'Library/Application Support/Claude/claude_desktop_config.json') },
    { client: 'Claude Desktop', path: join(home, '.config/Claude/claude_desktop_config.json') },
    { client: 'Claude Code', path: join(home, '.claude.json') },
    { client: 'Claude Code', path: join(cwd, '.mcp.json'), isProject: true },
    { client: 'Cursor', path: join(home, '.cursor/mcp.json') },
    { client: 'Cursor', path: join(cwd, '.cursor/mcp.json'), isProject: true },
    { client: 'Windsurf', path: join(home, '.codeium/windsurf/mcp_config.json') },
    { client: 'Windsurf', path: join(home, '.codeium/mcp_config.json') },
  ];
  // From the home directory, both places for Cursor are the same.
  return files.filter(({ path }, index) => files.findIndex((file) => file.path === path) === index);
}

/** The parts of an entry that matter here. Nothing else is taken out of the file. */
interface Entry {
  readonly file: ConfigFile;
  readonly project?: string;
  readonly name: string;
  readonly command?: readonly string[];
  readonly url?: string;
  /** Clients disagree on what to call it. */
  readonly urlKey?: 'url' | 'serverUrl';
  readonly type?: string;
}

function entriesOf(file: ConfigFile, servers: unknown, project?: string): Entry[] {
  if (!isObject(servers)) return [];
  return Object.entries(servers).flatMap(([name, value]): Entry[] => {
    if (!isObject(value)) return [];
    const { command, args, url, serverUrl, type } = value;
    const base = { file, name, ...(project === undefined ? {} : { project }), ...(typeof type === 'string' ? { type } : {}) };
    if (typeof command === 'string') return [{ ...base, command: [command, ...(Array.isArray(args) ? args.map(String) : [])] }];
    const address = url ?? serverUrl;
    return typeof address === 'string' ? [{ ...base, url: address, urlKey: url === undefined ? 'serverUrl' : 'url' }] : [];
  });
}

function readEntries(file: ConfigFile): Entry[] {
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(file.path, 'utf8').replace(/^\uFEFF/, ''));
  } catch (error) {
    // The parser's message quotes the file.
    throw error instanceof SyntaxError ? new Error('not valid JSON') : new Error((error as NodeJS.ErrnoException).code ?? 'cannot be read');
  }
  if (!isObject(value)) return [];
  const projects = isObject(value['projects']) ? Object.entries(value['projects']) : [];
  return [
    // VS Code and its relatives call the list "servers".
    ...entriesOf(file, value['mcpServers'] ?? value['servers']),
    ...projects.flatMap(([project, settings]) => (isObject(settings) ? entriesOf(file, settings['mcpServers'], project) : [])),
  ];
}

// --- Judging one server ---

const KINDS: readonly (readonly [Kind, RegExp])[] = [
  ['browser', /playwright|puppeteer|chrome|browser|selenium|webdriver|stagehand|devtools/i],
  ['shell', /shell|terminal|desktop-commander|(?:^|[^a-z])(?:bash|zsh|sh|exec|cmd|commands?|ssh)(?:$|[^a-z])/i],
  ['filesystem', /file-?system|(?:^|[^a-z])(?:files?|fs)(?:$|[^a-z])/i],
];
const WEIGHTS: Readonly<Record<RiskFlag, number>> = {
  'unwrapped-browser': 8,
  'unwrapped-shell': 7,
  'unsafe-tools': 6,
  'remote-without-proxy': 4,
  'unwrapped-filesystem': 4,
  'no-sandbox': 3,
  'unpinned-tools': 1,
};
const OWN_SCRIPT = /(?:^|\/)(?:domveil|mcp-proxy)\/dist\/cli\.js$/;
/** Bridges from stdio to a remote server. */
const BRIDGE = /^(?:mcp-remote|supergateway|mcp-proxy)$/;

const weightOf = (flags: readonly RiskFlag[]): number => flags.reduce((sum, flag) => sum + WEIGHTS[flag], 0);

const riskOf = (flags: readonly RiskFlag[]): ScannedServer['risk'] => {
  const heaviest = Math.max(0, ...flags.map((flag) => WEIGHTS[flag]));
  return heaviest >= 6 ? 'high' : heaviest >= 3 ? 'medium' : heaviest > 0 ? 'low' : 'none';
};

const isLoopback = (url: URL): boolean => /^(?:localhost|127\.[\d.]+|\[::1\])$/.test(url.hostname);

function kindOf(name: string, command: readonly string[]): Kind {
  // Paths and options say more about the user's directories than about the server.
  const words = [name, programOf(command), ...command.filter((word) => !/^[-/~.]|=|^[a-z]:|:\/\//i.test(word))];
  return KINDS.find(([, pattern]) => words.some((word) => pattern.test(word)))?.[0] ?? 'other';
}

/** The options given to domveil, if that is what the command runs. */
export function ownOptions(command: readonly string[]): readonly string[] | null {
  const script = command.findIndex((word) => OWN_SCRIPT.test(word.replaceAll('\\', '/')));
  if (script !== -1 && script <= 1) return command.slice(script + 1);
  if (programOf(command) !== 'domveil') return null;
  return command.slice(command.findIndex((word) => /(?:^|[/\\])domveil(?:@[^/\\]*|\.cmd)?$/.test(word)) + 1);
}

/** Null if domveil would refuse to start. A relative policy path belongs to a directory that only the client knows. */
function tryOptions(args: readonly string[]): CliOptions | null {
  try {
    return parseOptions(args, {});
  } catch {
    return null;
  }
}

function isPinned(options: CliOptions | null): boolean {
  if (options?.pins === undefined) return false;
  try {
    return readPins(options.pins).has(commandId(serverCommand(options), process.cwd()));
  } catch {
    // Broken pins protect nothing. `domveil pins list` says what is wrong with them.
    return false;
  }
}

function judge(entry: Entry): ScannedServer {
  const { file, project, name, command = [], url, type } = entry;
  const base = { client: file.client, config: file.path, ...(project === undefined ? {} : { project }), name: redactSecrets(name) };
  const done = (rest: Pick<ScannedServer, 'transport' | 'runs' | 'kind' | 'wrapped' | 'flags'>): ScannedServer => ({
    ...base,
    ...rest,
    highRisk: rest.kind !== 'other',
    risk: riskOf(rest.flags),
  });

  if (url !== undefined) {
    const address = URL.canParse(url) ? new URL(url) : null;
    const isLocal = address !== null && isLoopback(address);
    return done({
      transport: type === 'sse' || address?.pathname.endsWith('/sse') ? 'sse' : 'http',
      runs: address?.host ?? 'invalid address',
      kind: kindOf(name, []),
      wrapped: isLocal ? null : false,
      flags: isLocal ? [] : ['remote-without-proxy', 'unpinned-tools'],
    });
  }

  const own = ownOptions(command);
  const options = own && tryOptions(own);
  const separator = own?.indexOf('--') ?? -1;
  const inner = options ? serverCommand(options) : own && separator !== -1 ? own.slice(separator + 1) : own ? ['@playwright/mcp'] : command;
  const kind = kindOf(name, inner);
  const runs = programOf(inner);
  const flags: RiskFlag[] = [];
  if (!own && kind !== 'other') flags.push(`unwrapped-${kind}`);
  if (!own && BRIDGE.test(runs) && command.some((word) => URL.canParse(word) && /^https?:/.test(word) && !isLoopback(new URL(word)))) flags.push('remote-without-proxy');
  if (command.some((word) => /^--(?:domveil-)?allow-unsafe-tools(?:=|$)/.test(word))) flags.push('unsafe-tools');
  if (command.some((word) => /^--(?:no-sandbox|disable-setuid-sandbox)(?:=(?!false)|$)/.test(word))) flags.push('no-sandbox');
  if (!isPinned(options)) flags.push('unpinned-tools');
  return done({ transport: 'stdio', runs, kind, wrapped: own !== null, flags });
}

// --- What to paste ---

const HIDDEN = '<hidden, keep yours>';
const SECRET_NAME = /key|token|secret|pass|pwd|auth|credential|bearer|cookie|header|session|signature|dsn|^-H$/i;
const ENV_FLAG = /^(?:-e|--env)$/;
const OPAQUE = /^(?=(?:.*\d){3})(?=.*[a-z])[\w+/=-]{20,}$/i;

/** In a path every part counts by itself, because a long path has letters and digits too. */
const isOpaque = (text: string): boolean => (/^[.~]{0,2}\//.test(text) ? text.split('/').some((part) => OPAQUE.test(part)) : OPAQUE.test(text));

function hideInUrl(text: string): string {
  const url = new URL(text);
  if (url.password) url.password = 'hidden';
  if (url.username) url.username = 'hidden';
  for (const name of new Set(url.searchParams.keys())) url.searchParams.set(name, 'hidden');
  url.pathname = url.pathname.split('/').map((part) => (OPAQUE.test(part) ? 'hidden' : part)).join('/');
  if (url.hash) url.hash = 'hidden';
  // Unless something was hidden, the address stays exactly as it was.
  return url.href === new URL(text).href ? text : url.href;
}

/** Replaces whatever could be a secret. A harmless value that goes missing is easy to put back. */
export function hideSecrets(args: readonly string[]): string[] {
  return args.map((arg, index) => {
    const before = args[index - 1] ?? '';
    if (before.startsWith('-') && !before.includes('=') && !arg.startsWith('-')) {
      if (ENV_FLAG.test(before)) return arg.includes('=') ? `${arg.split('=')[0]}=${HIDDEN}` : arg;
      if (SECRET_NAME.test(before)) return HIDDEN;
    }
    const [, name, value = ''] = /^(-{0,2}[A-Za-z_][\w.-]*)=(.*)$/s.exec(arg) ?? [];
    if (name !== undefined && (!name.startsWith('-') || SECRET_NAME.test(name))) return `${name}=${HIDDEN}`;
    if (name !== undefined && URL.canParse(value) && value.includes('://')) return `${name}=${hideInUrl(value)}`;
    if (URL.canParse(arg) && arg.includes('://')) return hideInUrl(arg);
    return isOpaque(arg) || isOpaque(value) || redactSecrets(arg) !== arg ? HIDDEN : arg;
  });
}

const isShellSafe = (word: string): boolean => /^[\w@%+=:,./-]+$/.test(word);

function suggest(entry: Entry): Suggestion {
  const { file, command, url, urlKey = 'url', type } = entry;
  const base = { client: file.client, config: file.path, name: redactSecrets(entry.name) };
  if (url !== undefined) {
    const [shown = ''] = hideSecrets([url]);
    return {
      ...base,
      run: `npx -y domveil http --upstream ${isShellSafe(shown) ? shown : `'${shown.replaceAll("'", '%27')}'`}`,
      entry: { ...(type === undefined ? {} : { type }), [urlKey]: `http://${DEFAULT_HTTP_LISTEN}${type === 'sse' ? '/sse' : '/mcp'}` },
      hidden: shown !== url,
    };
  }
  const args = hideSecrets(command!);
  let problem: string | undefined;
  try {
    parseOptions(['--', ...command!], {});
  } catch (error) {
    problem = redactSecrets((error as Error).message);
  }
  return {
    ...base,
    entry: { command: 'npx', args: ['-y', 'domveil', '--', ...args] },
    hidden: args.some((arg, index) => arg !== command![index]),
    ...(problem === undefined ? {} : { problem }),
  };
}

export function scan({ configs }: Pick<ScanOptions, 'configs'>, known = clientConfigs()): ScanResult {
  const files = configs?.map((path) => known.find((file) => file.path === path) ?? { client: 'custom', path }) ?? known;
  const found: { readonly entry: Entry; readonly server: ScannedServer }[] = [];
  const status = files.map((file): ScanResult['files'][number] => {
    if (!existsSync(file.path)) return { path: file.path, status: 'missing' };
    try {
      found.push(...readEntries(file).map((entry) => ({ entry, server: judge(entry) })));
      return { path: file.path, status: 'read' };
    } catch (error) {
      return { path: file.path, status: 'unreadable', problem: (error as Error).message };
    }
  });
  const worst = found
    .filter(({ server }) => server.wrapped === false && server.risk !== 'none')
    .sort((a, b) => weightOf(b.server.flags) - weightOf(a.server.flags))[0];
  return { servers: found.map(({ server }) => server), files: status, ...(worst ? { suggestion: suggest(worst.entry) } : {}) };
}

// --- Output ---

const MAX_CELL = 40;

export function formatScan({ servers, files, suggestion }: ScanResult, named: boolean): string {
  const read = files.filter(({ status }) => status === 'read').length;
  const lines: string[] = [];
  if (servers.length > 0) {
    const rows = servers.map(({ client, name, transport, runs, kind, wrapped, risk, flags }) => [
      client,
      printable(name, MAX_CELL),
      transport,
      printable(runs, MAX_CELL),
      kind,
      wrapped === null ? 'local?' : wrapped ? 'yes' : 'NO',
      risk,
      flags.join(', ') || '-',
    ]);
    lines.push(formatTable([['CLIENT', 'SERVER', 'TRANSPORT', 'RUNS', 'KIND', 'WRAPPED', 'RISK', 'FLAGS'], ...rows]), '');
  }
  const count = (amount: number, noun: string): string => `${amount} ${noun}${amount === 1 ? '' : 's'}`;
  const open = servers.filter(({ wrapped }) => wrapped === false).length;
  lines.push(`${count(servers.length, 'server')} in ${count(read, 'settings file')}, ${open} without domveil`);
  if (servers.some(({ wrapped }) => wrapped === null)) lines.push('"local?" is an address on this machine. Only you know whether domveil http answers there.');
  for (const { path, status, problem } of files) {
    if (status === 'unreadable') lines.push(`skipped ${printable(path)}: ${problem}`);
    // Most people have only some of these clients, so a missing file is worth a line only if it was asked for.
    else if (status === 'missing' && named) lines.push(`skipped ${printable(path)}: there is no such file`);
  }
  if (!suggestion) return lines.join('\n');

  const { client, config, name, run, entry, hidden, problem } = suggestion;
  lines.push('', `Highest risk: ${printable(name)} (${client}). In ${printable(config)}, replace its entry with:`, '');
  if (run) lines.splice(-1, 1, '', `  ${run}`, '', 'while this is running, and:', '');
  lines.push(JSON.stringify({ [name]: entry }, null, 2), '', 'Keep its "env" or "headers" as they are; they are left out here on purpose.');
  if (hidden) lines.push(`Values that could be secrets are not shown. Put your own back where it says "hidden".`);
  if (problem) lines.push(`Domveil would not start like that yet: ${printable(problem)}`);
  return lines.join('\n');
}

// --- For CI and device management ---

export interface Verdict {
  readonly failOn: FailOn;
  /** 0 is clean, 1 found something, 2 could not look everywhere. */
  readonly exitCode: 0 | 1 | 2;
  readonly matches: readonly ScannedServer[];
  readonly servers: readonly ScannedServer[];
  readonly files: ScanResult['files'];
}

/** The same settings always give the same output, whatever order a client wrote them in. */
export function judgeScan({ servers, files }: ScanResult, failOn: FailOn, named: boolean): Verdict {
  const keyOf = ({ config, project = '', name }: ScannedServer): string => JSON.stringify([config, project, name]);
  const sorted = [...servers].sort((a, b) => (keyOf(a) < keyOf(b) ? -1 : 1));
  const matches = sorted.filter(({ risk }) => risk === 'high' || risk === failOn);
  const isIncomplete = files.some(({ status }) => status === 'unreadable' || (status === 'missing' && named));
  return { failOn, exitCode: matches.length > 0 ? 1 : isIncomplete ? 2 : 0, matches, servers: sorted, files };
}

export function formatVerdict({ failOn, exitCode, matches, servers, files }: Verdict, named: boolean): string {
  const summary = {
    0: `PASS: no server is at ${failOn === 'high' ? 'high' : 'medium or high'} risk`,
    1: `FAIL: ${matches.length} of ${servers.length} at ${failOn === 'high' ? 'high' : 'medium or high'} risk: ${matches.map(({ name, client }) => `${printable(name, MAX_CELL)} (${client})`).join(', ')}`,
    2: 'INCOMPLETE: not every settings file could be read, so this proves nothing',
  }[exitCode];
  return `${formatScan({ servers, files }, named)}\n${summary}`;
}

/** Returns the exit code. */
export function runScan({ configs, json, failOn }: ScanOptions): number {
  const result = scan(configs ? { configs } : {});
  const named = configs !== undefined;
  if (failOn === undefined) {
    console.log(json ? JSON.stringify(result, null, 2) : formatScan(result, named));
    return 0;
  }
  const verdict = judgeScan(result, failOn, named);
  console.log(json ? JSON.stringify(verdict, null, 2) : formatVerdict(verdict, named));
  return verdict.exitCode;
}
