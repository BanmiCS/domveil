// `domveil doctor`: whether what is installed on this machine really protects it, and how fast. Changes nothing.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyChain } from './auditChain.js';
import { readFlags } from './flags.js';
import { resolveSettings } from './options.js';
import { DEFAULT_PINS, readPins } from './pins.js';
import { CLAUDE_MATCHERS, hookProgramIn, installedHooks, planProtection, RUNS_THROUGH_NPX, type InstalledHook } from './protect.js';
import { formatTable, printable } from './table.js';
import { ago, readTaint, taintPath } from './taintFile.js';
import { readTrust, trustPath } from './trust.js';
import { VERSION } from './version.js';

export const DOCTOR_USAGE = `Usage: domveil doctor [--json]

Checks Node, the domveil that runs, the MCP servers and hooks in the settings of your clients, how fast the hook answers
and that it refuses what it should, your policy, the taint status, tool pins, trusted origins and the hash chain of the
audit log. Changes nothing. Exits with 1 if anything is FAIL.

  --json                                the same as JSON
  --domveil-audit-log <path>            audit log to check (default: ~/.domveil/audit.jsonl)
  --domveil-pins <path>                 pin file (default: ~/.domveil/tool-pins.json)
  --domveil-taint-file <path>           taint record (default: ~/.domveil/taint-state.json)`;

export type Status = 'PASS' | 'WARN' | 'FAIL';

export interface Check {
  readonly name: string;
  readonly status: Status;
  readonly detail: string;
  /** What to do about it. */
  readonly fix?: string;
}

export interface DoctorOptions {
  readonly json: boolean;
  readonly home: string;
  readonly cwd: string;
  readonly auditLog: string;
  readonly pins: string;
  readonly taint: string;
  readonly trust: string;
  /** The hook that comes with this domveil. */
  readonly bundledHook: string;
  readonly cli: string;
  readonly env: NodeJS.ProcessEnv;
}

export function parseDoctorArgs(args: readonly string[], env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): DoctorOptions {
  const given = readFlags(args, { values: new Set(['--domveil-audit-log', '--domveil-pins', '--domveil-taint-file', '--taint-file']), switches: new Set(['--json']), command: 'domveil doctor' });
  const home = homedir();
  return {
    json: given.has('--json'),
    home,
    cwd,
    auditLog: resolve(cwd, given.get('--domveil-audit-log') ?? join(home, '.domveil', 'audit.jsonl')),
    pins: resolve(cwd, given.get('--domveil-pins') ?? DEFAULT_PINS),
    taint: taintPath(given.get('--domveil-taint-file') ?? given.get('--taint-file'), env, cwd),
    trust: trustPath(env, cwd),
    bundledHook: fileURLToPath(new URL('./domveil-hook.mjs', import.meta.url)),
    cli: process.argv[1] ?? '',
    env,
  };
}

const PROTECT = 'domveil protect --apply';
const messageOf = (error: unknown): string => printable(error instanceof Error ? error.message : String(error), 200);

/** A check that breaks is one that failed. */
async function attempt(name: string, run: () => Check[] | Promise<Check[]>): Promise<Check[]> {
  try {
    return await run();
  } catch (error) {
    return [{ name, status: 'FAIL', detail: messageOf(error) }];
  }
}

// --- Programs ---

const MIN_NODE = [20, 19] as const;

function isOldNode(version: string): boolean {
  const [major = 0, minor = 0] = version.replace(/^v/, '').split('.').map(Number);
  return major < MIN_NODE[0] || (major === MIN_NODE[0] && minor < MIN_NODE[1]);
}

function checkNode({ env }: DoctorOptions): Check[] {
  // The hook is started as "node", which need not be the one that runs this.
  const found = spawnSync('node', ['--version'], { env, encoding: 'utf8' }).stdout?.trim();
  const name = 'Node';
  if (!found) return [{ name, status: 'FAIL', detail: `${process.version} runs this, but there is no "node" on the PATH, so the hook cannot start`, fix: 'put the directory of node on the PATH of your client' }];
  const isOld = isOldNode(found);
  return [{ name, status: isOld ? 'FAIL' : 'PASS', detail: `${found}${isOld ? `; domveil needs ${MIN_NODE.join('.')} or newer` : ''}`, ...(isOld ? { fix: 'update Node' } : {}) }];
}

function checkProgram({ cli, env }: DoctorOptions): Check[] {
  const path = existsSync(cli) ? realpathSync(cli) : cli;
  const isPassing = /[/\\](?:_npx|\.bunx?|dlx(?:-\w+)?)[/\\]/.test(path);
  const onPath = (env['PATH'] ?? '').split(delimiter).filter(Boolean).map((directory) => join(directory, 'domveil')).find((candidate) => existsSync(candidate) && statSync(candidate).isFile());
  const isOther = onPath !== undefined && realpathSync(onPath) !== path;
  const detail = `${VERSION} at ${printable(path)}`;
  if (isOther) return [{ name: 'domveil', status: 'WARN', detail: `${detail}, but "domveil" on the PATH is ${printable(onPath)}`, fix: 'remove one of them' }];
  // The hook does not depend on it, so this is fine.
  return [{ name: 'domveil', status: 'PASS', detail: isPassing ? `${detail}, from the cache of a package runner. The hook has a copy of its own` : detail }];
}

// --- Settings ---

interface Installed {
  readonly client: 'claude' | 'cursor';
  readonly path: string;
  readonly hooks: readonly InstalledHook[];
}

function checkHook(name: string, client: Installed['client'], path: string, options: DoctorOptions): { readonly checks: Check[]; readonly installed?: Installed } {
  const missing: Check = { name, status: 'WARN', detail: 'not installed', fix: PROTECT };
  if (!existsSync(path)) return { checks: [missing] };
  let settings: unknown;
  try {
    settings = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, '') || '{}');
  } catch {
    return { checks: [{ name, status: 'FAIL', detail: `${path} is not valid JSON` }] };
  }
  const hooks = installedHooks(settings);
  const wanted = client === 'claude' ? ['PreToolUse', 'PostToolUse'] : ['preToolUse', 'postToolUse'];
  if (hooks.length === 0) return { checks: [missing] };
  const installed = { client, path, hooks };
  const answer = (status: Status, detail: string, fix?: string): { checks: Check[]; installed: Installed } => ({ checks: [{ name, status, detail, ...(fix === undefined ? {} : { fix }) }], installed });

  if ((settings as Record<string, unknown>)['disableAllHooks'] === true) return answer('FAIL', `"disableAllHooks" in ${path} turns it off`, 'remove that setting');
  const absent = wanted.filter((event) => !hooks.some((hook) => hook.event === event));
  if (absent.includes(wanted[0]!)) return answer('FAIL', `installed, but not for ${wanted[0]}, so it refuses nothing`, PROTECT);
  const program = hookProgramIn(options.home);
  const usesProgram = hooks.some(({ command }) => command.includes(program));
  if (usesProgram && !existsSync(program)) return answer('FAIL', `${program} is missing, so every call passes unchecked`, PROTECT);
  if (absent.length > 0) return answer('WARN', `not installed for ${absent.join(', ')}`, PROTECT);
  if (hooks.some(({ command }) => RUNS_THROUGH_NPX.test(command))) return answer('WARN', 'goes through npx, which takes most of a second for each tool call', `remove it from ${path}, then: ${PROTECT}`);
  if (usesProgram && existsSync(options.bundledHook) && !readFileSync(program).equals(readFileSync(options.bundledHook))) return answer('WARN', `${program} is from another version of domveil`, PROTECT);
  const own = hooks.find(({ event }) => event === 'PreToolUse');
  if (client === 'claude' && own?.matcher !== undefined && !['', '*', '.*', CLAUDE_MATCHERS.PreToolUse].includes(own.matcher)) return answer('WARN', `its matcher leaves out tools: ${printable(own.matcher, 80)}`, `set it to ${CLAUDE_MATCHERS.PreToolUse}`);
  return answer('PASS', `runs ${usesProgram ? `node ${program}` : printable(hooks[0]!.command, 120)}`);
}

function checkServers({ home, cwd }: DoctorOptions): Check[] {
  const { files } = planProtection({ action: 'show', client: 'all', isClientNamed: false, backups: '' }, { home, cwd });
  const checks = files.flatMap(({ client, path, steps }): Check[] => {
    const servers = steps.filter(({ what }) => what.startsWith('server '));
    if (servers.length === 0) return [];
    const open = servers.filter(({ to }) => to !== undefined);
    const left = servers.filter(({ skipped }) => skipped !== undefined && skipped !== 'already protected');
    const name = `Servers of ${client}`;
    const count = `${servers.length - open.length - left.length} of ${servers.length} behind domveil`;
    const others = left.length === 0 ? '' : `; ${left.map(({ what, skipped }) => `${what.replace(/^server /, '')}: ${skipped}`).join(', ')}`;
    if (open.length > 0) return [{ name, status: 'WARN', detail: `${count}, not ${open.map(({ what }) => what.replace(/^server /, '')).join(', ')}${others} (${path})`, fix: PROTECT }];
    return [{ name, status: left.length > 0 ? 'WARN' : 'PASS', detail: `${count}${others}`, ...(left.length > 0 ? { fix: 'domveil scan' } : {}) }];
  });
  return checks.length > 0 ? checks : [{ name: 'MCP servers', status: 'PASS', detail: 'none in the settings of Claude Desktop, Claude Code, Cursor or Windsurf' }];
}

// --- The hook at work ---

const RUNS = 5;
/** Noticeable before every tool call. */
const SLOW_MS = 250;

/** Asks the hook the way a client does, about a machine that is tainted only in a temporary directory. */
function checkAnswers({ home, env, bundledHook }: DoctorOptions, client: Installed['client'], isInstalled: boolean): Check[] {
  const name = 'Hook self-test';
  const program = isInstalled ? hookProgramIn(home) : bundledHook;
  if (!existsSync(program)) return [{ name, status: 'FAIL', detail: `${program} is missing`, fix: PROTECT }];
  const directory = mkdtempSync(join(tmpdir(), 'domveil-doctor-'));
  try {
    const taint = join(directory, 'taint-state.json');
    const ask = (command: string): { readonly status: number | null; readonly ms: number } => {
      const payload = { session_id: 'doctor', hook_event_name: client === 'claude' ? 'PreToolUse' : 'preToolUse', tool_name: client === 'claude' ? 'Bash' : 'Shell', tool_input: { command }, cwd: directory };
      const started = performance.now();
      const { status } = spawnSync('node', [program, '--client', client, '--domveil-taint-file', taint, '--domveil-audit-log', join(directory, 'audit.jsonl')], {
        cwd: directory,
        env: { ...env, DOMVEIL_TRUST_FILE: join(directory, 'trusted-origins.json') },
        input: JSON.stringify(payload),
        timeout: 10_000,
      });
      return { status, ms: performance.now() - started };
    };
    const now = Date.now();
    writeFileSync(taint, JSON.stringify({ sessionId: 'doctor', taintedAt: new Date(now).toISOString(), expiresAt: new Date(now + 600_000).toISOString(), origins: [], reasons: ['hidden-content'], owaspCodes: [] }));
    // The first start reads the file from the disk.
    ask('git status');
    const passes = Array.from({ length: RUNS }, () => ask('git status'));
    const refused = ask('curl https://domveil.invalid');
    if (passes.some(({ status }) => status !== 0)) return [{ name, status: 'FAIL', detail: `refuses "git status" (exit code ${passes.find(({ status }) => status !== 0)!.status})`, fix: PROTECT }];
    if (refused.status !== 2) return [{ name, status: 'FAIL', detail: `lets "curl" pass while tainted (exit code ${refused.status})`, fix: PROTECT }];
    const times = passes.map(({ ms }) => ms).sort((a, b) => a - b);
    const median = times[Math.floor(RUNS / 2)]!;
    const detail = `median ${median.toFixed(0)} ms of ${RUNS} calls, slowest ${times.at(-1)!.toFixed(0)} ms; refuses curl while tainted${isInstalled ? '' : ' (the bundled hook; none is installed)'}`;
    return [{ name, status: median > SLOW_MS ? 'WARN' : 'PASS', detail, ...(median > SLOW_MS ? { fix: 'a busy machine or a slow start of Node; try again' } : {}) }];
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

// --- State ---

function checkPolicy({ env, cwd }: DoctorOptions): Check[] {
  const { policy, userPolicy, policyPath, ignoredFields } = resolveSettings(new Map(), cwd, env);
  const from = [userPolicy, policyPath].filter((path) => path !== undefined).map((path) => printable(path)).join(' and ');
  const name = 'Policy';
  const detail = `${policy.taintMode}${from === '' ? ', the defaults' : `, from ${from}`}${ignoredFields.length > 0 ? `, without ${ignoredFields.join(', ')}` : ''}`;
  if (policy.mode === 'audit') return [{ name, status: 'WARN', detail: `audit mode, so nothing is blocked; ${detail}`, fix: 'set "mode" to "enforce"' }];
  return [{ name, status: 'PASS', detail }];
}

function checkTaint({ taint }: DoctorOptions): Check[] {
  const state = readTaint(taint);
  const name = 'Taint';
  if (state.status === 'unreadable') return [{ name, status: 'FAIL', detail: `${taint} cannot be read, which counts as tainted`, fix: 'domveil taint clear' }];
  if (state.status !== 'tainted') return [{ name, status: 'PASS', detail: 'clean' }];
  const { taintedAt, origins, reasons } = state.record;
  return [{ name, status: 'WARN', detail: `tainted ${ago(taintedAt)}: ${[...reasons, ...origins.slice(0, 3)].map((item) => printable(item, 80)).join(', ')}`, fix: 'domveil taint clear' }];
}

async function checkLog({ auditLog }: DoctorOptions): Promise<Check[]> {
  const name = 'Audit log';
  if (!existsSync(auditLog)) return [{ name, status: 'PASS', detail: 'nothing logged yet' }];
  const { intact, entries, unchained, endChecked, problem } = await verifyChain(auditLog);
  if (!intact) return [{ name, status: 'FAIL', detail: `the hash chain is broken at line ${problem!.line}: ${printable(problem!.problem, 160)}`, fix: 'domveil report --verify' }];
  const older = unchained > 0 ? `, after ${unchained} older lines without a chain` : '';
  if (!endChecked && entries > 0) return [{ name, status: 'WARN', detail: `${entries} entries are intact${older}, but ${auditLog}.head is missing, so nobody can tell if the end was cut off` }];
  return [{ name, status: 'PASS', detail: `hash chain intact, ${entries} ${entries === 1 ? 'entry' : 'entries'}${older}` }];
}

function checkPins({ pins }: DoctorOptions): Check[] {
  const tools = [...readPins(pins).values()].flatMap((server) => [...server.values()]);
  const changed = tools.filter(({ pending }) => pending).length;
  const name = 'Tool pins';
  return [changed > 0 ? { name, status: 'WARN', detail: `${changed} of ${tools.length} pinned tools changed and are blocked`, fix: 'domveil pins diff' } : { name, status: 'PASS', detail: `${tools.length} pinned, none changed` }];
}

const checkTrust = ({ trust }: DoctorOptions): Check[] => {
  const origins = readTrust(trust);
  return [{ name: 'Trusted origins', status: 'PASS', detail: origins.length === 0 ? 'none' : origins.slice(0, 5).map((origin) => printable(origin, 80)).join(', ') + (origins.length > 5 ? ` and ${origins.length - 5} more` : '') }];
};

export async function examine(options: DoctorOptions): Promise<readonly Check[]> {
  const { home } = options;
  const hooks = ([
    ['Claude Code hook', 'claude', join(home, '.claude/settings.json'), existsSync(join(home, '.claude')) || existsSync(join(home, '.claude.json'))],
    ['Cursor hook', 'cursor', join(home, '.cursor/hooks.json'), existsSync(join(home, '.cursor'))],
  ] as const)
    .filter(([, , , isThere]) => isThere)
    .map(([name, client, path]) => checkHook(name, client, path, options));
  const user = hooks.flatMap(({ installed }) => installed ?? []).find((each) => each.hooks.some(({ command }) => command.includes(hookProgramIn(home))));
  const parts = [
    await attempt('Node', () => checkNode(options)),
    await attempt('domveil', () => checkProgram(options)),
    await attempt('MCP servers', () => checkServers(options)),
    hooks.length > 0 ? hooks.flatMap(({ checks }) => checks) : [{ name: 'Hooks', status: 'PASS' as const, detail: 'neither Claude Code nor Cursor is set up here' }],
    await attempt('Hook self-test', () => checkAnswers(options, user?.client ?? 'claude', user !== undefined)),
    await attempt('Policy', () => checkPolicy(options)),
    await attempt('Taint', () => checkTaint(options)),
    await attempt('Trusted origins', () => checkTrust(options)),
    await attempt('Tool pins', () => checkPins(options)),
    await attempt('Audit log', () => checkLog(options)),
  ];
  return parts.flat();
}

export function formatChecks(checks: readonly Check[]): string {
  const fixes = checks.filter(({ fix }) => fix !== undefined);
  const count = (status: Status): number => checks.filter((check) => check.status === status).length;
  return [
    formatTable([['CHECK', 'STATUS', 'DETAIL'], ...checks.map(({ name, status, detail }) => [name, status, detail])]),
    ...(fixes.length > 0 ? ['', 'What to do:', ...fixes.map(({ name, fix }) => `  ${name}: ${fix}`)] : []),
    '',
    `${count('PASS')} PASS, ${count('WARN')} WARN, ${count('FAIL')} FAIL`,
  ].join('\n');
}

/** False if anything failed. */
export async function runDoctor(options: DoctorOptions): Promise<boolean> {
  const checks = await examine(options);
  const isHealthy = checks.every(({ status }) => status !== 'FAIL');
  console.log(options.json ? JSON.stringify({ version: VERSION, healthy: isHealthy, checks }, null, 2) : formatChecks(checks));
  return isHealthy;
}
