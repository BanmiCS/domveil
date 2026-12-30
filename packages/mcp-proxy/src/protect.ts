// `domveil protect`: puts domveil in front of the MCP servers a user already has, and installs the hook. It shows what it
// would do and changes nothing unless asked to.
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactSecrets } from '@domveil/core';
import { applyChanges, replaceFile, undoChanges, type FileChange, type Undone } from './backup.js';
import { readFlags } from './flags.js';
import { editJson, type JsonEdit, type JsonPath } from './jsonEdit.js';
import { parseOptions, userPolicyPath } from './options.js';
import { parsePresetName, planPreset, type PolicyPreset } from './presets.js';
import { clientConfigs, hideSecrets, ownOptions } from './scan.js';
import { printable } from './table.js';

export const PROTECT_USAGE = `Usage: domveil protect [--client <claude|cursor|all>] [--config <path>] [--preset <name>] [--apply]
       domveil protect --undo <latest|backup-id>

Puts "npx -y domveil --" in front of the stdio MCP servers in your own settings of Claude Desktop, Claude Code, Cursor
and Windsurf, and installs "domveil hook" in Claude Code and Cursor. The hook does not go through npx: it is a single file
that is copied to ~/.domveil/bin and started with node, so it also works if this is run by npx. Without --apply it only shows what would change.
Everything else in those files stays byte for byte as it is.

  --client <claude|cursor|all>          whose settings (default: all)
  --config <path>                       only this file; can be a project's .mcp.json, .claude/settings.json or
                                        .cursor/hooks.json, which others may share
  --preset <name>                       also set your own policy: default, strict, enterprise or sovereign-ksa;
                                        see domveil policy --help
  --apply                               make the changes, after saving the files
  --undo <latest|backup-id>             put the saved files back
  --backup-dir <path>                   where they are saved (default: ~/.domveil/backups)`;

type Client = 'claude' | 'cursor' | 'all';

export type ProtectCommand =
  | { readonly action: 'show' | 'apply'; readonly client: Client; readonly isClientNamed: boolean; readonly config?: string; readonly preset?: PolicyPreset; readonly backups: string }
  | { readonly action: 'undo'; readonly backup: string; readonly backups: string };

export function parseProtectArgs(args: readonly string[], home = homedir(), cwd = process.cwd()): ProtectCommand {
  const given = readFlags(args, { values: new Set(['--client', '--config', '--undo', '--backup-dir', '--preset']), switches: new Set(['--apply']), command: 'domveil protect' });
  const backups = resolve(cwd, given.get('--backup-dir') ?? join(home, '.domveil', 'backups'));
  const backup = given.get('--undo');
  const client = given.get('--client');
  const config = given.get('--config');
  const preset = given.has('--preset') ? parsePresetName(given.get('--preset')) : undefined;
  if (backup !== undefined) {
    if (given.has('--apply') || client !== undefined || config !== undefined || preset !== undefined) throw new Error('--undo puts back a whole backup; it goes with --backup-dir only');
    return { action: 'undo', backup, backups };
  }
  if (client !== undefined && client !== 'claude' && client !== 'cursor' && client !== 'all') throw new Error('--client must be claude, cursor or all');
  return { action: given.has('--apply') ? 'apply' : 'show', client: client ?? 'all', isClientNamed: client !== undefined, ...(config === undefined ? {} : { config: resolve(cwd, config) }), ...(preset === undefined ? {} : { preset }), backups };
}

// --- What to change ---

type Json = Readonly<Record<string, unknown>>;

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);

interface Target {
  readonly path: string;
  readonly client: string;
  readonly holds: 'servers' | 'claude-hooks' | 'cursor-hooks';
}

export interface Step {
  readonly what: string;
  readonly from?: string;
  readonly to?: string;
  /** Why nothing happens here. */
  readonly skipped?: string;
}

export interface Plan {
  readonly files: readonly { readonly path: string; readonly client: string; readonly steps: readonly Step[] }[];
  readonly changes: readonly FileChange[];
  readonly notes: readonly string[];
  /** Set if one of the files would run the hook from there. */
  readonly hookProgram?: string;
}

export interface InstalledHook {
  readonly event: string;
  readonly command: string;
  readonly matcher?: string;
  /** Where the command is in the file. */
  readonly path: JsonPath;
}

export interface Surroundings {
  readonly home?: string;
  readonly cwd?: string;
}

export const hookProgramIn = (home: string): string => join(home, '.domveil', 'bin', 'domveil-hook.mjs');

function targets({ client, isClientNamed, config }: Extract<ProtectCommand, { action: 'show' | 'apply' }>, home: string, cwd: string): Target[] {
  if (config !== undefined) {
    if (!existsSync(config)) throw new Error(`there is no file ${config}`);
    const name = basename(config);
    const holds = /^settings(?:\.local)?\.json$/.test(name) ? 'claude-hooks' : name === 'hooks.json' ? 'cursor-hooks' : 'servers';
    return [{ path: config, client: 'custom', holds }];
  }
  const wants = (name: string): boolean => client === 'all' || name.toLowerCase().startsWith(client);
  const servers = clientConfigs(home, cwd)
    .filter((file) => !file.isProject && wants(file.client) && existsSync(file.path))
    .map(({ client: name, path }): Target => ({ path, client: name, holds: 'servers' }));
  // Settings are only created for a client that is there, or that was asked for.
  const hooks: Target[] = [
    ...(wants('claude') && (existsSync(join(home, '.claude')) || existsSync(join(home, '.claude.json')) || (isClientNamed && client === 'claude')) ? [{ path: join(home, '.claude/settings.json'), client: 'Claude Code', holds: 'claude-hooks' as const }] : []),
    ...(wants('cursor') && (existsSync(join(home, '.cursor')) || (isClientNamed && client === 'cursor')) ? [{ path: join(home, '.cursor/hooks.json'), client: 'Cursor', holds: 'cursor-hooks' as const }] : []),
  ];
  return [...servers, ...hooks];
}

/** Follows links, so that a settings file kept in a dotfiles repository stays a link. */
function realPath(path: string): string {
  if (existsSync(path)) return realpathSync(path);
  const parent = dirname(path);
  return parent === path ? path : join(realPath(parent), basename(path));
}

interface Opened {
  readonly before: Buffer | null;
  readonly mark: string;
  readonly text: string;
  readonly value: Json;
}

function open(path: string): Opened {
  const before = existsSync(path) ? readFileSync(path) : null;
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(before ?? new Uint8Array());
  } catch {
    throw new Error(`${path} is not UTF-8 text; nothing was changed`);
  }
  const mark = text.startsWith('\uFEFF') ? '\uFEFF' : '';
  const body = text.slice(mark.length);
  // Some clients leave an empty file behind.
  if (body.trim() === '') return { before, mark, text: '{}\n', value: {} };
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    // The parser's message quotes the file, which may hold tokens.
    throw new Error(`${path} is not valid JSON, perhaps because of a comment or a trailing comma; nothing was changed`);
  }
  if (!isObject(value)) throw new Error(`${path} does not hold an object; nothing was changed`);
  return { before, mark, text: body, value };
}

interface Edited {
  readonly steps: readonly Step[];
  readonly edits: readonly JsonEdit[];
}

const LAUNCH = ['-y', 'domveil', '--'];

/** For people. Arguments may hold tokens. */
const shown = (command: readonly string[]): string => hideSecrets(command).map((word) => printable(/\s/.test(word) ? `"${word}"` : word, 200)).join(' ');

function wrapServer(name: string, server: unknown, path: JsonPath): Edited {
  const what = `server ${printable(redactSecrets(name), 60)}`;
  const skip = (skipped: string): Edited => ({ steps: [{ what, skipped }], edits: [] });
  if (!isObject(server)) return skip('not a server');
  const { command, args = [], url, serverUrl, env } = server;
  if (typeof command !== 'string') return skip(url === undefined && serverUrl === undefined ? 'has no command' : 'remote; "domveil scan" shows how to put "domveil http" in front of it');
  if (!Array.isArray(args) || !args.every((arg) => typeof arg === 'string')) return skip('its arguments are not a list of texts');
  const words: readonly string[] = [command, ...args];
  if (ownOptions(words) !== null) return skip('already protected');
  try {
    parseOptions(['--', ...words], isObject(env) ? (env as NodeJS.ProcessEnv) : {});
  } catch (error) {
    return skip(`domveil would not start it: ${redactSecrets((error as Error).message)}`);
  }
  // A client that needed the full path to npx still does.
  const npx = isAbsolute(command) && basename(command) === 'npx' ? command : 'npx';
  const wrapped = [...LAUNCH, ...words];
  return {
    steps: [{ what, from: shown(words), to: shown([npx, ...wrapped]) }],
    edits: [
      { set: [...path, 'command'], value: npx },
      { set: [...path, 'args'], value: wrapped },
    ],
  };
}

function wrapServers(value: Json): Edited {
  const lists: { readonly path: JsonPath; readonly servers: unknown; readonly project?: string }[] = [
    { path: ['mcpServers'], servers: value['mcpServers'] },
    // VS Code and its relatives.
    ...(value['mcpServers'] === undefined ? [{ path: ['servers'], servers: value['servers'] }] : []),
    ...(isObject(value['projects']) ? Object.entries(value['projects']).map(([project, settings]) => ({ path: ['projects', project, 'mcpServers'], servers: isObject(settings) ? settings['mcpServers'] : undefined, project })) : []),
  ];
  const all = lists.flatMap(({ path, servers, project }) =>
    isObject(servers)
      ? Object.entries(servers).map(([name, server]) => {
          const { steps, edits } = wrapServer(name, server, [...path, name]);
          return { steps: steps.map((step) => (project === undefined ? step : { ...step, what: `${step.what} in ${printable(project, 80)}` })), edits };
        })
      : [],
  );
  return { steps: all.flatMap(({ steps }) => steps), edits: all.flatMap(({ edits }) => edits) };
}

const quote = (word: string): string => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`);
const isOwnHook = (command: unknown): boolean => typeof command === 'string' && /(?:^|[\s/'"])domveil(?:@\S*)?['"]?\s+hook\b|domveil-hook\.m?js|\/cli\.js['"]?\s+hook\s+--client\b/.test(command);

/** With an anchor these are regular expressions to Claude Code, and match the whole name. */
export const CLAUDE_MATCHERS = {
  PreToolUse: '^(?:Bash|PowerShell|Monitor|Read|Write|Edit|MultiEdit|NotebookEdit|Glob|Grep|WebFetch|WebSearch|mcp__.*)$',
  PostToolUse: '^(?:WebFetch|WebSearch|mcp__.*)$',
};
const HOOK_TIMEOUT_S = 30;
/** Takes most of a second for each tool call, and prefers a "domveil" that the repository at hand brings along. */
export const RUNS_THROUGH_NPX = /^\s*(?:\S*\/)?(?:npx|bunx|pnpx|pnpm\s+dlx|npm\s+exec|yarn\s+dlx)\s/;

/** The hooks of domveil in the settings of a client. */
export function installedHooks(settings: unknown): readonly InstalledHook[] {
  const hooks = isObject(settings) && isObject(settings['hooks']) ? settings['hooks'] : {};
  return Object.entries(hooks).flatMap(([event, items]) =>
    (Array.isArray(items) ? items : []).flatMap((item: unknown, index): InstalledHook[] => {
      if (!isObject(item)) return [];
      const at = ['hooks', event, index];
      const matcher = typeof item['matcher'] === 'string' ? { matcher: item['matcher'] } : {};
      const inner = Array.isArray(item['hooks']) ? item['hooks'].map((hook: unknown, place: number) => ({ command: isObject(hook) ? hook['command'] : undefined, path: [...at, 'hooks', place, 'command'] })) : [];
      return [{ command: item['command'], path: [...at, 'command'] }, ...inner].flatMap(({ command, path }) => (typeof command === 'string' && isOwnHook(command) ? [{ event, command, path, ...matcher }] : []));
    }),
  );
}

function installHooks(value: Json, holds: 'claude-hooks' | 'cursor-hooks', program: string, path: string): Edited {
  const command = `node ${quote(program)} --client ${holds === 'claude-hooks' ? 'claude' : 'cursor'}`;
  const wanted: readonly (readonly [string, Json])[] =
    holds === 'claude-hooks'
      ? Object.entries(CLAUDE_MATCHERS).map(([event, matcher]) => [event, { matcher, hooks: [{ type: 'command', command, timeout: HOOK_TIMEOUT_S }] }] as const)
      : ['preToolUse', 'postToolUse'].map((event) => [event, { command, timeout: HOOK_TIMEOUT_S }] as const);

  const { hooks } = value;
  if (hooks !== undefined && !isObject(hooks)) throw new Error(`"hooks" in ${path} is not an object; nothing was changed`);
  const edits: JsonEdit[] = [];
  if (holds === 'cursor-hooks' && value['version'] === undefined) edits.push({ set: ['version'], value: 1 });
  if (hooks === undefined) edits.push({ set: ['hooks'], value: {} });
  const steps = wanted.map(([event, entry]): Step => {
    const what = `${event} hook`;
    const present = hooks?.[event];
    if (present !== undefined && !Array.isArray(present)) throw new Error(`"hooks.${event}" in ${path} is not a list; nothing was changed`);
    const own = installedHooks(value).filter((hook) => hook.event === event);
    // Somebody who named a version wants that one.
    const slow = own.filter((hook) => RUNS_THROUGH_NPX.test(hook.command) && !/\bdomveil@/.test(hook.command));
    if (slow.length > 0) {
      // Whatever options it was given stay.
      const replaced = slow.map((hook) => ({ ...hook, direct: `node ${quote(program)}${/\shook\b(.*)$/s.exec(hook.command)?.[1] ?? ''}` }));
      edits.push(...replaced.map(({ path: at, direct }) => ({ set: at, value: direct })));
      return { what, from: replaced.map((hook) => hook.command).join('; '), to: replaced.map(({ direct }) => direct).join('; ') };
    }
    if (own.length > 0) return { what, skipped: 'already installed' };
    edits.push(present === undefined ? { set: ['hooks', event], value: [entry] } : { append: ['hooks', event], value: entry });
    return { what, to: command };
  });
  // A file that only lacks "version" is none of our business.
  return { steps, edits: steps.some(({ to }) => to !== undefined) ? edits : [] };
}

/** Throws if any of the files cannot be changed safely, before any of them is. */
export function planProtection(command: Extract<ProtectCommand, { action: 'show' | 'apply' }>, { home = homedir(), cwd = process.cwd() }: Surroundings = {}): Plan {
  const program = hookProgramIn(home);
  const files: Plan['files'][number][] = [];
  const changes: FileChange[] = [];
  const notes: string[] = [];
  let usesProgram = false;
  for (const { path: named, client, holds } of targets(command, home, cwd)) {
    const path = realPath(named);
    const { before, mark, text, value } = open(path);
    const { steps, edits } = holds === 'servers' ? wrapServers(value) : installHooks(value, holds, program, path);
    if (holds === 'claude-hooks' && value['disableAllHooks'] === true) notes.push(`"disableAllHooks" in ${named} turns the hook off`);
    files.push({ path: named, client, steps });
    if (edits.length === 0) continue;
    usesProgram ||= holds !== 'servers';
    changes.push({ path, before, after: Buffer.from(mark + editJson(text, edits)) });
  }
  if (command.preset !== undefined) {
    const path = realPath(home === homedir() ? userPolicyPath(process.env, cwd) : join(home, '.domveil', 'policy.json'));
    const { change, dropped } = planPreset(command.preset, path);
    files.push({ path, client: 'your policy', steps: [{ what: `preset ${command.preset}`, ...(change ? { to: 'replaces the settings, keeps your lists' } : { skipped: 'already in force' }) }] });
    if (dropped.length > 0) notes.push(`${dropped.join(', ')} in ${path} would no longer be in force`);
    if (change) changes.push(change);
  }
  if (usesProgram && !existsSync(program)) notes.push(`the hook is a file of its own, which --apply puts at ${program}`);
  if (command.config === undefined) {
    for (const { path } of clientConfigs(home, cwd).filter((file) => file.isProject && existsSync(file.path))) {
      notes.push(`${path} belongs to this directory and may be shared, so it was left alone; to wrap its servers too: domveil protect --config ${quote(path)}`);
    }
  }
  return { files, changes, notes, ...(usesProgram || existsSync(program) ? { hookProgram: program } : {}) };
}

// --- Telling about it ---

export function formatPlan({ files, changes, notes }: Plan, isApplied: boolean): string {
  const lines: string[] = [];
  for (const { path, client, steps } of files) {
    lines.push(client === 'custom' ? path : `${path}  (${client})`);
    if (steps.length === 0) lines.push('    no MCP servers');
    for (const { what, from, to, skipped } of steps) {
      lines.push(`  ${to === undefined ? ' ' : '*'} ${what}${skipped === undefined ? '' : `: ${skipped}`}`);
      if (from !== undefined) lines.push(`    - ${from}`);
      if (to !== undefined) lines.push(`    + ${to}`);
    }
    lines.push('');
  }
  for (const note of notes) lines.push(`Note: ${note}`);
  if (notes.length > 0) lines.push('');
  if (files.length === 0) lines.push('No settings of Claude Desktop, Claude Code, Cursor or Windsurf were found.');
  else if (changes.length === 0) lines.push('There is nothing to do.');
  else if (!isApplied) lines.push(`Nothing was changed. To change ${changes.length === 1 ? 'this file' : `these ${changes.length} files`}, run the same command with --apply.`);
  return lines.join('\n').trimEnd();
}

function formatUndone({ id, files }: Undone): string {
  const DID = { restored: 'restored, and its hash matches', removed: 'removed: there was no such file before', unchanged: 'already as it was' };
  return [
    `Backup ${id}`,
    ...files.flatMap(({ path, action, kept }) => [`  ${path}: ${DID[action]}`, ...(kept === undefined ? [] : [`    It had changed since. What it held is in ${kept}`])]),
    'Restart the clients to use the old settings.',
  ].join('\n');
}

export function runProtect(command: ProtectCommand, surroundings: Surroundings = {}, hookSource = fileURLToPath(new URL('./domveil-hook.mjs', import.meta.url))): void {
  if (command.action === 'undo') {
    console.log(formatUndone(undoChanges(command.backup, command.backups)));
    return;
  }
  const plan = planProtection(command, surroundings);
  const isApplied = command.action === 'apply';
  if (isApplied && plan.hookProgram !== undefined) {
    // Comes before the settings that point to it, and brings an older one up to date.
    const source = readFileSync(hookSource);
    if (!existsSync(plan.hookProgram) || !readFileSync(plan.hookProgram).equals(source)) replaceFile(plan.hookProgram, source);
  }
  const id = isApplied && plan.changes.length > 0 ? applyChanges(plan.changes, command.backups) : undefined;
  console.log(formatPlan(plan, isApplied));
  if (id === undefined) return;
  const where = command.backups === join(surroundings.home ?? homedir(), '.domveil', 'backups') ? '' : ` --backup-dir ${quote(command.backups)}`;
  console.log(`Changed ${plan.changes.length === 1 ? '1 file' : `${plan.changes.length} files`}. The originals are in ${join(command.backups, id)}`);
  console.log(`Restart the clients to use the new settings. To take it back: domveil protect --undo ${id}${where}`);
}
