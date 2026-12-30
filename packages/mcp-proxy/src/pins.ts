// Remembers what every tool looked like when it was first offered, because a server can change a tool after the user
// has agreed to it. Pages offer tools too, but those are different on every page and are judged on their own.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { mapStrings, redactSecrets, type ToolSchema } from '@domveil/core';
import type { Audit } from './audit.js';
import { canonicalJson, withLock } from './auditChain.js';
import { sanitizeToolText } from './sanitize.js';

export const DEFAULT_PINS = join(homedir(), '.domveil', 'tool-pins.json');

type Part = 'description' | 'inputSchema';

export interface Definition {
  /** SHA-256 over the canonical JSON of `{ name, description, inputSchema }`, exactly as the server sent them. */
  readonly digest: string;
  readonly parts: Readonly<Record<Part, string>>;
  /** For whoever has to decide about a change. Scrubbed, and cut if it is long. */
  readonly description: string;
  /** The same for the schema, as JSON. Missing in older pins, and if it is very long. */
  readonly schema?: string;
  readonly seenAt: string;
}

export interface Pin extends Definition {
  /** What the server offers now, when that is not what was pinned. */
  readonly pending?: Definition;
}

type ServerPins = ReadonlyMap<string, Pin>;
export type PinStore = ReadonlyMap<string, ServerPins>;

export interface Pins {
  readonly server: string;
  /** Pins new tools and returns the names of those that are not what they were. */
  vet(tools: readonly ToolSchema[]): ReadonlySet<string>;
  /** "unlisted" until `vet` has seen the tool. Notices approvals from another terminal. */
  state(tool: string): 'unlisted' | 'trusted' | 'changed';
}

const VERSION = 1;
const MAX_DESCRIPTION = 2000;
const MAX_SCHEMA = 20_000;

const sha256 = (value: unknown): string => createHash('sha256').update(canonicalJson(value)).digest('hex');

export function toolDigest({ name, description, inputSchema }: ToolSchema): string {
  return sha256({ name, description, inputSchema });
}

function define(tool: ToolSchema): Definition {
  const clean = (text: string): string => redactSecrets(sanitizeToolText(text).text);
  const description = clean(String(tool.description ?? ''));
  const schema = JSON.stringify(mapStrings(tool.inputSchema ?? null, clean));
  return {
    digest: toolDigest(tool),
    parts: { description: sha256({ is: tool.description }), inputSchema: sha256({ is: tool.inputSchema }) },
    description: description.length > MAX_DESCRIPTION ? `${description.slice(0, MAX_DESCRIPTION)}…` : description,
    ...(schema.length > MAX_SCHEMA ? {} : { schema }),
    seenAt: new Date().toISOString(),
  };
}

export const changedParts = (pin: Definition, now: Definition): Part[] =>
  (['description', 'inputSchema'] as const).filter((part) => pin.parts[part] !== now.parts[part]);

// --- The file ---

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

const isDefinition = (value: unknown): value is Definition =>
  isObject(value) &&
  /^[0-9a-f]{64}$/.test(String(value['digest'])) &&
  isObject(value['parts']) &&
  typeof value['description'] === 'string' &&
  (value['schema'] === undefined || typeof value['schema'] === 'string') &&
  typeof value['seenAt'] === 'string' &&
  (value['pending'] === undefined || isDefinition(value['pending']));

/** Throws on anything unexpected: starting over would trust every tool again. */
export function readPins(path: string): PinStore {
  if (!existsSync(path)) return new Map();
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  const servers = isObject(value) && value['version'] === VERSION && isObject(value['servers']) ? Object.entries(value['servers']) : null;
  if (!servers?.every(([, tools]) => isObject(tools) && Object.values(tools).every(isDefinition))) {
    throw new Error(`${path} is not a pin file of this version of domveil. Repair it, or move it away to trust every tool anew`);
  }
  return new Map(servers.map(([server, tools]) => [server, new Map(Object.entries(tools as Record<string, Pin>))]));
}

function writePins(path: string, store: PinStore): void {
  const servers = Object.fromEntries([...store].map(([server, tools]) => [server, Object.fromEntries(tools)]));
  // Readers never see half a file.
  const temporary = `${path}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify({ version: VERSION, servers }, null, 2)}\n`, { mode: 0o600 });
  renameSync(temporary, path);
}

/** `change` gets the current pins of the server and returns the new ones, or null to leave the file as it is. */
function updatePins(path: string, server: string, change: (pins: ServerPins) => ServerPins | null): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  withLock(path, () => {
    const store = readPins(path);
    const next = change(store.get(server) ?? new Map());
    if (next) writePins(path, new Map([...new Map(store).set(server, next)].filter(([, tools]) => tools.size > 0)));
  });
}

// --- Judging a listing ---

interface Comparison {
  readonly pins: ServerPins;
  readonly added: readonly string[];
  readonly changed: ReadonlyMap<string, Definition>;
  /** Whether `pins` differs from what was there. */
  readonly dirty: boolean;
}

function compare(known: ServerPins, offered: readonly (readonly [string, Definition])[]): Comparison {
  const pins = new Map(known);
  const added: string[] = [];
  const changed = new Map<string, Definition>();
  let isCompleted = false;
  for (const [name, now] of offered) {
    const pin = pins.get(name);
    if (!pin) {
      pins.set(name, now);
      added.push(name);
    } else if (pin.digest !== now.digest) changed.set(name, now);
    else if (pin.schema === undefined && now.schema !== undefined) {
      // The same tool as ever, but the next change can be shown.
      pins.set(name, { ...pin, schema: now.schema });
      isCompleted = true;
    }
  }
  let dirty = added.length > 0 || isCompleted;
  for (const name of new Set(offered.map(([offeredName]) => offeredName))) {
    const { pending, ...pin } = pins.get(name)!;
    // A name that is offered twice counts as changed if either is.
    const now = changed.get(name);
    if (pending?.digest === now?.digest) continue;
    pins.set(name, now ? { ...pin, pending: now } : pin);
    dirty = true;
  }
  return { pins, added, changed, dirty };
}

export interface PinOptions {
  readonly path: string;
  readonly server: string;
  readonly audit: Audit;
  /** For what audit mode only logs. */
  readonly verdict: Audit;
  /** Tells the user, who has to decide. Called once per change. */
  readonly onChange?: (tool: string, parts: readonly Part[]) => void;
}

export function createPins({ path, server, audit, verdict, onChange }: PinOptions): Pins {
  // A broken file should stop the start, not the first call.
  readPins(path);
  const listed = new Set<string>();
  const changed = new Map<string, string>();
  const reported = new Set<string>();

  return {
    server,

    vet(tools) {
      const offered = tools.map((tool) => [tool.name, define(tool)] as const);
      const known = readPins(path).get(server) ?? new Map<string, Pin>();
      let result = compare(known, offered);
      if (result.dirty) {
        updatePins(path, server, (current) => {
          result = compare(current, offered);
          return result.dirty ? result.pins : null;
        });
      }
      for (const [name] of offered) {
        listed.add(name);
        changed.delete(name);
      }
      for (const name of result.added) audit('tool-pinned', { server, tool: name, digest: result.pins.get(name)!.digest });
      for (const [name, now] of result.changed) {
        changed.set(name, now.digest);
        const key = JSON.stringify([name, now.digest]);
        if (reported.has(key)) continue;
        reported.add(key);
        const pin = result.pins.get(name)!;
        const parts = changedParts(pin, now);
        verdict('tool-rug-pull', { server, tool: name, changed: parts, pinned: pin.digest, digest: now.digest });
        onChange?.(name, parts);
      }
      return new Set(result.changed.keys());
    },

    state(tool) {
      if (!listed.has(tool)) return 'unlisted';
      const digest = changed.get(tool);
      if (digest === undefined) return 'trusted';
      const pin = readPins(path).get(server)?.get(tool);
      if (pin && pin.digest !== digest) return 'changed';
      changed.delete(tool);
      return 'trusted';
    },
  };
}

// --- domveil pins ---

export const PINS_USAGE = `Usage: domveil pins list [--json]                  show pinned tools, and what changed
       domveil pins diff [server] [tool] [--json]   show what exactly changed, and what about it needs a close look
       domveil pins approve <server> [tool]         accept the changes of a server, or of one of its tools
       domveil pins reset <server>                  forget a server, and trust what it offers next

  --domveil-pins <path>                 pin file (default: ~/.domveil/tool-pins.json)

A server is named as in the list, or without the part after "#" when that is clear.`;

export type PinsCommand =
  | { readonly action: 'list'; readonly path: string; readonly json: boolean }
  | { readonly action: 'diff'; readonly path: string; readonly server?: string; readonly tool?: string; readonly json: boolean }
  | { readonly action: 'approve'; readonly path: string; readonly server: string; readonly tool?: string }
  | { readonly action: 'reset'; readonly path: string; readonly server: string };

export function parsePinsArgs(args: readonly string[]): PinsCommand {
  const words: string[] = [];
  let path = DEFAULT_PINS;
  let json = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (arg === '--json') json = true;
    else if (arg === '--domveil-pins' || arg.startsWith('--domveil-pins=')) {
      const value = arg === '--domveil-pins' ? args[(index += 1)] : arg.slice('--domveil-pins='.length);
      if (!value) throw new Error('--domveil-pins needs a value');
      path = value;
    } else if (arg.startsWith('-')) throw new Error(`unknown option: ${arg}; see domveil pins --help`);
    else words.push(arg);
  }
  path = resolve(path);
  const [action, server, tool, ...rest] = words;
  if (action === 'list' && server === undefined) return { action, path, json };
  if (action === 'diff' && rest.length === 0) return { action, path, ...(server === undefined ? {} : { server }), ...(tool === undefined ? {} : { tool }), json };
  if (!json && rest.length === 0 && server !== undefined) {
    if (action === 'approve') return { action, path, server, ...(tool === undefined ? {} : { tool }) };
    if (action === 'reset' && tool === undefined) return { action, path, server };
  }
  throw new Error('expected list, diff [server] [tool], approve <server> [tool] or reset <server>; see domveil pins --help');
}

export function findServer(store: PinStore, wanted: string): string {
  if (store.has(wanted)) return wanted;
  const matches = [...store.keys()].filter((id) => id.replace(/#[0-9a-f]{8}$/, '') === wanted);
  if (matches.length === 1) return matches[0]!;
  const names = matches.length > 1 ? matches : [...store.keys()];
  throw new Error(`${matches.length > 1 ? 'several servers are' : 'no server is'} called "${wanted}"${names.length > 0 ? `; choose from ${names.join(', ')}` : ', and nothing is pinned yet'}`);
}

/** Returns the names of the tools whose change is accepted now. */
export function approvePins(path: string, wanted: string, tool?: string): { readonly server: string; readonly tools: readonly string[] } {
  const server = findServer(readPins(path), wanted);
  let tools: string[] = [];
  updatePins(path, server, (pins) => {
    if (tool !== undefined && !pins.has(tool)) throw new Error(`${server} has no pinned tool "${tool}"`);
    tools = [...pins].filter(([name, { pending }]) => pending && (tool === undefined || name === tool)).map(([name]) => name);
    if (tools.length === 0) throw new Error(`nothing to approve: ${tool ?? server} is what it was when it was pinned`);
    return new Map([...pins].map(([name, pin]) => [name, tools.includes(name) ? pin.pending! : pin]));
  });
  return { server, tools };
}

export function resetPins(path: string, wanted: string): { readonly server: string; readonly tools: number } {
  const server = findServer(readPins(path), wanted);
  let tools = 0;
  updatePins(path, server, (pins) => {
    tools = pins.size;
    return new Map();
  });
  return { server, tools };
}
