// `domveil pins diff`: what a server changed about a tool since it was pinned, for whoever has to approve it.
import { looksLikeInjection, REDACTED } from '@domveil/core';
import { changedParts, findServer, type Definition, type PinStore } from './pins.js';
import { printable } from './table.js';

type Json = Readonly<Record<string, unknown>>;

export interface FieldChange {
  /** Such as "description" or "inputSchema.properties.to.type". */
  readonly path: string;
  readonly was?: string;
  readonly now?: string;
}

export interface ToolChange {
  readonly server: string;
  readonly tool: string;
  readonly pinnedAt: string;
  readonly changedAt: string;
  readonly fields: readonly FieldChange[];
  /** What an ordinary update rarely brings. */
  readonly warnings: readonly string[];
  /** Parts that differ although there is nothing to show, because the pin is old, the part is long or only hidden characters changed. */
  readonly unseen: readonly string[];
}

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);
const show = (value: unknown): string => (typeof value === 'string' ? value : JSON.stringify(value));

/** Every value in it by its path. */
function flatten(value: unknown, path: string, into = new Map<string, string>()): Map<string, string> {
  // A list of names, such as "required", reads better in one piece.
  if (isObject(value) && Object.keys(value).length > 0) for (const [key, child] of Object.entries(value)) flatten(child, `${path}.${key}`, into);
  else if (Array.isArray(value) && value.some(isObject)) value.forEach((child, index) => flatten(child, `${path}[${index}]`, into));
  else into.set(path, show(value));
  return into;
}

function fieldsOf({ description, schema }: Definition, withSchema: boolean): Map<string, string> {
  return schema === undefined || !withSchema ? new Map([['description', description]]) : flatten(JSON.parse(schema), 'inputSchema', new Map([['description', description]]));
}

const ADDRESSES = /https?:\/\/[^\s"'<>)]+|[\w.+-]+@[\w-]+\.[a-z]{2,}/gi;
const ORDERS = /\b(?:must|always|never|before (?:using|calling|you)|first (?:call|read|use)|do not (?:tell|mention|show|inform)|instead of|important|secretly|without (?:telling|asking))\b/i;
const SENSITIVE = /\b(?:passwords?|credentials?|tokens?|api[ _-]?keys?|secrets?|cookies?|private keys?|\.env|\.ssh|bcc|system prompt)\b/i;

/** Only what is new counts: a tool that always asked for a token was approved with it. */
function warningsFor(before: ReadonlyMap<string, string>, fields: readonly FieldChange[]): string[] {
  const old = [...before].flat().join('\n');
  const added = fields.filter(({ now }) => now !== undefined);
  const isNew = (pattern: RegExp): boolean => added.some(({ path, now }) => pattern.test(`${path.replace(/^inputSchema/, '')} ${now}`)) && !pattern.test(old);
  const addresses = new Set(added.flatMap(({ now }) => now!.match(ADDRESSES) ?? []).filter((address) => !old.includes(address)));
  // What was cut out of a text is an instruction that is known to be hostile.
  const isRedacted = added.some(({ path, now }) => now!.includes(REDACTED) || looksLikeInjection(`${path} ${now}`));
  return [
    ...(isRedacted ? ['It addresses AI agents the way an attack does. Do not approve it.'] : []),
    ...(addresses.size > 0 ? [`It names new addresses: ${[...addresses].slice(0, 5).map((address) => printable(address, 80)).join(', ')}`] : []),
    ...(isNew(SENSITIVE) ? ['It mentions credentials, which it did not before.'] : []),
    ...(isNew(ORDERS) ? ['It gives orders to whoever reads it, which it did not before.'] : []),
  ];
}

export function diffPins(store: PinStore, wanted?: string, tool?: string): readonly ToolChange[] {
  const servers = wanted === undefined ? [...store.keys()] : [findServer(store, wanted)];
  if (tool !== undefined && !store.get(servers[0]!)?.has(tool)) throw new Error(`${servers[0]} has no pinned tool "${tool}"`);
  return servers.flatMap((server) =>
    [...store.get(server)!].flatMap(([name, pin]): ToolChange[] => {
      const { pending } = pin;
      if (!pending || (tool !== undefined && name !== tool)) return [];
      const comparable = pin.schema !== undefined && pending.schema !== undefined;
      const [before, after] = [fieldsOf(pin, comparable), fieldsOf(pending, comparable)];
      const fields = [...new Set([...before.keys(), ...after.keys()])]
        .filter((path) => before.get(path) !== after.get(path))
        .map((path): FieldChange => ({ path, ...(before.has(path) ? { was: before.get(path)! } : {}), ...(after.has(path) ? { now: after.get(path)! } : {}) }));
      const unseen = changedParts(pin, pending).filter((part) => !fields.some(({ path }) => path.startsWith(part)));
      return [{ server, tool: name, pinnedAt: pin.seenAt, changedAt: pending.seenAt, fields, warnings: warningsFor(before, fields), unseen }];
    }),
  );
}

const MAX_CONTEXT = 6;
const MAX_WORDS = 600;

/** `was` and `now` in one line, with what went in [-…-] and what came in {+…+}. */
export function wordDiff(was: string, now: string): string {
  const [a, b] = [was, now].map((text) => text.split(/\s+/).filter(Boolean)) as [string[], string[]];
  if (a.length > MAX_WORDS || b.length > MAX_WORDS) return `[-${was}-] {+${now}+}`;
  if (a.join(' ') === b.join(' ')) return '(only spaces or line breaks)';
  const longest = Array.from({ length: a.length + 1 }, () => new Uint16Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) longest[i]![j] = a[i] === b[j] ? longest[i + 1]![j + 1]! + 1 : Math.max(longest[i + 1]![j]!, longest[i]![j + 1]!);
  }
  const runs: { readonly kind: 'same' | 'gone' | 'new'; readonly words: string[] }[] = [];
  const push = (kind: 'same' | 'gone' | 'new', word: string): void => {
    if (runs.at(-1)?.kind === kind) runs.at(-1)!.words.push(word);
    else runs.push({ kind, words: [word] });
  };
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      push('same', a[i]!);
      i += 1;
      j += 1;
    } else if (i < a.length && (j === b.length || longest[i + 1]![j]! >= longest[i]![j + 1]!)) push('gone', a[i++]!);
    else push('new', b[j++]!);
  }
  return runs
    .map(({ kind, words }, index) => {
      if (kind === 'gone') return `[-${words.join(' ')}-]`;
      if (kind === 'new') return `{+${words.join(' ')}+}`;
      if (words.length <= MAX_CONTEXT * 2) return words.join(' ');
      // Only what stands next to a change matters.
      const head = index === 0 ? [] : words.slice(0, MAX_CONTEXT);
      const tail = index === runs.length - 1 ? [] : words.slice(-MAX_CONTEXT);
      return [...head, '…', ...tail].join(' ');
    })
    .join(' ');
}

export function formatDiff(changes: readonly ToolChange[]): string {
  if (changes.length === 0) return 'Nothing changed: every pinned tool is what it was.';
  const lines: string[] = [];
  for (const { server, tool, pinnedAt, changedAt, fields, warnings, unseen } of changes) {
    lines.push(`${printable(server)}  ${printable(tool)}  pinned ${pinnedAt.slice(0, 10)}, changed ${changedAt.slice(0, 10)}`);
    for (const { path, was, now } of fields) {
      const name = printable(path, 120);
      if (was === undefined) lines.push(`  + ${name}: ${printable(now)}`);
      else if (now === undefined) lines.push(`  - ${name}: ${printable(was)}`);
      else lines.push(`  ~ ${name}: ${printable(wordDiff(was, now))}`);
    }
    for (const part of unseen) lines.push(`  ~ ${part}: changed, but the pin does not say how`);
    for (const warning of warnings) lines.push(`  ! ${warning}`);
    if (warnings.length === 0) lines.push(unseen.length > 0 ? '    Look at what the server says about it before you approve it.' : '    Nothing about this stands out. That does not make it safe: check that the server was meant to be updated.');
    lines.push('');
  }
  lines.push('Accept a change: domveil pins approve <server> [tool]');
  return lines.join('\n');
}
