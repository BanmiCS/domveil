// What a browser session tells the other tools of the same agent: that it has seen something it may be acting on.
import { owaspCodes, type OwaspCode } from './owasp.js';
import { MIN_SMUGGLED_CHARS } from './patterns.js';

export interface TaintRecord {
  /** The domveil session that saw it last. */
  readonly sessionId: string;
  readonly taintedAt: string;
  readonly expiresAt: string;
  /** Where it came from, as far as that is known. */
  readonly origins: readonly string[];
  readonly reasons: readonly TaintReason[];
  readonly owaspCodes: readonly OwaspCode[];
  /** Files that an agent wrote since then, or directories if there are too many. What is in them may come from the page. */
  readonly writtenPaths?: readonly string[];
}

export type TaintReason =
  | 'sensitive-origin'
  | 'hidden-content'
  | 'injection-in-output'
  | 'poisoned-tool'
  | 'tool-rug-pull'
  | 'blocked-exfiltration'
  | 'tainted-upload';

type Fields = Readonly<Record<string, unknown>>;

export interface Taint {
  readonly reason: TaintReason;
  readonly origin?: string;
  readonly codes: readonly OwaspCode[];
}

const MAX_ORIGINS = 50;
/** Forgetting some would let them run. With more than this, everything counts as written. */
const MAX_WRITTEN = 5000;
const EVERYTHING = '/';

const REASONS: Readonly<Record<string, TaintReason>> = {
  'origin-tainted': 'sensitive-origin',
  'dom-stripped': 'hidden-content',
  'output-sanitized': 'injection-in-output',
  'injection-found': 'injection-in-output',
  'tool-scrubbed': 'poisoned-tool',
  'tool-quarantined': 'poisoned-tool',
  'webmcp-blocked': 'poisoned-tool',
  'tool-rug-pull': 'tool-rug-pull',
  'egress-blocked': 'blocked-exfiltration',
};

/** Null for events that say nothing about what the agent has read, such as a tool that the user's own policy blocks. */
export function taintOf(event: string, fields: Fields = {}): Taint | null {
  const reason = Object.hasOwn(REASONS, event) ? REASONS[event]! : event === 'action-blocked' && fields['reason'] === 'tainted-upload' ? 'tainted-upload' : null;
  if (reason === null) return null;
  // Every other page has hidden text or a stray invisible character. That must not lock up the user's shell.
  if (reason === 'hidden-content' && !(Number(fields['instructions']) > 0)) return null;
  if ('unicode' in fields && !(Number(fields['redacted']) > 0) && !(Number(fields['unicode']) >= MIN_SMUGGLED_CHARS)) return null;
  // The destination of a blocked request is where the data would have gone, not where the instruction came from.
  const { origin } = fields;
  return { reason, codes: owaspCodes(event, fields), ...(typeof origin === 'string' && origin !== 'null' ? { origin } : {}) };
}

export const isLive = (record: TaintRecord, now: number): boolean => Date.parse(record.expiresAt) > now;

const union = <T>(first: readonly T[], second: readonly T[]): T[] => [...new Set([...first, ...second])];

export interface Moment {
  readonly sessionId: string;
  readonly now: number;
  readonly ttlMs: number;
}

/** Adds to a record that still counts, and replaces one that does not. */
export function mergeTaint(before: TaintRecord | null, { reason, origin, codes }: Taint, { sessionId, now, ttlMs }: Moment): TaintRecord {
  const live = before && isLive(before, now) ? before : null;
  return {
    sessionId,
    taintedAt: live?.taintedAt ?? new Date(now).toISOString(),
    expiresAt: new Date(Math.max(now + ttlMs, live ? Date.parse(live.expiresAt) : 0)).toISOString(),
    origins: union(live?.origins ?? [], origin === undefined ? [] : [origin]).slice(-MAX_ORIGINS),
    reasons: union(live?.reasons ?? [], [reason]),
    owaspCodes: union(live?.owaspCodes ?? [], codes).sort(),
    ...(live?.writtenPaths ? { writtenPaths: live.writtenPaths } : {}),
  };
}

export function addWritten(record: TaintRecord, paths: readonly string[]): TaintRecord {
  const all = union(record.writtenPaths ?? [], paths);
  return { ...record, writtenPaths: all.length > MAX_WRITTEN || all.includes(EVERYTHING) ? [EVERYTHING] : all };
}

/** Whether a path is one of these, or in one of these directories. "/x/*" stands for what is right in "/x", "/x/**" for all of it. */
export function isAmong(paths: Iterable<string>, path: string): boolean {
  // The usual file systems of macOS ignore case.
  const wanted = path.toLowerCase();
  for (const each of paths) {
    const known = each.toLowerCase();
    if (known === EVERYTHING || wanted === known || wanted.startsWith(`${known}/`)) return true;
    if (known.endsWith('/**') && (wanted === known.slice(0, -3) || wanted.startsWith(known.slice(0, -2)))) return true;
    if (known.endsWith('/*') && wanted.startsWith(known.slice(0, -1)) && !wanted.slice(known.length - 1).includes('/')) return true;
  }
  return false;
}

const isList = (value: unknown): value is string[] => Array.isArray(value) && value.every((item) => typeof item === 'string');

/** Null for anything that is no record. */
export function parseTaintRecord(value: unknown): TaintRecord | null {
  if (typeof value !== 'object' || value === null) return null;
  const { sessionId, taintedAt, expiresAt, origins, reasons, owaspCodes: codes, writtenPaths } = value as Record<string, unknown>;
  const isTime = (time: unknown): boolean => typeof time === 'string' && !Number.isNaN(Date.parse(time));
  return typeof sessionId === 'string' && isTime(taintedAt) && isTime(expiresAt) && isList(origins) && isList(reasons) && isList(codes) && (writtenPaths === undefined || isList(writtenPaths)) ? (value as TaintRecord) : null;
}
