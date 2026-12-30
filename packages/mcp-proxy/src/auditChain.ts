// Links the entries of the audit log, so that changing or removing one shows. There is no key involved: whoever can
// write the log can also rebuild the whole chain. Ship the log elsewhere (webhook) if that is a concern.
import { createHash } from 'node:crypto';
import { closeSync, createReadStream, existsSync, fstatSync, ftruncateSync, openSync, readFileSync, readSync, renameSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs';
import { once } from 'node:events';
import { onLine } from './lines.js';

export interface ChainLink {
  /** 1 for the first entry of a file. */
  readonly seq: number;
  /** `hash` of the entry before. For the first entry, the hash of whatever the file held before, or zeros. */
  readonly prevHash: string;
  /** SHA-256 over the canonical JSON of the entry without this field. */
  readonly hash: string;
}

type Json = Readonly<Record<string, unknown>>;
type Head = Pick<ChainLink, 'seq' | 'hash'>;

const GENESIS = '0'.repeat(64);
const TAIL_BYTES = 16 * 1024;
const LOCK_WAIT_MS = 5000;
/** Nobody holds the lock for more than a moment, so an old one was left behind by a crash. */
const LOCK_STALE_MS = 3000;

/** Holds the last link, because entries cut off the end leave no other trace. */
export const headPath = (log: string): string => `${log}.head`;

/** JSON with sorted keys, as it reads after a round trip through the file. */
export function canonicalJson(value: unknown): string {
  const sorted = (child: unknown): unknown => {
    if (Array.isArray(child)) return child.map(sorted);
    if (typeof child !== 'object' || child === null) return child;
    // Entries rather than an object: integer-like keys would otherwise jump the queue.
    return Object.entries(child).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, item]) => [key, sorted(item)]);
  };
  return JSON.stringify(sorted(JSON.parse(JSON.stringify(value))));
}

function hashEntry(entry: Json): string {
  const { hash: _, ...content } = entry;
  return createHash('sha256').update(canonicalJson(content)).digest('hex');
}

const isLink = (value: unknown): value is Json & ChainLink =>
  typeof value === 'object' &&
  value !== null &&
  Number.isSafeInteger((value as Json)['seq']) &&
  typeof (value as Json)['prevHash'] === 'string' &&
  typeof (value as Json)['hash'] === 'string';

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const pause = new Int32Array(new SharedArrayBuffer(4));

/** For a file that several processes read, change and write back, such as the log, where each entry depends on the one before. */
export function withLock<T>(path: string, action: () => T): T {
  const lock = `${path}.lock`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      closeSync(openSync(lock, 'wx', 0o600));
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    const held = statSync(lock, { throwIfNoEntry: false });
    if (held && Date.now() - held.mtimeMs > LOCK_STALE_MS) {
      // Renaming succeeds for one process only, so two of them cannot both clear it.
      const aside = `${lock}.${process.pid}`;
      try {
        renameSync(lock, aside);
        rmSync(aside);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      continue;
    }
    if (Date.now() > deadline) throw new Error(`cannot write ${path}: ${lock} is held by another process`);
    Atomics.wait(pause, 0, 0, 1 + Math.random() * 4);
  }
  try {
    return action();
  } finally {
    rmSync(lock, { force: true });
  }
}

/** The last line of the file, without reading the rest of it. */
function lastLine(file: number, size: number): string {
  for (let length = Math.min(TAIL_BYTES, size); ; length = Math.min(length * 4, size)) {
    const tail = Buffer.alloc(length);
    readSync(file, tail, 0, length, size - length);
    const text = tail.toString('utf8').trimEnd();
    const start = text.lastIndexOf('\n');
    if (start !== -1 || length === size) return text.slice(start + 1);
  }
}

function endsLine(file: number, size: number): boolean {
  const byte = Buffer.alloc(1);
  return size === 0 || (readSync(file, byte, 0, 1, size - 1) === 1 && byte[0] === 0x0a);
}

function readHead(log: string): Head | null {
  const path = headPath(log);
  const head = existsSync(path) ? parse(readFileSync(path, 'utf8')) : null;
  return typeof head === 'object' && head !== null && Number.isSafeInteger((head as Json)['seq']) && typeof (head as Json)['hash'] === 'string'
    ? (head as Head)
    : null;
}

/** Where the next entry of this file attaches. */
function currentHead(log: string, file: number, size: number): Head {
  // An emptied or rotated log starts over.
  if (size === 0) return { seq: 0, hash: GENESIS };
  const last = parse(lastLine(file, size));
  const stored = readHead(log);
  // If the end of the file is missing, continue after what is known to have been there, so that the gap shows.
  if (stored && (!isLink(last) || stored.seq > last.seq)) return stored;
  if (isLink(last)) return { seq: last.seq, hash: last.hash };
  // Entries written before there was a chain.
  return { seq: 0, hash: createHash('sha256').update(`${readFileSync(log, 'utf8').replace(/\n$/, '')}\n`).digest('hex') };
}

/** What is wrong with the end of a log, without reading the rest of it. Null if nothing is, or if there is no log yet. */
export function tailProblem(log: string): string | null {
  const stats = statSync(log, { throwIfNoEntry: false });
  if (stats && !stats.isFile()) return `${log} is no regular file, so its entries cannot be linked`;
  if (!stats && !existsSync(headPath(log))) return null;
  // Somebody else may be between writing the entry and its link.
  return withLock(log, () => {
    const stored = readHead(log);
    const size = statSync(log, { throwIfNoEntry: false })?.size ?? 0;
    if (size === 0) return stored === null ? null : `${log} was emptied or removed: ${stored.seq} ${stored.seq === 1 ? 'entry is' : 'entries are'} missing`;
    const file = openSync(log, 'r');
    try {
      const text = lastLine(file, size);
      const last = parse(text);
      // From before there was a chain.
      if (!isLink(last)) return stored === null && last !== null ? null : `the last line of ${log} is no entry any more`;
      if (hashEntry(last) !== last.hash) return `the last entry of ${log} was changed`;
      if (stored === null) return `${headPath(log)} is missing, so nobody can tell if the end of the log was cut off`;
      // A crash between the two writes leaves one entry too many.
      return (stored.seq === last.seq && stored.hash === last.hash) || (last.seq === stored.seq + 1 && last.prevHash === stored.hash) ? null : `the end of ${log} does not match the last entry that domveil wrote`;
    } finally {
      closeSync(file);
    }
  });
}

/** For `requireAuditIntegrity`: throws unless the log can be linked and its whole chain holds. */
export async function requireIntactLog(log: string): Promise<void> {
  const problem = tailProblem(log) ?? (existsSync(log) ? (await verifyChain(log)).problem : undefined);
  if (problem) throw new Error(`the policy says "requireAuditIntegrity", but ${typeof problem === 'string' ? problem : `line ${problem.line} of ${log} is broken: ${problem.problem}`}. Keep the file as evidence: move it away together with ${headPath(log)}, and a new one is started`);
}

/** Appends one entry as a line of JSON. */
export function appendChained(log: string, entry: Json): void {
  withLock(log, () => {
    const file = openSync(log, 'a+', 0o600);
    try {
      const { size } = fstatSync(file);
      const head = currentHead(log, file, size);
      const content = { ...entry, seq: head.seq + 1, prevHash: head.hash };
      const link: Json & ChainLink = { ...content, hash: hashEntry(content) };
      // A line that was cut off by a crash must not swallow this one.
      const line = Buffer.from(`${endsLine(file, size) ? '' : '\n'}${JSON.stringify(link)}\n`);
      if (writeSync(file, line) !== line.length) {
        ftruncateSync(file, size);
        throw new Error(`cannot write the audit log: ${log} accepted only part of an entry`);
      }
      writeFileSync(headPath(log), JSON.stringify({ seq: link.seq, hash: link.hash }), { mode: 0o600 });
    } finally {
      closeSync(file);
    }
  });
}

export interface ChainProblem {
  /** Line in the file, counted from 1. */
  readonly line: number;
  readonly problem: string;
}

export interface ChainReport {
  readonly log: string;
  readonly intact: boolean;
  /** Entries covered by the chain. */
  readonly entries: number;
  /** Lines from before there was a chain. They are only protected as a whole. */
  readonly unchained: number;
  /** False without the `.head` file, for example for a copy: entries missing from the end cannot be noticed then. */
  readonly endChecked: boolean;
  readonly problem?: ChainProblem;
}

/** Stops at the first problem: after it, nothing in the file proves anything. */
export async function verifyChain(log: string): Promise<ChainReport> {
  const before = createHash('sha256');
  let line = 0;
  let entries = 0;
  let unchained = 0;
  let last: Head = { seq: 0, hash: GENESIS };
  let problem: ChainProblem | undefined;
  const fail = (text: string, at = line): void => {
    problem ??= { line: at, problem: text };
  };
  const UNREADABLE = 'not an entry any more: changed or cut off';

  const read = (text: string): void => {
    line += 1;
    if (problem) return;
    const entry = parse(text);
    if (entries === 0 && !isLink(entry)) {
      unchained += 1;
      before.update(`${text}\n`);
      return;
    }
    if (!isLink(entry)) return fail(entry === null ? 'not valid JSON: changed or cut off' : 'has no chain fields: inserted, or they were removed');
    // The chain starts at 1, so lines above a later entry are not older than the chain but damaged parts of it.
    if (entries === 0 && unchained > 0 && entry.seq > 1) return fail(UNREADABLE, Math.max(1, line - entry.seq + 1));
    const expected = entries === 0 ? { seq: 0, hash: unchained === 0 ? GENESIS : before.digest('hex') } : last;
    // The hash covers what the line means. A repeated key or a stray space changes the line without changing that.
    if (hashEntry(entry) !== entry.hash || JSON.stringify(entry) !== text) return fail(`entry ${entry.seq} was changed: its content does not match its hash`);
    if (entry.seq > expected.seq + 1) {
      const missing = entry.seq - expected.seq - 1;
      return fail(`${missing} ${missing === 1 ? 'entry' : 'entries'} missing before this line (${expected.seq + 1} to ${entry.seq - 1})`);
    }
    if (entry.seq !== expected.seq + 1) return fail(`entry ${entry.seq} is out of order: expected ${expected.seq + 1}`);
    if (entry.prevHash !== expected.hash) {
      return fail(entries === 0 && unchained > 0 ? 'the older entries above this line were changed' : `entry ${entry.seq} does not follow from the line above`);
    }
    entries += 1;
    last = { seq: entry.seq, hash: entry.hash };
  };

  // Not trimmed and not filtered: a blank line in the middle is a change too.
  const stream = createReadStream(log);
  const flush = onLine(stream, read, { raw: true });
  await once(stream, 'end');
  flush();

  const head = readHead(log);
  // One entry too many is what a crash between the two writes leaves, and only a valid entry gets this far.
  if (!problem && head && entries === 0 && unchained > 0) fail(UNREADABLE, Math.max(1, unchained - head.seq + 1));
  if (!problem && head && (head.seq > last.seq || (head.seq === last.seq && head.hash !== last.hash))) {
    line += 1;
    const missing = head.seq - last.seq;
    fail(missing > 0 ? `${missing} ${missing === 1 ? 'entry' : 'entries'} missing from the end (${last.seq + 1} to ${head.seq})` : 'the end does not match the last entry that domveil wrote');
  }
  return { log, intact: problem === undefined, entries, unchained, endChecked: head !== null, ...(problem ? { problem } : {}) };
}
