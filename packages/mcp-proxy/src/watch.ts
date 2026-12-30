// Shows the audit log as it grows, one line per event.
import { resolve } from 'node:path';
import { owaspCodes } from '@domveil/core';
import { readFlags } from './flags.js';
import { DEFAULT_LOG } from './report.js';
import { printable } from './table.js';
import { followLines, lastLines, type Position } from './tail.js';

export const WATCH_USAGE = `Usage: domveil watch [--audit-log <path>] [--once]

Shows the last 20 events of the audit log, and then new ones as they happen. Stop it with Ctrl+C.

  --audit-log <path>                    log to watch (default: ~/.domveil/audit.jsonl)
  --once                                print the last 20 events and exit`;

export interface WatchOptions {
  readonly log: string;
  readonly once: boolean;
}

export function parseWatchArgs(args: readonly string[]): WatchOptions {
  // The proxies call it --domveil-audit-log.
  const given = readFlags(args, { values: new Set(['--audit-log', '--domveil-audit-log']), switches: new Set(['--once']), command: 'domveil watch' });
  return { log: resolve(given.get('--audit-log') ?? given.get('--domveil-audit-log') ?? DEFAULT_LOG), once: given.has('--once') };
}

type Json = Readonly<Record<string, unknown>>;

const SHOWN = 20;
const HEADINGS = ['TIME', 'SEVERITY', 'OWASP', 'EVENT', 'ORIGIN/TOOL', 'DETAIL'] as const;
/** Fixed, because the lines to come are not known. The last column takes what is left. */
const WIDTHS = [19, 8, 11, 22, 32] as const;
const MAX_DETAIL = 100;
const MIN_DETAIL = 20;
const RESET = '\x1b[0m';
const COLORS: Readonly<Record<string, string>> = { block: '\x1b[31m', warn: '\x1b[33m' };
/** Shown in a column of their own, or of use to programs only. */
const LEFT_OUT = new Set(['ts', 'session', 'event', 'severity', 'owasp', 'seq', 'prevHash', 'hash', 'reason', 'counts', 'instructions', 'enforced', 'digest', 'pinned']);

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Null for lines that are no audit entries. */
export function parseEntry(line: string): Json | null {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  return isObject(value) && typeof value['event'] === 'string' ? value : null;
}

/** Local time, in an order that sorts. */
function timeOf(value: unknown): string {
  const date = new Date(typeof value === 'string' ? value : Number.NaN);
  if (Number.isNaN(date.getTime())) return '-';
  const two = (part: number): string => String(part).padStart(2, '0');
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} ${[date.getHours(), date.getMinutes(), date.getSeconds()].map(two).join(':')}`;
}

/** The field that says most about where it happened: where data was going, else where it came from, else the tool. */
const subjectOf = (entry: Json): string | undefined => ['destination', 'origin', 'tool', 'upstream', 'server', 'preset'].find((name) => typeof entry[name] === 'string' && entry[name] !== '');

function detailOf(entry: Json, subject: string | undefined): string {
  const { counts, instructions, reason, enforced } = entry;
  const parts: string[] = [];
  if (typeof reason === 'string') parts.push(reason);
  if (isObject(counts)) {
    const kinds = Object.entries(counts).map(([kind, count]) => `${String(count)} ${kind}`);
    parts.push(`${kinds.join(', ')}${Number(instructions) > 0 ? ` (${String(instructions)} for an agent)` : ''}`);
  }
  for (const [name, value] of Object.entries(entry)) {
    if (LEFT_OUT.has(name) || name === subject || value === null || value === undefined || value === false || value === 0 || value === '') continue;
    if (Array.isArray(value) ? value.length === 0 : isObject(value)) continue;
    parts.push(value === true ? name : `${name}=${Array.isArray(value) ? value.join('+') : String(value)}`);
  }
  if (enforced === false) parts.push('logged only');
  return parts.join(', ');
}

export interface Look {
  readonly isColored: boolean;
  /** Columns of the terminal, if it is one. */
  readonly width?: number;
}

const row = (cells: readonly string[]): string => cells.map((cell, index) => cell.padEnd(WIDTHS[index] ?? 0)).join('  ').trimEnd();

export const formatHeadings = (): string => row(HEADINGS);

export function formatEntry(entry: Json, { isColored, width }: Look): string {
  const subject = subjectOf(entry);
  const event = String(entry['event']);
  // Entries from before there were tags are classified now.
  const codes = Array.isArray(entry['owasp']) ? entry['owasp'] : owaspCodes(event, entry);
  const severity = typeof entry['severity'] === 'string' ? entry['severity'] : '-';
  const left = width === undefined ? MAX_DETAIL : Math.max(MIN_DETAIL, width - WIDTHS.reduce((sum, each) => sum + each + 2, 0));
  const detail = detailOf(entry, subject);
  const cells = [timeOf(entry['ts']), severity, codes.join(',') || '-', event, subject === undefined ? '-' : String(entry[subject])].map((cell, index) => printable(cell, WIDTHS[index]));
  const line = row([...cells, detail === '' ? '-' : printable(detail, left)]);
  const color = isColored ? COLORS[severity] : undefined;
  return color === undefined ? line : `${color}${line}${RESET}`;
}

export async function runWatch({ log, once }: WatchOptions): Promise<void> {
  const { stdout } = process;
  const isColored = stdout.isTTY && !process.env['NO_COLOR'];
  // The terminal may be resized while this runs.
  const print = (entry: Json): void => console.log(formatEntry(entry, { isColored, ...(stdout.isTTY ? { width: stdout.columns } : {}) }));

  let position: Position = { offset: 0 };
  let recent: readonly Json[] = [];
  try {
    const { found, end } = lastLines(log, SHOWN, parseEntry);
    recent = found;
    position = end;
    if (found.length === 0) console.error(`domveil: no events in ${printable(log)} yet`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    console.error(`domveil: no audit log at ${printable(log)} yet; it is created by the first session`);
  }
  if (recent.length > 0 || !once) console.log(formatHeadings());
  recent.forEach(print);
  if (once) return;

  await new Promise<void>((resolve, reject) => {
    const follower = followLines(log, position, (line) => {
      const entry = parseEntry(line);
      if (entry) print(entry);
    }, true);
    const stop = (): void => {
      follower.stop();
      resolve();
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    // Whoever was reading has gone, as "head" does.
    stdout.on('error', (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EPIPE') reject(error);
      process.exit(0);
    });
  });
}
