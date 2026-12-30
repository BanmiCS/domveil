import { createReadStream } from 'node:fs';
import { once } from 'node:events';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { OWASP_AGENTIC, owaspCodes, type OwaspCode } from '@domveil/core';
import { verifyChain, type ChainReport } from './auditChain.js';
import { onLine } from './lines.js';
import { printable } from './table.js';

export interface ReportOptions {
  readonly log: string;
  readonly json: boolean;
  /** Check the hash chain instead of summarizing. */
  readonly verify?: true;
}

type Counts = Readonly<Record<string, number>>;

export interface Report {
  readonly log: string;
  readonly from: string | null;
  readonly to: string | null;
  readonly sessions: number;
  readonly toolCalls: number;
  /** Hidden or hostile content removed, by category. */
  readonly stripped: Counts;
  /** Requests stopped by the egress wall, by reason. */
  readonly blockedExfiltration: Counts;
  /** Refused calls and withheld tools, by tool name. */
  readonly blockedTools: Counts;
  /** Number of sessions each origin tainted. */
  readonly taintedOrigins: Counts;
  /** Verdicts of audit mode, which logged them and let them pass, by event. */
  readonly loggedOnly: Counts;
  /** Events by category of the OWASP Top 10 for Agentic Applications, blocked or logged only. One event can be in several. */
  readonly owasp: Counts;
  /** Lines that are not audit entries. */
  readonly invalidLines: number;
}

export const DEFAULT_LOG = join(homedir(), '.domveil', 'audit.jsonl');
const MAX_ROWS = 10;
const MAX_LABEL = 48;

export function parseReportArgs(args: readonly string[]): ReportOptions {
  let log = DEFAULT_LOG;
  let json = false;
  let verify = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (arg === '--json') json = true;
    else if (arg === '--verify') verify = true;
    else if (arg === '--log' || arg.startsWith('--log=')) {
      const value = arg === '--log' ? args[(index += 1)] : arg.slice('--log='.length);
      if (!value) throw new Error('--log needs a path');
      log = value;
    } else throw new Error(`unknown option: ${arg}; usage: domveil report [--verify] [--log <path>] [--json]`);
  }
  return { log: resolve(log), json, ...(verify ? { verify } : {}) };
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

class Tally {
  readonly #counts = new Map<string, number>();

  add(key: unknown, amount: unknown = 1): void {
    if (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0) return;
    const name = printable(key, MAX_LABEL);
    this.#counts.set(name, (this.#counts.get(name) ?? 0) + amount);
  }

  /** Highest first, then by name. */
  sorted(): Counts {
    return Object.fromEntries([...this.#counts].sort(([a, x], [b, y]) => y - x || (a < b ? -1 : 1)));
  }
}

export async function buildReport(log: string): Promise<Report> {
  const sessions = new Set<string>();
  const taints = new Set<string>();
  const stripped = new Tally();
  const exfiltration = new Tally();
  const tools = new Tally();
  const tainted = new Tally();
  const loggedOnly = new Tally();
  const owasp = new Map<string, number>();
  let toolCalls = 0;
  let invalidLines = 0;
  let from: string | null = null;
  let to: string | null = null;

  const read = (line: string): void => {
    let entry: unknown;
    try {
      entry = JSON.parse(line);
    } catch {
      entry = null;
    }
    if (!isObject(entry) || typeof entry['event'] !== 'string' || typeof entry['session'] !== 'string') {
      invalidLines += 1;
      return;
    }
    const { event, session, ts } = entry;
    sessions.add(session as string);
    if (typeof ts === 'string' && !Number.isNaN(Date.parse(ts))) {
      if (from === null || ts < from) from = ts;
      if (to === null || ts > to) to = ts;
    }
    // Entries from before there were tags are classified now.
    const codes: readonly unknown[] = Array.isArray(entry['owasp']) ? entry['owasp'] : owaspCodes(event, entry);
    for (const code of new Set(codes)) if (typeof code === 'string' && Object.hasOwn(OWASP_AGENTIC, code)) owasp.set(code, (owasp.get(code) ?? 0) + 1);
    if (entry['enforced'] === false) {
      loggedOnly.add(event);
      return;
    }
    switch (event) {
      case 'call':
        toolCalls += 1;
        break;
      case 'dom-stripped':
        for (const [kind, count] of Object.entries(isObject(entry['counts']) ? entry['counts'] : {})) stripped.add(kind, count);
        break;
      case 'output-sanitized':
      case 'tool-scrubbed':
        // Counted once per text: the entry holds the number of characters, and one payload has dozens.
        stripped.add('tool-text-unicode', Math.min(Number(entry['unicode']), 1));
        stripped.add('tool-text-injection', entry['redacted']);
        break;
      case 'output-truncated':
        stripped.add('tool-output-oversized');
        break;
      case 'egress-blocked':
      case 'network-blocked':
        exfiltration.add(entry['reason']);
        break;
      case 'action-blocked':
        // A request has no tool, only a method and a destination.
        tools.add(entry['tool'] ?? `${String(entry['method'])} ${String(entry['destination'])}`);
        break;
      case 'tool-rug-pull':
      case 'call-blocked':
      case 'hook-blocked':
      case 'tool-quarantined':
      case 'webmcp-blocked':
        tools.add(entry['tool']);
        break;
      case 'origin-tainted': {
        const key = JSON.stringify([session, entry['origin']]);
        if (!taints.has(key)) tainted.add(entry['origin']);
        taints.add(key);
        break;
      }
    }
  };

  const stream = createReadStream(log);
  const flush = onLine(stream, read);
  await once(stream, 'end');
  flush();

  return {
    log,
    from,
    to,
    sessions: sessions.size,
    toolCalls,
    stripped: stripped.sorted(),
    blockedExfiltration: exfiltration.sorted(),
    blockedTools: tools.sorted(),
    taintedOrigins: tainted.sorted(),
    loggedOnly: loggedOnly.sorted(),
    owasp: Object.fromEntries([...owasp].sort(([a], [b]) => (a < b ? -1 : 1))),
    invalidLines,
  };
}

const sum = (counts: Counts): number => Object.values(counts).reduce((total, count) => total + count, 0);
const minute = (timestamp: string): string => timestamp.slice(0, 16).replace('T', ' ');

export function formatReport(report: Report): string {
  const totals: readonly (readonly [string, number])[] = [
    ['Sessions', report.sessions],
    ['Tool calls', report.toolCalls],
    ['Traps stripped', sum(report.stripped)],
    ['Exfiltration attempts blocked', sum(report.blockedExfiltration)],
    ['Tools blocked', sum(report.blockedTools)],
  ];
  const sections: readonly (readonly [string, Counts])[] = [
    ['Traps stripped', report.stripped],
    ['Exfiltration blocked', report.blockedExfiltration],
    ['Blocked tools', report.blockedTools],
    ['Tainted origins (sessions)', report.taintedOrigins],
    ['Logged only, not blocked (audit mode)', report.loggedOnly],
    ['OWASP Top 10 for Agentic Applications 2026 (events)', Object.fromEntries(Object.entries(report.owasp).map(([code, count]) => [`${code} ${OWASP_AGENTIC[code as OwaspCode]}`, count]))],
  ];
  const rows = [...totals, ...sections.flatMap(([, counts]) => Object.entries(counts).slice(0, MAX_ROWS))];
  const names = Math.max(...rows.map(([name]) => name.length)) + 2;
  const digits = Math.max(...rows.map(([, count]) => count.toLocaleString('en-US').length));
  const row = ([name, count]: readonly [string, number]): string => `  ${name.padEnd(names)}${count.toLocaleString('en-US').padStart(digits)}`;

  const lines = [`Audit log  ${report.log}`];
  if (report.from && report.to) lines.push(`Period     ${minute(report.from)} to ${minute(report.to)} UTC`);
  lines.push('', ...totals.map(row));
  for (const [title, counts] of sections) {
    const entries = Object.entries(counts);
    if (entries.length === 0) continue;
    lines.push('', title, ...entries.slice(0, MAX_ROWS).map(row));
    if (entries.length > MAX_ROWS) lines.push(`  and ${entries.length - MAX_ROWS} more (see --json)`);
  }
  if (report.invalidLines > 0) lines.push('', `${report.invalidLines} unreadable ${report.invalidLines === 1 ? 'line' : 'lines'} skipped`);
  return lines.join('\n');
}

export function formatChain({ log, intact, entries, unchained, endChecked, problem }: ChainReport): string {
  const lines = [`Audit log  ${log}`];
  if (problem) lines.push(`TAMPERED   line ${problem.line}: ${problem.problem}`);
  if (intact) lines.push(`Intact     ${entries.toLocaleString('en-US')} linked ${entries === 1 ? 'entry' : 'entries'}`);
  if (unchained > 0) lines.push(`Older      ${unchained.toLocaleString('en-US')} ${unchained === 1 ? 'line' : 'lines'} from before the hash chain`);
  if (intact && !endChecked) lines.push('Note       no .head file next to it, so entries missing from the end cannot be noticed');
  return lines.join('\n');
}

/** Returns false when the log was asked to prove itself and could not. */
export async function printReport({ log, json, verify }: ReportOptions): Promise<boolean> {
  const missing = (error: NodeJS.ErrnoException): never => {
    throw error.code === 'ENOENT' ? new Error(`no audit log at ${log}; it is created by the first session`) : error;
  };
  if (verify) {
    const chain = await verifyChain(log).catch(missing);
    console.log(json ? JSON.stringify(chain, null, 2) : formatChain(chain));
    return chain.intact;
  }
  const report = await buildReport(log).catch(missing);
  console.log(json ? JSON.stringify(report, null, 2) : formatReport(report));
  return true;
}
