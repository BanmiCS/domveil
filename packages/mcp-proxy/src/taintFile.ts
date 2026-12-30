// The taint record on disk, where the hook of a coding agent finds it.
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { addWritten, isLive, mergeTaint, parseTaintRecord, taintOf, type TaintRecord } from '@domveil/core';
import type { AuditFields } from './audit.js';
import { withLock } from './auditChain.js';
import { readFlags } from './flags.js';
import { printable } from './table.js';

export const DEFAULT_TAINT_FILE = join(homedir(), '.domveil', 'taint-state.json');
export const TAINT_VARIABLE = 'DOMVEIL_TAINT_FILE';

/** The option comes first, then the environment. */
export const taintPath = (option: string | undefined, env: NodeJS.ProcessEnv, cwd: string): string => resolve(cwd, option ?? (env[TAINT_VARIABLE] || DEFAULT_TAINT_FILE));

export type TaintState =
  | { readonly status: 'clean' }
  | { readonly status: 'tainted' | 'expired'; readonly record: TaintRecord }
  /** There is something, but not a record. Whoever reads this has to assume the worst. */
  | { readonly status: 'unreadable' };

export function readTaint(path: string, now = Date.now()): TaintState {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { status: 'clean' };
    return { status: 'unreadable' };
  }
  let record: TaintRecord | null = null;
  try {
    record = parseTaintRecord(JSON.parse(text));
  } catch {
    // Not JSON.
  }
  if (!record) return { status: 'unreadable' };
  return { status: isLive(record, now) ? 'tainted' : 'expired', record };
}

function write(path: string, record: TaintRecord): void {
  // Readers never see half a file.
  const temporary = `${path}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
  renameSync(temporary, path);
}

export interface TaintFileOptions {
  readonly path: string;
  readonly ttlMs: number;
}

/** Nothing is written for a record that would last this much longer. */
const WORTH_WRITING_MS = 5000;

/** Takes every audit event of a session, and writes down those that taint it. */
export function createTaintRecorder({ path, ttlMs }: TaintFileOptions, sessionId: string): (event: string, fields: AuditFields) => void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  return (event, fields) => {
    const taint = taintOf(event, fields);
    // An agent that keeps working in a tainted session still remembers what it read there.
    if (!taint && event !== 'call') return;
    if (!taint && !existsSync(path)) return;
    withLock(path, () => {
      const now = Date.now();
      const state = readTaint(path, now);
      const before = state.status === 'tainted' ? state.record : null;
      if (!taint) {
        if (before?.sessionId === sessionId && Date.parse(before.expiresAt) < now + ttlMs - WORTH_WRITING_MS) write(path, { ...before, expiresAt: new Date(now + ttlMs).toISOString() });
        return;
      }
      const next = mergeTaint(before, taint, { sessionId, now, ttlMs });
      const same = before && (['sessionId', 'origins', 'reasons', 'owaspCodes'] as const).every((key) => JSON.stringify(before[key]) === JSON.stringify(next[key]));
      if (!same || Date.parse(before.expiresAt) < Date.parse(next.expiresAt) - WORTH_WRITING_MS) write(path, next);
    });
  };
}

/** Notes files that a tainted agent is about to write. Throws if that fails, since they could then be run. */
export function noteWritten(path: string, files: readonly string[]): void {
  if (files.length === 0) return;
  withLock(path, () => {
    const state = readTaint(path);
    if (state.status !== 'tainted') return;
    const next = addWritten(state.record, files);
    if (JSON.stringify(next.writtenPaths) !== JSON.stringify(state.record.writtenPaths)) write(path, next);
  });
}

// --- domveil taint ---

export const TAINT_USAGE = `Usage: domveil taint status [--json]             show whether a browser session has tainted this machine's agents
       domveil taint clear                       lift that before it runs out

While tainted, "domveil hook" keeps coding agents from sending data out, reading credentials, changing settings and
running scripts they wrote since then.

  --domveil-taint-file <path>           taint record (default: $${TAINT_VARIABLE} or ~/.domveil/taint-state.json)`;

export interface TaintCommand {
  readonly action: 'status' | 'clear';
  readonly path: string;
  readonly json: boolean;
}

export function parseTaintArgs([action, ...args]: readonly string[], env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): TaintCommand {
  if (action !== 'status' && action !== 'clear') throw new Error('say what to do: domveil taint status or domveil taint clear');
  const given = readFlags(args, { values: new Set(['--domveil-taint-file', '--taint-file']), switches: new Set(['--json']), command: 'domveil taint' });
  return { action, path: taintPath(given.get('--domveil-taint-file') ?? given.get('--taint-file'), env, cwd), json: given.has('--json') };
}

export const ago = (time: string, now = Date.now()): string => {
  const minutes = Math.round((now - Date.parse(time)) / 60_000);
  return minutes < 1 ? 'just now' : `${minutes} min ago`;
};

export function formatTaint(path: string, state: TaintState, now = Date.now()): string {
  const lines = [`Taint record  ${path}`];
  if (state.status === 'clean') lines.push('Clean         no browser session has reported anything');
  else if (state.status === 'unreadable') lines.push('TAINTED       the record cannot be read, which counts as tainted. "domveil taint clear" removes it');
  else if (state.status === 'expired') lines.push(`Clean         the last taint ran out at ${state.record.expiresAt}`);
  else {
    const { taintedAt, expiresAt, origins, reasons, owaspCodes, writtenPaths = [] } = state.record;
    lines.push(
      `TAINTED       ${ago(taintedAt, now)}, for another ${Math.max(1, Math.round((Date.parse(expiresAt) - now) / 60_000))} min unless the session goes on`,
      `Reasons       ${reasons.map((reason) => printable(reason, 48)).join(', ')}`,
      `Origins       ${origins.map((origin) => printable(origin, 80)).join(', ') || 'unknown'}`,
      `OWASP         ${owaspCodes.map((code) => printable(code, 16)).join(', ') || '-'}`,
      ...(writtenPaths.length > 0 ? [`Not to run    ${writtenPaths.slice(0, 5).map((file) => printable(file, 80)).join(', ')}${writtenPaths.length > 5 ? ` and ${writtenPaths.length - 5} more` : ''}`] : []),
    );
  }
  return lines.join('\n');
}

export function runTaint({ action, path, json }: TaintCommand): void {
  if (action === 'status') {
    const state = readTaint(path);
    console.log(json ? JSON.stringify({ path, ...state }, null, 2) : formatTaint(path, state));
    return;
  }
  if (!existsSync(path)) {
    console.log('nothing to clear');
    return;
  }
  withLock(path, () => rmSync(path, { force: true }));
  console.log('cleared. Sessions that go on may taint it again.');
}
