import { appendFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import { mapStrings, owaspCodes, redactSecrets, type EgressBlock, type Severity } from '@domveil/core';
import { appendChained } from './auditChain.js';
import type { AuditEntry } from './auditEvent.js';
import { createTaintRecorder, type TaintFileOptions } from './taintFile.js';

export type { AuditEntry } from './auditEvent.js';

export type AuditFields = Readonly<Record<string, unknown>>;
/** Never pass tool arguments, URLs or page text: they may contain secrets. */
export type Audit = (event: string, fields?: AuditFields) => void;

/** Events not listed are "info". A verdict keeps its severity in audit mode, where it carries `enforced: false`. */
const SEVERITY: Readonly<Record<string, Severity>> = {
  'call-blocked': 'block',
  'hook-blocked': 'block',
  'action-blocked': 'block',
  'tool-rug-pull': 'block',
  'tool-quarantined': 'block',
  'egress-blocked': 'block',
  'network-blocked': 'block',
  'webmcp-blocked': 'block',
  'webmcp-flagged': 'warn',
  'tool-scrubbed': 'warn',
  'output-sanitized': 'warn',
  'output-truncated': 'warn',
  'dom-stripped': 'warn',
  'origin-tainted': 'warn',
  'snapshot-file-skipped': 'warn',
  'invalid-client-message': 'warn',
  'invalid-server-message': 'warn',
  'injection-found': 'warn',
  'webhook-failed': 'warn',
  'otlp-failed': 'warn',
};

/** Nothing passed on should hold a secret, but page tools choose their own names. */
export function createEntry(session: string, event: string, fields: AuditFields, canaries: readonly string[]): AuditEntry {
  const entry: AuditEntry = { ts: new Date().toISOString(), session, event, severity: SEVERITY[event] ?? 'info', owasp: owaspCodes(event, fields), ...fields };
  return mapStrings(entry, (text) => redactSecrets(text, canaries)) as AuditEntry;
}

/** Appends to a log that is there already. */
export type Append = (entry: AuditEntry) => void;

/** Throws when the log cannot be written. */
export function openLogFile(path: string): Append {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  appendFileSync(path, '', { mode: 0o600 });
  // A pipe or /dev/null cannot be read back, so there is nothing to link to.
  const isFile = statSync(path).isFile();
  return (entry) => {
    if (isFile) appendChained(path, entry);
    else appendFileSync(path, `${JSON.stringify(entry)}\n`);
  };
}

/**
 * Appends one JSON object per line, linked to the line before. The proxy and the browser server share the file.
 * With `taint`, events that show the agent may have been misled are also passed on to other tools.
 * Throws when the log cannot be written.
 */
export function openAuditLog(path: string, session: string, canaries: readonly string[] = [], taint?: TaintFileOptions): Audit {
  const append = openLogFile(path);
  const recordTaint = taint && createTaintRecorder(taint, session);
  return (event, fields = {}) => {
    // First, because it protects, while the log only reports.
    recordTaint?.(event, fields);
    append(createEntry(session, event, fields, canaries));
  };
}

/** Fields of a request that the wall stopped, under the event it belongs to. */
export function logEgress(log: Audit, { reason, destination, method, secrets, pattern }: EgressBlock & { readonly method: string }): void {
  if (pattern !== undefined) log('action-blocked', { reason, destination, method, pattern });
  else log('egress-blocked', { reason, destination, method, secrets });
}

/** Marks verdicts that were only logged. */
export const auditOnly =
  (audit: Audit): Audit =>
  (event, fields = {}) =>
    audit(event, { ...fields, enforced: false });
