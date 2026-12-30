import { appendFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import { mapStrings, owaspCodes, redactSecrets, type EgressBlock, type OwaspCode, type Severity } from '@domveil/core';
import { appendChained, type ChainLink } from './auditChain.js';
import { createTaintRecorder, type TaintFileOptions } from './taintFile.js';

export type AuditFields = Readonly<Record<string, unknown>>;
/** Never pass tool arguments, URLs or page text: they may contain secrets. */
export type Audit = (event: string, fields?: AuditFields) => void;

export interface AuditEntry extends AuditFields {
  readonly ts: string;
  readonly session: string;
  readonly event: string;
  readonly severity: Severity;
  /** OWASP Top 10 for Agentic Applications 2026. Empty for events that are no sign of an attack. */
  readonly owasp: readonly OwaspCode[];
  /** Set unless the log is something other than a regular file. */
  readonly seq?: ChainLink['seq'];
  readonly prevHash?: ChainLink['prevHash'];
  readonly hash?: ChainLink['hash'];
}

/** Events not listed are "info". A verdict keeps its severity in audit mode, where it carries `enforced: false`. */
const SEVERITY: Readonly<Record<string, Severity>> = {
  'call-blocked': 'block',
  'hook-blocked': 'block',
  'action-blocked': 'block',
  'tool-rug-pull': 'block',
  'tool-quarantined': 'block',
  'egress-blocked': 'block',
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

/**
 * Appends one JSON object per line, linked to the line before. The proxy and the browser server share the file.
 * With `taint`, events that show the agent may have been misled are also passed on to other tools.
 * Throws when the log cannot be written.
 */
export function openAuditLog(path: string, session: string, canaries: readonly string[] = [], taint?: TaintFileOptions): Audit {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  appendFileSync(path, '', { mode: 0o600 });
  // A pipe or /dev/null cannot be read back, so there is nothing to link to.
  const isFile = statSync(path).isFile();
  const recordTaint = taint && createTaintRecorder(taint, session);
  return (event, fields = {}) => {
    // First, because it protects, while the log only reports.
    recordTaint?.(event, fields);
    const entry: AuditEntry = { ts: new Date().toISOString(), session, event, severity: SEVERITY[event] ?? 'info', owasp: owaspCodes(event, fields), ...fields };
    // Nothing here should hold a secret, but page tools choose their own names.
    const clean = mapStrings(entry, (text) => redactSecrets(text, canaries)) as AuditEntry;
    if (isFile) appendChained(path, clean);
    else appendFileSync(path, `${JSON.stringify(clean)}\n`);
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
