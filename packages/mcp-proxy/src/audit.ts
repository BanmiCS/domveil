import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Severity } from '@domveil/core';

export type AuditFields = Readonly<Record<string, unknown>>;
/** Never pass tool arguments, URLs or page text: they may contain secrets. */
export type Audit = (event: string, fields?: AuditFields) => void;

export interface AuditEntry extends AuditFields {
  readonly ts: string;
  readonly session: string;
  readonly event: string;
  readonly severity: Severity;
}

/** Events not listed are "info". A verdict keeps its severity in audit mode, where it carries `enforced: false`. */
const SEVERITY: Readonly<Record<string, Severity>> = {
  'call-blocked': 'block',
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
  'webhook-failed': 'warn',
};

/**
 * Appends one JSON object per line. The proxy and the browser server share the file; each line is a single
 * O_APPEND write. Throws when the log cannot be written.
 */
export function openAuditLog(path: string, session: string): Audit {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const append = (line: string): void => appendFileSync(path, line, { mode: 0o600 });
  append('');
  return (event, fields = {}) => {
    const entry: AuditEntry = { ts: new Date().toISOString(), session, event, severity: SEVERITY[event] ?? 'info', ...fields };
    append(`${JSON.stringify(entry)}\n`);
  };
}

/** Marks verdicts that were only logged. */
export const auditOnly =
  (audit: Audit): Audit =>
  (event, fields = {}) =>
    audit(event, { ...fields, enforced: false });
