import type { OwaspCode, Severity } from '@domveil/core';

/** One line of the audit log. Never holds page text, URLs, tool arguments or the value of a secret. */
export interface AuditEntry {
  readonly ts: string;
  readonly session: string;
  /** What happened, such as "egress-blocked" or "dom-stripped". */
  readonly event: string;
  readonly severity: Severity;
  /** OWASP Top 10 for Agentic Applications 2026. Empty for events that are no sign of an attack. */
  readonly owasp: readonly OwaspCode[];
  /** Position in the hash chain and links to the neighbours. Only in the log, and only if that is a regular file. */
  readonly seq?: number;
  readonly prevHash?: string;
  readonly hash?: string;
  /** Details, depending on the event. */
  readonly [field: string]: unknown;
}
