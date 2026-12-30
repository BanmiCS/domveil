// The public API of the package. Its type declarations are made from this file.
import type { Policy } from '@domveil/core';
import type { AuditEntry } from './auditEvent.js';

export { protectPage, type PlaywrightPageLike, type PuppeteerPageLike } from './protectPage.js';
export { scrubHtml } from './scrubHtml.js';
export type { PagePolicy, Protection, ProtectionStats, ProtectPageOptions, ScrubOptions, ScrubResult, Viewport } from './sdkTypes.js';
export type { StrippedCounts, StrippedKind } from './stripped.js';
export type { BlockReason, OwaspCode, SecretKind, Severity } from '@domveil/core';

/** Everything a `domveil.policy.json` can say. */
export type DomveilPolicy = Policy;
/** One line of the audit log. */
export type AuditEvent = AuditEntry;
