// What the public functions take and give back. Kept free of other libraries, so that using them needs none of their types.
import type { BlockReason, OwaspCode, Policy } from '@domveil/core';
import type { AuditEntry } from './auditEvent.js';
import type { StrippedCounts } from './stripped.js';

/** The fields of a policy that say something about a page. The others are about tools and MCP servers. */
export type PagePolicy = Partial<
  Pick<Policy, 'mode' | 'sensitiveOrigins' | 'trustedOrigins' | 'blockedOrigins' | 'allowedSecrets' | 'canaries' | 'extraSecrets' | 'blockedActions' | 'requireApprovalPatterns'>
>;

export interface ProtectPageOptions {
  readonly policy?: PagePolicy;
  /** Also append every event to this JSONL file, which `domveil watch` and `domveil report` can read. */
  readonly auditLog?: string;
  /** Hears of every event right after it was dealt with. */
  readonly onEvent?: (event: AuditEntry) => void;
}

export interface ProtectionStats {
  /** Hidden or hostile pieces of content removed, by the way they were hidden. */
  readonly counts: StrippedCounts;
  /** How many of them were meant for an agent. */
  readonly instructions: number;
  /** Requests, uploads and page tools that were stopped, by reason. In audit mode, those that would have been. */
  readonly blocked: Readonly<Partial<Record<BlockReason, number>> & Record<string, number>>;
  /** Origins where the browser is signed in, or that the policy calls sensitive. */
  readonly taintedOrigins: readonly string[];
  readonly owaspCodes: readonly OwaspCode[];
}

export interface Protection {
  /** So far, for everything that the call protects. */
  getStats(): ProtectionStats;
  /** Whether the session has seen a signed-in or sensitive page, or content that was meant to mislead an agent. */
  isTainted(): boolean;
  /**
   * Takes the protection away, once everyone who asked for it has done so. What was removed from an open page does not
   * come back, and its scrubber runs until the next navigation.
   */
  dispose(): Promise<void>;
}

export interface Viewport {
  readonly width: number;
  readonly height: number;
}

export interface ScrubOptions {
  /** Size of the screen that media queries are answered for, 1280 x 800 unless given. */
  readonly viewport?: Viewport;
}

export interface ScrubResult {
  /** The same HTML without what was found. Unchanged to the last byte if that was nothing. */
  readonly html: string;
  /** How many pieces were removed, by the way they were hidden. */
  readonly counts: StrippedCounts;
  /** OWASP Top 10 for Agentic Applications 2026. Empty if nothing removed was meant for an agent. */
  readonly owaspCodes: readonly OwaspCode[];
  /** Whether any of it was meant for an agent. Ordinary comments and leftovers do not count. */
  readonly tainted: boolean;
}
