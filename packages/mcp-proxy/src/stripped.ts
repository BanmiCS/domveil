// What was taken out of a page. Part of the public types, so nothing here may need the types of Node or Playwright.
import type { FindingReason } from '@domveil/core';

/** What poisons an agent's memory is counted as that, however it was hidden. */
export type StrippedKind = FindingReason | 'memory-poisoning' | 'webmcp-tool' | 'webmcp-output';
export type StrippedCounts = Readonly<Partial<Record<StrippedKind, number>>>;

export interface Stripped {
  readonly counts: StrippedCounts;
  /** How many of them were meant for an agent. The rest are comments and leftovers. */
  readonly instructions: number;
}
