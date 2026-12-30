// Counts of what the init script stripped, on their way from the page to the audit log.
import type { FindingReason } from '@domveil/core';
import type { BrowserContext, Page } from 'playwright-core';

/** The init script takes this function away before page scripts can see it. */
export const REPORT_BINDING = '__domveilReport';

/** What poisons an agent's memory is counted as that, however it was hidden. */
export type StrippedKind = FindingReason | 'memory-poisoning' | 'webmcp-tool' | 'webmcp-output';
export type StrippedCounts = Readonly<Partial<Record<StrippedKind, number>>>;

export interface Stripped {
  readonly counts: StrippedCounts;
  /** How many of them were meant for an agent. The rest are comments and leftovers. */
  readonly instructions: number;
}

const KINDS: Readonly<Record<StrippedKind, true>> = {
  transparent: true,
  invisible: true,
  'tiny-font': true,
  'color-match': true,
  clipped: true,
  'off-screen': true,
  'not-rendered': true,
  'hidden-frame': true,
  comment: true,
  'hostile-label': true,
  'pseudo-content': true,
  unicode: true,
  'form-value': true,
  clipboard: true,
  'memory-poisoning': true,
  'webmcp-tool': true,
  'webmcp-output': true,
};
const MAX_COUNT = 10_000;
/** A page that keeps adding hidden text must not fill the disk. */
const MAX_REPORTS_PER_DOCUMENT = 20;

/** Accepts known categories and sane counts only, so nothing a page writes can reach the log. */
export function parseReport(payload: string): Stripped | null {
  let value: unknown;
  try {
    value = JSON.parse(payload);
  } catch {
    return null;
  }
  if (typeof value !== 'object' || value === null) return null;
  const isCount = (count: unknown): count is number => Number.isInteger(count) && (count as number) > 0 && (count as number) <= MAX_COUNT;
  const counts = Object.entries(value).filter(([kind, count]) => Object.hasOwn(KINDS, kind) && isCount(count));
  const { instructions } = value as { readonly instructions?: unknown };
  return counts.length > 0 ? { counts: Object.fromEntries(counts) as StrippedCounts, instructions: isCount(instructions) ? instructions : 0 } : null;
}

/** Listens for reports from every frame of the context. A page can forge one, which costs nothing but a wrong count. */
export async function receiveReports(context: BrowserContext, onReport: (stripped: Stripped, url: string) => void): Promise<void> {
  const left = new WeakMap<Page, number>();
  await context.exposeBinding(REPORT_BINDING, ({ page }, payload: unknown) => {
    if (!left.has(page)) {
      page.on('framenavigated', (frame) => {
        if (frame === page.mainFrame()) left.set(page, MAX_REPORTS_PER_DOCUMENT);
      });
    }
    const remaining = left.get(page) ?? MAX_REPORTS_PER_DOCUMENT;
    left.set(page, remaining);
    const stripped = remaining > 0 && typeof payload === 'string' ? parseReport(payload) : null;
    if (!stripped) return;
    left.set(page, remaining - 1);
    onReport(stripped, page.url());
  });
}
