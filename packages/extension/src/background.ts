// Service worker: per-tab threat counts, toolbar badge and origin taint.
import { createTaintWall } from '@domveil/core';
import { TAINTED_KEY, tabKey, type FrameReport, type TabState } from './index.js';

async function readTainted(): Promise<string[]> {
  const stored = await chrome.storage.session.get(TAINTED_KEY);
  return (stored[TAINTED_KEY] as string[] | undefined) ?? [];
}

/** Same rule as the proxy: an origin holding a script-hidden cookie is an authenticated session. */
async function recordVisit(url: string): Promise<void> {
  if (!/^https?:/.test(url)) return;
  const cookies = await chrome.cookies.getAll({ url });
  const wall = createTaintWall();
  // The worker is torn down when idle, so earlier taint is replayed from storage.
  for (const origin of await readTainted()) wall.recordVisit({ url: origin, authenticated: true });
  wall.recordVisit({ url, authenticated: cookies.some((cookie) => cookie.httpOnly) });
  await chrome.storage.session.set({ [TAINTED_KEY]: wall.taintedOrigins() });
}

async function record(report: FrameReport, tabId: number, frameId: number, documentId: string, url: string): Promise<void> {
  if (frameId === 0) await recordVisit(url);
  const key = tabKey(tabId);
  const previous = ((await chrome.storage.session.get(key))[key] as TabState | undefined) ?? {};
  // A new top document means every other frame on record is gone.
  const navigated = frameId === 0 && previous['0']?.documentId !== documentId;
  const { counts, milliseconds } = report;
  const state: TabState = { ...(navigated ? {} : previous), [frameId]: { documentId, counts, milliseconds } };
  await chrome.storage.session.set({ [key]: state });

  const total = Object.values(state)
    .flatMap((frame) => Object.values(frame.counts))
    .reduce((sum, count) => sum + count, 0);
  await chrome.action.setBadgeBackgroundColor({ tabId, color: '#EF4444' });
  await chrome.action.setBadgeText({ tabId, text: total === 0 ? '' : String(total) });
}

// Reports are applied one at a time, since each is a read-modify-write of storage.
let queue: Promise<void> = Promise.resolve();
const enqueue = (task: () => Promise<void>): void => {
  queue = queue.then(task).catch((error: unknown) => {
    // A tab can close while its report is being applied; anything else is a real fault.
    if (!String(error).includes('No tab with id')) console.error(error);
  });
};

chrome.runtime.onMessage.addListener((message: FrameReport, sender) => {
  const { tab, frameId, documentId, url } = sender;
  if (message?.type !== 'domveil:report' || tab?.id === undefined || frameId === undefined) return;
  const tabId = tab.id;
  enqueue(() => record(message, tabId, frameId, documentId ?? '', url ?? ''));
});

chrome.tabs.onRemoved.addListener((tabId) => enqueue(() => chrome.storage.session.remove(tabKey(tabId))));
