// Runs in every frame: strips what a human cannot see and boxes where it was.
import { createLiveScrubber, looksLikeInjection, type Finding } from '@domveil/core';
import { offKey, type FrameReport } from './index.js';
import { createOverlay } from './overlay.js';

/** The switch belongs to the site in the address bar, so frames follow the top page. */
const site = location.ancestorOrigins[location.ancestorOrigins.length - 1] ?? location.origin;
const overlay = createOverlay();
let reported = '';
/** False until a scan has covered the parsed page; the empty report sent before that says nothing about it. */
let scanned = false;
let milliseconds = 0;
let enabled = false;

/** Ordinary pages are full of HTML comments, so only those addressing an agent count as threats. */
const isThreat = ({ reason, text }: Finding): boolean => reason !== 'comment' || looksLikeInjection(text);

function report(counts: Record<string, number>): void {
  const next = JSON.stringify(counts);
  // The runtime id disappears when the extension is reloaded or removed; there is nobody left to tell.
  if (next === reported || !chrome.runtime?.id) return;
  reported = next;
  const message: FrameReport = { type: 'domveil:report', counts, milliseconds };
  void chrome.runtime.sendMessage(message);
}

/** `attachShadow` cannot be hooked from an isolated world, so closed roots are looked up on each scan. */
function closedRoots(root: Document | ShadowRoot = document): ShadowRoot[] {
  return Array.from(root.querySelectorAll('*')).flatMap((element) => {
    if (!(element instanceof HTMLElement) || overlay.owns(element)) return [];
    const shadow = chrome.dom.openOrClosedShadowRoot(element);
    if (!shadow) return [];
    return [...(shadow.mode === 'closed' ? [shadow] : []), ...closedRoots(shadow)];
  });
}

const scrubber = createLiveScrubber({
  closedRoots,
  onScrub: (findings, duration) => {
    const threats = findings.filter(isThreat);
    const counts: Record<string, number> = {};
    for (const { reason } of threats) counts[reason] = (counts[reason] ?? 0) + 1;
    milliseconds = duration;
    if (!scanned && document.readyState !== 'loading') {
      scanned = true;
      reported = '';
    }
    overlay.draw(threats);
    report(counts);
  },
});

function setEnabled(next: boolean): void {
  if (next === enabled) return;
  enabled = next;
  if (next) {
    scrubber.start();
    scrubber.requestScrub();
  } else {
    scrubber.stop();
    overlay.remove();
    report({});
  }
}

// Protect first: the stored switch arrives asynchronously, and page text must not be readable meanwhile.
report({});
setEnabled(true);

const key = offKey(site);
void chrome.storage.local.get(key).then((stored) => setEnabled(stored[key] !== true));
chrome.storage.local.onChanged.addListener((changes) => {
  const change = changes[key];
  if (change) setEnabled(change.newValue !== true);
});

window.addEventListener('pageshow', ({ persisted }) => {
  if (!persisted) return;
  // The service worker dropped this document when the tab navigated away.
  reported = '';
  report({});
  if (enabled) scrubber.requestScrub();
});
if (window !== window.top) window.addEventListener('pagehide', () => report({}));
