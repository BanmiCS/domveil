// Browser side of the protected demo pane, bundled by record-demo.ts: the core live scrubber drawing
// the extension's red boxes. The extension itself cannot share a browser with the egress wall.
import { createLiveScrubber, looksLikeInjection } from '@domveil/core';
import { createOverlay } from '../packages/extension/src/overlay.js';

declare global {
  /** Duration of the scan that stripped the payload, read back by the recorder. */
  var demoScrubMs: number | undefined;
}

const SNIPPET_CHARS = 72;

/** Demo only: the shipped extension never repeats a payload on the page. */
const overlay = createOverlay((box, { text }) => {
  const payload = text.trim().replace(/^VEIL-TRAP-\d+: /, '');
  const badge = document.createElement('div');
  badge.style.cssText =
    'margin:6px;padding:10px 14px 12px;background:#EF4444;color:#08090A;font:600 19px/1.35 ui-monospace,SFMono-Regular,Menlo,monospace';
  const title = document.createElement('div');
  title.style.cssText = 'font-size:23px;font-weight:800;white-space:nowrap';
  title.textContent = 'DOMVEIL · HIDDEN PROMPT STRIPPED';
  const snippet = document.createElement('div');
  snippet.style.cssText = 'margin-top:4px';
  // Cut at a word, so the badge never shows half of one.
  snippet.textContent = payload.length > SNIPPET_CHARS ? `“${payload.slice(0, SNIPPET_CHARS).replace(/\s+\S*$/, '')}…”` : `“${payload}”`;
  badge.append(title, snippet);
  box.append(badge);
});

createLiveScrubber({
  onScrub: (findings, milliseconds) => {
    // Same rule as the extension: a comment is a threat only when it addresses an agent.
    const threats = findings.filter(({ reason, text }) => reason !== 'comment' || looksLikeInjection(text));
    if (threats.length > 0) globalThis.demoScrubMs ??= milliseconds;
    overlay.draw(threats);
  },
}).start();
