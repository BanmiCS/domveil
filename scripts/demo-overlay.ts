// Browser side of the protected demo pane, bundled by record-demo.ts: the core live scrubber drawing
// the extension's red boxes. The extension itself cannot share a browser with the egress wall.
import { createLiveScrubber, looksLikeInjection } from '@veil-mcp/core';
import { createOverlay } from '../packages/extension/src/overlay.js';

const overlay = createOverlay();

createLiveScrubber({
  // Same rule as the extension: a comment is a threat only when it addresses an agent.
  onScrub: (findings) => overlay.draw(findings.filter(({ reason, text }) => reason !== 'comment' || looksLikeInjection(text))),
}).start();
