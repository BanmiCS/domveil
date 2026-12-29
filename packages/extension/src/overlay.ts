import type { Finding } from '@veil-mcp/core';

/** Smallest box that is still visible; hidden payloads often have no size at all. */
const MIN_PX = 12;

const STYLE = `
  :host { all: initial !important; position: fixed !important; inset: 0 !important; z-index: 2147483647 !important;
    pointer-events: none !important; }
  div { position: fixed; box-sizing: border-box; border: 1px dashed #EF4444; pointer-events: none; }
`;

export interface Overlay {
  /** Replaces the boxes. Boxes carry no text, so they add nothing for an agent to read. */
  draw(threats: readonly Finding[]): void;
  remove(): void;
  owns(element: Element): boolean;
}

export function createOverlay(): Overlay {
  const host = document.createElement('veil-overlay');
  host.setAttribute('aria-hidden', 'true');
  const root = host.attachShadow({ mode: 'closed' });
  const style = document.createElement('style');
  style.textContent = STYLE;

  /** Payloads parked outside the page, or directly in <body>, are pinned to the viewport so they can be seen. */
  function place({ box, reason, node }: Finding): HTMLDivElement {
    const unplaced =
      reason === 'comment' && (node.parentNode === document.body || node.parentNode === document.head);
    const width = unplaced ? MIN_PX : Math.max(box.width, MIN_PX);
    const height = unplaced ? MIN_PX : Math.max(box.height, MIN_PX);
    const pin = (value: number, size: number, limit: number): number => Math.min(Math.max(value, 0), limit - size);
    const parked = reason === 'off-screen' || unplaced;
    const x = parked ? pin(unplaced ? 0 : box.x, width, document.documentElement.clientWidth) : box.x;
    const y = parked ? pin(unplaced ? 0 : box.y, height, window.innerHeight) : box.y;
    const element = document.createElement('div');
    element.className = 'veil-box';
    Object.assign(element.style, { left: `${x}px`, top: `${y}px`, width: `${width}px`, height: `${height}px` });
    return element;
  }

  return {
    draw(threats) {
      if (threats.length === 0) return host.remove();
      root.replaceChildren(style, ...threats.map(place));
      // Appended only when missing, so redrawing causes no DOM mutation in the page.
      if (!host.isConnected) document.documentElement?.append(host);
    },
    remove: () => host.remove(),
    owns: (element) => element === host,
  };
}
