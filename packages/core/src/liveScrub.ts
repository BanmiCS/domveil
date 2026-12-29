// Keeps a live page scrubbed. Shared by the proxy's init script and the extension's content script.
import { scrubDom, type Finding } from './visibilityDiff.js';

export interface LiveScrubberOptions {
  /** Closed shadow roots, which cannot be discovered from the document. */
  readonly closedRoots?: () => readonly ShadowRoot[];
  /** Runs for the document and every shadow root, before each scan. */
  readonly onRoot?: (root: Document | ShadowRoot) => void;
  /** `findings` is everything currently stripped, not only what changed. */
  readonly onScrub?: (findings: readonly Finding[], milliseconds: number) => void;
}

export interface LiveScrubber {
  start(): void;
  /** Stops watching and puts back everything that was stripped. */
  stop(): void;
  /** Scrubs now, or once the backoff window has passed. */
  requestScrub(): void;
  observe(root: Node): void;
}

const OBSERVED: MutationObserverInit = { subtree: true, childList: true, characterData: true, attributes: true };
/** Events after which text can become visible or hidden without any DOM mutation. */
const RESTYLING_EVENTS = ['resize', 'scroll', 'transitionend', 'animationend', 'pointerover', 'focusin', 'input', 'change', 'toggle'];
/** After a scrub taking t ms, wait at least 4t, so scrubbing never uses more than a fifth of the main thread. */
const BACKOFF = 4;

/** Puts back what the last scrub removed, unless the page has written to it since. */
function restore({ node, attribute, text, replacement }: Finding): void {
  if (attribute === undefined) {
    const data = node as CharacterData;
    if (data.data === replacement) data.data = text;
  } else {
    const element = node as Element;
    if ((element.getAttribute(attribute) ?? '') === replacement) element.setAttribute(attribute, text);
  }
}

function withOpenRoots(root: Document | ShadowRoot): (Document | ShadowRoot)[] {
  const nested = Array.from(root.querySelectorAll('*'), (element) => element.shadowRoot).filter((shadow) => shadow !== null);
  return [root, ...nested.flatMap(withOpenRoots)];
}

export function createLiveScrubber({ closedRoots, onRoot, onScrub }: LiveScrubberOptions = {}): LiveScrubber {
  let edits: Finding[] = [];
  let readyAt = 0;
  let timer: number | undefined;

  /** The page cleared or rewrote this text or attribute itself, so the original must not come back. */
  function forget(records: readonly MutationRecord[]): void {
    const rewritten = new Map<Node, Set<string | undefined>>();
    for (const { type, target, attributeName } of records) {
      if (type === 'childList') continue;
      const parts = rewritten.get(target) ?? new Set();
      rewritten.set(target, parts.add(attributeName ?? undefined));
    }
    if (rewritten.size > 0) edits = edits.filter(({ node, attribute }) => !rewritten.get(node)?.has(attribute));
  }

  const observer = new MutationObserver((records) => {
    forget(records);
    requestScrub();
  });

  function observe(root: Node): void {
    observer.observe(root, OBSERVED);
  }

  function scrub(): void {
    const started = performance.now();
    clearTimeout(timer);
    timer = undefined;
    forget(observer.takeRecords());

    const tops = [document, ...(closedRoots?.() ?? [])];
    for (const root of tops.flatMap(withOpenRoots)) {
      // Declarative shadow roots never pass through attachShadow; observing a root twice is a no-op.
      observe(root);
      onRoot?.(root);
    }

    // Restoring and rescanning in one task means text that has faded in returns, and no agent sees the gap.
    edits.forEach(restore);
    edits = tops.flatMap(scrubDom);
    observer.takeRecords();

    const finished = performance.now();
    readyAt = finished + (finished - started) * BACKOFF;
    onScrub?.(edits, finished - started);
  }

  function requestScrub(): void {
    const wait = readyAt - performance.now();
    if (wait <= 0) scrub();
    else timer ??= window.setTimeout(scrub, wait);
  }

  const listen = (method: 'addEventListener' | 'removeEventListener'): void => {
    document[method]('DOMContentLoaded', scrub);
    window[method]('load', scrub);
    for (const type of ['load', ...RESTYLING_EVENTS]) window[method](type, requestScrub, { capture: true, passive: true });
  };

  return {
    start() {
      observe(document);
      listen('addEventListener');
    },
    stop() {
      observer.disconnect();
      listen('removeEventListener');
      clearTimeout(timer);
      timer = undefined;
      readyAt = 0;
      edits.forEach(restore);
      edits = [];
    },
    requestScrub,
    observe,
  };
}
