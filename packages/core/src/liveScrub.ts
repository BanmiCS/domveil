// Keeps a live page scrubbed. Shared by the proxy's init script and the extension's content script.
import { isScriptless, linkFrames, type FrameVerdict } from './frameLink.js';
import { hiddenElement, restoreFinding, scrubDom, type Finding } from './visibilityDiff.js';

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
/** Browsers put idle work in frames that nobody sees off for a long time. */
const MAX_IDLE_WAIT_MS = 100;

function judgeFrame(frame: Element): FrameVerdict {
  const reason = hiddenElement(frame, frame.ownerDocument.defaultView ?? window);
  // What is not rendered is in no accessibility tree either.
  return reason === 'not-rendered' ? null : reason !== null;
}

function withOpenRoots(root: Document | ShadowRoot): (Document | ShadowRoot)[] {
  const nested = Array.from(root.querySelectorAll('*'), (element) => element.shadowRoot).filter((shadow) => shadow !== null);
  return [root, ...nested.flatMap(withOpenRoots)];
}

export function createLiveScrubber({ closedRoots, onRoot, onScrub }: LiveScrubberOptions = {}): LiveScrubber {
  let edits: Finding[] = [];
  let readyAt = 0;
  let timer: number | undefined;
  let running = false;
  const scriptless = isScriptless();
  const frames = linkFrames(() => {
    if (running) requestScrub();
  });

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
    cancel();
    forget(observer.takeRecords());

    // Frames are judged by what the page itself makes of them.
    frames.uncover();
    const tops = [document, ...(closedRoots?.() ?? [])];
    // A frame of the same origin can look for itself, which saves waiting for the parent's answer.
    const inHiddenFrame = frames.hidden() || (window.frameElement !== null && judgeFrame(window.frameElement) === true);
    for (const root of tops.flatMap(withOpenRoots)) {
      // Declarative shadow roots never pass through attachShadow; observing a root twice is a no-op.
      observe(root);
      onRoot?.(root);
      frames.inform(root, (frame) => inHiddenFrame || judgeFrame(frame));
    }

    // Restoring and rescanning in one task means text that has faded in returns, and no agent sees the gap.
    edits.forEach(restoreFinding);
    edits = tops.flatMap((root) => scrubDom(root, { inHiddenFrame }));
    frames.cover();
    // While the parser is at work, the text may be yet to come.
    if (document.readyState !== 'loading') frames.confirm();
    observer.takeRecords();

    const finished = performance.now();
    readyAt = finished + (finished - started) * BACKOFF;
    onScrub?.(edits, finished - started);
  }

  function cancel(): void {
    if (timer !== undefined) (scriptless ? cancelIdleCallback : clearTimeout)(timer);
    timer = undefined;
  }

  function requestScrub(): void {
    const wait = readyAt - performance.now();
    if (wait <= 0) scrub();
    // Timers never fire in a scriptless document. Being idle is as good a reason to go on.
    else timer ??= scriptless ? window.requestIdleCallback(scrub, { timeout: MAX_IDLE_WAIT_MS }) : window.setTimeout(scrub, wait);
  }

  const listen = (method: 'addEventListener' | 'removeEventListener'): void => {
    document[method]('DOMContentLoaded', scrub);
    window[method]('load', scrub);
    for (const type of ['load', ...RESTYLING_EVENTS]) window[method](type, requestScrub, { capture: true, passive: true });
  };

  return {
    start() {
      running = true;
      observe(document);
      listen('addEventListener');
      // Too late for the events that would start it.
      if (document.readyState !== 'loading') requestScrub();
    },
    stop() {
      running = false;
      observer.disconnect();
      listen('removeEventListener');
      cancel();
      readyAt = 0;
      edits.forEach(restoreFinding);
      edits = [];
      frames.uncover();
    },
    requestScrub,
    observe,
  };
}
