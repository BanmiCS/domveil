// Keeps a live page scrubbed. Shared by the proxy's init script and the extension's content script.
import { isScriptless, linkFrames, type FrameVerdict } from './frameLink.js';
import { above, addToPalette, applyFindings, around, hiddenElement, LABEL_ATTRIBUTES, restoreFinding, scanParts, scanWhole, settle, slice, type Finding, type Palette } from './visibilityDiff.js';
import { looksLikeInjection } from './patterns.js';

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
const RESTYLING_EVENTS = ['resize', 'scroll', 'pointerover', 'focusin', 'input', 'change', 'toggle'];
/** The same, but only in the element they are about. */
const LOCAL_EVENTS = ['transitionend', 'animationend'];
/** After a scrub taking t ms, wait at least 4t, so scrubbing never uses more than a fifth of the main thread. */
const BACKOFF = 4;
/** Changes never wait longer than this for their turn, however long the last ones took. */
const MAX_WAIT_MS = 50;
/** A page of up to this many elements is looked at as a whole each time, which takes about a millisecond. */
const SMALL_PAGE = 300;
/** More changes than this at once are most of a page. */
const MAX_PARTS = 500;
/**
 * A change can hide text far away from it, by `:has()` or by moving things around. So a sweep over the whole page follows
 * once it has been quiet for a moment, and at the latest this long after the first change.
 */
const SWEEP_QUIET_MS = 150;
const SWEEP_LATEST_MS = 500;
/** After this much time the page gets its turn, and the rest follows. */
const SLICE_MS = 5;
const SLICE_ELEMENTS = 200;
/** What attributes change here is the element itself. By the others, selectors may restyle what follows it. */
const OWN_ATTRIBUTES = new Set([...LABEL_ATTRIBUTES, 'style', 'value', 'src', 'srcset', 'href']);
const STYLESHEETS = 'style, link[rel~="stylesheet" i], meta[name="color-scheme" i]';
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

function isWithin(node: Node, parts: ReadonlySet<Node>): boolean {
  for (let current: Node | null = node; current; current = above(current)) if (parts.has(current)) return true;
  return false;
}

function openRootsIn(node: Node): (Document | ShadowRoot)[] {
  if (node.nodeType !== node.ELEMENT_NODE) return [];
  const { shadowRoot } = node as Element;
  const elements = Array.from((node as Element).querySelectorAll('*'), (element) => element.shadowRoot);
  return [shadowRoot, ...elements].filter((shadow) => shadow !== null).flatMap(withOpenRoots);
}

/** In the order of the document. Across shadow roots the browser picks one, which is good enough here. */
const inOrder = (findings: readonly Finding[]): string =>
  [...findings]
    .sort((a, b) => (a.node.compareDocumentPosition(b.node) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1))
    .map(({ text }) => text)
    .join(' ');

const sweepAt = ({ since, until }: { readonly since: number; readonly until: number }): number => Math.min(until + SWEEP_QUIET_MS, since + SWEEP_LATEST_MS);

export function createLiveScrubber({ closedRoots, onRoot, onScrub }: LiveScrubberOptions = {}): LiveScrubber {
  let edits: Finding[] = [];
  /** Text for screen readers that was let through. */
  let spoken: readonly Finding[] = [];
  /** What has changed since it was last looked at. */
  const changed = new Set<Node>();
  /** What is left of the last changes. */
  let fresh: Node[][] = [];
  let freshMs = 0;
  /** What is left of a sweep, and whether another one has to follow. */
  let slices: Node[][] = [];
  /** Text for screen readers that this sweep has come by, in the order of the page. */
  let swept: Finding[] = [];
  let sweepIsDue = false;
  /** The page has to be looked at in one go. */
  let wholeIsDue = false;
  let wholeReadyAt = 0;
  let sweepReadyAt = 0;
  let partsReadyAt = 0;
  /** The first and the last change since a sweep began. */
  let unswept: { readonly since: number; readonly until: number } | undefined;
  /** The backgrounds on the page. undefined until it was looked at as a whole. */
  let palette: Palette | undefined;
  let wasInHiddenFrame = false;
  const roots = new Set<Document | ShadowRoot>();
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

  const isStylesheet = (node: Node): boolean =>
    node.nodeType === node.ELEMENT_NODE && ((node as Element).matches(STYLESHEETS) || (node as Element).querySelector(STYLESHEETS) !== null);

  /** Selectors such as `.open ~ p` reach what comes after an element. */
  function addFollowing(node: Node | null): void {
    for (let next = node; next && changed.size <= MAX_PARTS; next = next.nextSibling) if (next.nodeType === next.ELEMENT_NODE) changed.add(next);
  }

  /** Notes what these changes can have hidden or shown. */
  function note(records: readonly MutationRecord[]): void {
    forget(records);
    for (const { type, target, attributeName, addedNodes, removedNodes, nextSibling } of records) {
      const element = target.nodeType === target.ELEMENT_NODE ? (target as Element) : target.parentElement;
      if (element?.matches('style, link, meta') || (type === 'attributes' && (target === document.documentElement || target === document.body))) sweepIsDue = true;
      else if (type === 'characterData') changed.add(target);
      else if (type === 'attributes') {
        changed.add(target);
        if (!OWN_ATTRIBUTES.has(attributeName!)) addFollowing(target.nextSibling);
      } else {
        if (Array.from(addedNodes).some(isStylesheet) || Array.from(removedNodes).some(isStylesheet)) sweepIsDue = true;
        for (const node of addedNodes) changed.add(node);
        addFollowing(nextSibling);
      }
    }
    if (changed.size > MAX_PARTS) sweepIsDue = true;
  }

  const observer = new MutationObserver((records) => {
    note(records);
    pursue();
  });

  function observe(root: Node): void {
    observer.observe(root, OBSERVED);
  }

  /** Declarative shadow roots never pass through attachShadow; observing a root twice is a no-op. */
  function meet(root: Document | ShadowRoot): void {
    roots.add(root);
    observe(root);
    onRoot?.(root);
  }

  // The browser's own getter, taken before the page has had a chance to put another in its place.
  const readFrameElement = Object.getOwnPropertyDescriptor(window, 'frameElement')!.get!;

  /** A frame of the same origin can look for itself, which saves waiting for the parent's answer. */
  const isInHiddenFrame = (): boolean => {
    if (frames.hidden()) return true;
    const frame = readFrameElement.call(window) as Element | null;
    return frame !== null && judgeFrame(frame) === true;
  };

  function informFrames(inHiddenFrame: boolean): void {
    for (const root of roots) frames.inform(root, (frame) => inHiddenFrame || judgeFrame(frame));
  }

  /** Looks at the whole page. */
  function scrub(): void {
    const started = performance.now();
    cancel();
    forget(observer.takeRecords());
    changed.clear();
    fresh = [];
    slices = [];
    sweepIsDue = wholeIsDue = false;
    unswept = undefined;

    // Frames are judged by what the page itself makes of them.
    frames.uncover();
    const tops = treeTops();
    const inHiddenFrame = (wasInHiddenFrame = isInHiddenFrame());
    roots.clear();
    tops.flatMap(withOpenRoots).forEach(meet);
    informFrames(inHiddenFrame);

    // Restoring and rescanning in one task means text that has faded in returns, and no agent sees the gap.
    edits.forEach(restoreFinding);
    const backgrounds: Palette = (palette = new Map());
    const scans = tops.map((root) => {
      const found = scanWhole(root, { inHiddenFrame }, backgrounds);
      applyFindings(found.findings);
      return found;
    });
    edits = scans.flatMap(({ findings }) => findings);
    spoken = scans.flatMap((found) => found.spoken);
    frames.cover();
    // While the parser is at work, the text may be yet to come.
    if (document.readyState !== 'loading') frames.confirm();
    observer.takeRecords();

    const finished = performance.now();
    wholeReadyAt = finished + (finished - started) * BACKOFF;
    partsReadyAt = finished;
    onScrub?.(edits, finished - started);
  }

  const treeTops = (): (Document | ShadowRoot)[] => [document, ...(closedRoots?.() ?? [])];

  function readPalette(): void {
    palette = new Map();
    for (const root of treeTops()) addToPalette(palette, root);
  }

  /** Looks at parts of the page, and at what has to be judged together with them. Returns the text for screen readers in them. */
  function scrubParts(nodes: Iterable<Node>, inHiddenFrame: boolean): Finding[] {
    const settled = settle(nodes);
    // Closed shadow roots are not found from their hosts.
    const inside = new Set(settled);
    const parts = settle([...settled, ...(closedRoots?.() ?? []).filter((root) => isWithin(root, inside))]);
    for (const root of new Set(parts.flatMap((part) => [part.getRootNode() as Document | ShadowRoot, ...openRootsIn(part)]))) meet(root);

    const scope = new Set(parts);
    const surroundings = around(parts);
    edits = edits.filter((edit) => {
      if (!isWithin(edit.node, scope) && !(edit.attribute !== undefined && surroundings.has(edit.node as Element))) return true;
      restoreFinding(edit);
      return false;
    });
    const found = scanParts(parts, palette!, { inHiddenFrame });
    applyFindings(found.findings);
    edits.push(...found.findings);
    const judged = new Set([...found.findings, ...found.spoken].map(({ node }) => node));
    const stripped = new Set(found.findings.map(({ node }) => node));
    const heard = found.spoken.filter(({ node }) => !stripped.has(node));
    spoken = [...spoken.filter(({ node }) => node.isConnected && !judged.has(node) && !isWithin(node, scope)), ...heard];
    return heard;
  }

  /** False if there was not enough time for all of it. */
  function scrubSlices(groups: Node[][], started: number, onSpoken: (heard: readonly Finding[]) => void): boolean {
    frames.uncover();
    const inHiddenFrame = isInHiddenFrame();
    if (inHiddenFrame !== wasInHiddenFrame) wholeIsDue = true;
    do onSpoken(scrubParts(groups.shift() ?? [], inHiddenFrame));
    while (groups.length > 0 && performance.now() - started < SLICE_MS);
    for (const root of roots) if (!root.isConnected) roots.delete(root);
    informFrames(inHiddenFrame);
    frames.cover();
    observer.takeRecords();
    onScrub?.(edits, performance.now() - started);
    return groups.length === 0;
  }

  /** Most changes are small and done with at once. Of a large one, the rest follows as soon as the page has had a turn. */
  function scrubChanged(): void {
    const started = performance.now();
    if (fresh.length === 0) {
      unswept = { since: unswept?.since ?? started, until: started };
      const parts = settle(changed);
      fresh = slice(parts, SLICE_ELEMENTS);
      changed.clear();
      // All of them before the first is judged, as one may lie over another.
      if (palette === undefined) readPalette();
      else for (const part of parts) if ('querySelectorAll' in part) addToPalette(palette, part as ParentNode & Node);
      freshMs = 0;
    }
    let isHeard = false;
    const isDone = scrubSlices(fresh, started, (heard) => (isHeard ||= heard.length > 0));
    // Pieces of one instruction may be far apart.
    if (isHeard && looksLikeInjection(inOrder(spoken))) wholeIsDue = true;
    const finished = performance.now();
    freshMs += finished - started;
    partsReadyAt = isDone ? finished + Math.min(MAX_WAIT_MS, freshMs * BACKOFF) : finished;
  }

  /** Looks at the whole page, a little at a time. */
  function sweep(): void {
    const started = performance.now();
    if (slices.length === 0) {
      sweepIsDue = false;
      unswept = undefined;
      slices = slice(treeTops(), SLICE_ELEMENTS);
      swept = [];
      readPalette();
    }
    // They come in order here, and sorting thousands of them for every slice would take longer than looking for them.
    if (scrubSlices(slices, started, (heard) => swept.push(...heard)) && looksLikeInjection(swept.map(({ text }) => text).join(' '))) wholeIsDue = true;
    sweepReadyAt = performance.now() + (performance.now() - started) * BACKOFF;
  }

  function cancel(): void {
    if (timer !== undefined) (scriptless ? cancelIdleCallback : clearTimeout)(timer);
    timer = undefined;
  }

  const isPending = (): boolean => changed.size > 0 || fresh.length > 0;

  /** Does what is due, and comes back for the rest. */
  function pursue(): void {
    cancel();
    // What the page did just before this, in the same task.
    note(observer.takeRecords());
    // Timers never fire in a scriptless document, so there is no coming back at a certain time.
    const isSmall = scriptless || document.getElementsByTagName('*').length <= SMALL_PAGE;
    if (isSmall && (changed.size > 0 || sweepIsDue)) wholeIsDue = true;
    if (unswept && performance.now() >= sweepAt(unswept)) sweepIsDue = true;

    const isReady = (at: number): boolean => performance.now() >= at;
    if (!(wholeIsDue && isReady(wholeReadyAt)) && isPending() && isReady(partsReadyAt)) scrubChanged();
    if (!wholeIsDue && (slices.length > 0 || sweepIsDue) && isReady(sweepReadyAt)) sweep();
    if (wholeIsDue && isReady(wholeReadyAt)) return scrub();

    const next = Math.min(
      wholeIsDue ? wholeReadyAt : Number.POSITIVE_INFINITY,
      isPending() ? partsReadyAt : Number.POSITIVE_INFINITY,
      slices.length > 0 || sweepIsDue ? sweepReadyAt : Number.POSITIVE_INFINITY,
      unswept ? Math.max(sweepAt(unswept), sweepReadyAt) : Number.POSITIVE_INFINITY,
    );
    if (next === Number.POSITIVE_INFINITY) return;
    // Being idle is as good a reason to go on.
    timer = scriptless ? window.requestIdleCallback(scrub, { timeout: MAX_IDLE_WAIT_MS }) : window.setTimeout(pursue, Math.max(0, next - performance.now()));
  }

  /** Something may look different now, but nobody can tell what. */
  function requestSweep(): void {
    sweepIsDue = true;
    pursue();
  }

  function requestScrub(): void {
    wholeIsDue = true;
    pursue();
  }

  function onLocalEvent(event: Event): void {
    changed.add(event.composedPath()[0] as Node);
    pursue();
  }

  function onLoad(event: Event): void {
    const { target } = event;
    // The page as a whole has its own listener. What a script did shows in the changes it made.
    if (target === document || target instanceof HTMLScriptElement || (target instanceof HTMLLinkElement && !target.matches(STYLESHEETS))) return;
    if (target instanceof HTMLImageElement) onLocalEvent(event);
    else requestSweep();
  }

  const listen = (method: 'addEventListener' | 'removeEventListener'): void => {
    document[method]('DOMContentLoaded', scrub);
    window[method]('load', scrub);
    const options = { capture: true, passive: true };
    window[method]('load', onLoad, options);
    for (const type of LOCAL_EVENTS) window[method](type, onLocalEvent, options);
    for (const type of RESTYLING_EVENTS) window[method](type, requestSweep, options);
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
      changed.clear();
      fresh = [];
      slices = [];
      sweepIsDue = wholeIsDue = false;
      wholeReadyAt = sweepReadyAt = partsReadyAt = 0;
      unswept = undefined;
      edits.forEach(restoreFinding);
      edits = [];
      spoken = [];
      palette = undefined;
      frames.uncover();
    },
    requestScrub,
    observe,
  };
}
