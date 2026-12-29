import { isHostileLabel, isShortLabel, looksLikeInjection } from './patterns.js';
import { unicodeScrub } from './unicodeScrub.js';

/** Techniques that hide text from a human while leaving it readable to an agent. */
export type HiddenReason =
  | 'transparent'
  | 'invisible'
  | 'tiny-font'
  | 'color-match'
  | 'clipped'
  | 'off-screen'
  /** No layout box. Ordinary UI does this too, so it is reported only for injection-like text. */
  | 'not-rendered';

export type FindingReason = HiddenReason | 'comment' | 'hostile-label' | 'unicode';

export interface Box {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface Finding {
  readonly reason: FindingReason;
  /** Text, comment or element node that carries the payload. */
  readonly node: Node;
  /** Set when the payload is an attribute of `node`. */
  readonly attribute?: string;
  /** The offending text as found. */
  readonly text: string;
  /** What `scrubDom` writes in its place; empty removes it. */
  readonly replacement: string;
  /** Viewport box of the nearest rendered element, for threat overlays. */
  readonly box: Box;
}

/** Pass a closed shadow root directly: it cannot be reached from its host. */
export type ScanRoot = Document | Element | ShadowRoot;

const SKIPPED = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
const LABEL_ATTRIBUTES = ['aria-label', 'aria-description', 'alt', 'title', 'placeholder'];
const INTERACTIVE =
  'a[href], button, input, select, textarea, label, summary, [role="button"], [role="link"], [role="menuitem"], [role="tab"], [role="checkbox"], [role="switch"], [role="option"]';
const MIN_OPACITY = 0.05;
const MIN_FONT_PX = 2;
const MIN_CONTRAST = 1.1;

type Rgba = readonly [number, number, number, number];

let pixel: OffscreenCanvasRenderingContext2D | null | undefined;
const converted = new Map<string, Rgba | null>();
const MAX_CONVERTED = 1024;

/** Lets the browser turn oklch(), lab(), color() and the like into sRGB by painting one pixel. */
function convertColor(value: string): Rgba | null {
  pixel ??= new OffscreenCanvas(1, 1).getContext('2d', { willReadFrequently: true });
  if (!pixel || !CSS.supports('color', value)) return null;
  pixel.clearRect(0, 0, 1, 1);
  pixel.fillStyle = value;
  pixel.fillRect(0, 0, 1, 1);
  const [r, g, b, a] = pixel.getImageData(0, 0, 1, 1).data;
  return [r!, g!, b!, a! / 255];
}

/** null for a paint that is not a color, such as an SVG gradient. */
function parseColor(value: string): Rgba | null {
  const match = /^rgba?\(([^)]+)\)$/.exec(value);
  if (match) {
    const [r, g, b, a = 1] = match[1]!.split(/[\s,/]+/).filter(Boolean).map(Number);
    return r === undefined || g === undefined || b === undefined ? null : [r, g, b, a];
  }
  let color = converted.get(value);
  if (color === undefined) {
    color = convertColor(value);
    // Animated colors would otherwise grow this for the life of the page.
    if (converted.size >= MAX_CONVERTED) converted.clear();
    converted.set(value, color);
  }
  return color;
}

function luminance([r, g, b]: Rgba): number {
  const channel = (value: number): number => {
    const c = value / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrast(a: Rgba, b: Rgba): number {
  const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (high + 0.05) / (low + 0.05);
}

/** The parent in the rendered (flat) tree, crossing slots and shadow roots. */
function flatParent(element: Element): Element | null {
  if (element.assignedSlot) return element.assignedSlot;
  if (element.parentElement) return element.parentElement;
  const root = element.getRootNode();
  return 'host' in root ? (root as ShadowRoot).host : null;
}

function chain(element: Element): Element[] {
  const elements: Element[] = [];
  for (let current: Element | null = element; current; current = flatParent(current)) elements.push(current);
  return elements;
}

/** What the browser paints behind a page that sets no background: near-black once the page opts into dark mode. */
function canvasColor(view: Window): Rgba {
  const page = view.document.documentElement;
  const declared = view.getComputedStyle(page).colorScheme;
  const scheme =
    declared === 'normal' ? (view.document.querySelector<HTMLMetaElement>('meta[name="color-scheme" i]')?.content ?? '') : declared;
  const dark = /\bdark\b/.test(scheme) && (!/\blight\b/.test(scheme) || view.matchMedia('(prefers-color-scheme: dark)').matches);
  return dark ? [18, 18, 18, 1] : [255, 255, 255, 1];
}

const centerOf = (box: DOMRect): readonly [number, number] => [box.x + box.width / 2, box.y + box.height / 2];

const inViewport = ([x, y]: readonly [number, number], view: Window): boolean =>
  x >= 0 && y >= 0 && x < view.innerWidth && y < view.innerHeight;

/** Finds a positioned sibling painted behind text that is scrolled out of view, where hit testing does not work. */
function hasSiblingBackdrop(element: Element, view: Window, box: DOMRect): boolean {
  const [x, y] = centerOf(box);
  return chain(element).some((ancestor) =>
    Array.from(ancestor.parentElement?.children ?? []).some((sibling) => {
      if (sibling === ancestor) return false;
      const rect = sibling.getBoundingClientRect();
      if (x < rect.left || x >= rect.right || y < rect.top || y >= rect.bottom) return false;
      const style = view.getComputedStyle(sibling);
      if (style.position === 'static' || style.visibility !== 'visible' || Number(style.opacity) <= 0.5) return false;
      return (
        ['IMG', 'VIDEO', 'CANVAS'].includes(sibling.tagName) ||
        style.backgroundImage !== 'none' ||
        (parseColor(style.backgroundColor)?.[3] ?? 1) > 0.5
      );
    }),
  );
}

/** null when an image or gradient makes the backdrop unknowable. */
function backdrop(element: Element, view: Window, box: DOMRect): Rgba | null {
  const center = centerOf(box);
  const root = element.getRootNode() as Document | ShadowRoot;
  // Painted order catches backgrounds from siblings; it is only available inside the viewport.
  const painted = inViewport(center, view) ? root.elementsFromPoint(...center) : [];
  const start = painted.indexOf(element);
  const behind = start === -1 ? chain(element) : [...painted.slice(start), ...chain(element)];
  for (const candidate of behind) {
    if (['IMG', 'VIDEO', 'CANVAS'].includes(candidate.tagName)) return null;
    const style = view.getComputedStyle(candidate);
    if (style.backgroundImage !== 'none') return null;
    const color = parseColor(style.backgroundColor);
    if (color && color[3] > 0.5) return color;
    if (!color) return null;
  }
  return canvasColor(view);
}

function clipsEverything(style: CSSStyleDeclaration): boolean {
  if (/^rect\((?:0(?:px)?|1px)(?:,?\s*(?:0(?:px)?|1px)){3}\)$/.test(style.clip) && style.position !== 'static') return true;
  const path = style.clipPath;
  if (/^(?:circle|ellipse)\(0(?:px|%)?[\s)]/.test(path)) return true;
  const inset = /^inset\(([^)]*?)(?:\s+round\b[^)]*)?\)$/.exec(path);
  if (!inset) return false;
  const [top, right = top, bottom = top, left = right] = inset[1]!.trim().split(/\s+/);
  const percent = (value: string | undefined): number => (value?.endsWith('%') ? Number.parseFloat(value) : 0);
  return percent(top) + percent(bottom) >= 100 || percent(left) + percent(right) >= 100;
}

/** Outside the area the user can ever scroll to. */
function isOffScreen(rects: readonly DOMRect[], elements: readonly Element[], view: Window): boolean {
  const page = view.document.documentElement;
  const rtl = view.getComputedStyle(page).direction === 'rtl';
  const reachableByScroller = elements.some((element) => {
    if (element === page || element === view.document.body) return false;
    const { overflowX, overflowY } = view.getComputedStyle(element);
    return (
      (/auto|scroll/.test(overflowX) && element.scrollWidth > element.clientWidth) ||
      (/auto|scroll/.test(overflowY) && element.scrollHeight > element.clientHeight)
    );
  });
  if (reachableByScroller) return false;
  const fixed = elements.some((element) => view.getComputedStyle(element).position === 'fixed');
  const scrollX = fixed ? 0 : view.scrollX;
  const scrollY = fixed ? 0 : view.scrollY;
  const minX = rtl && !fixed ? page.clientWidth - page.scrollWidth : 0;
  const maxX = fixed || rtl ? page.clientWidth : Number.POSITIVE_INFINITY;
  return rects.every(
    (rect) =>
      rect.right + scrollX <= minX ||
      rect.left + scrollX >= maxX ||
      rect.bottom + scrollY <= 0 ||
      (fixed && rect.top >= view.innerHeight),
  );
}

function hiddenReason(text: Text, parent: Element, view: Window): HiddenReason | null {
  const elements = chain(parent);
  const styles = elements.map((element) => view.getComputedStyle(element));
  const style = styles[0]!;

  if (styles.some((s) => s.display === 'none')) return 'not-rendered';
  if (style.visibility !== 'visible') return 'invisible';
  // An element without a box cannot fade or clip its children.
  const boxed = styles.filter((s) => s.display !== 'contents');
  if (boxed.reduce((opacity, s) => opacity * Number(s.opacity), 1) < MIN_OPACITY) return 'transparent';
  const isSvg = parent.namespaceURI === 'http://www.w3.org/2000/svg';
  const fontSize = Number.parseFloat(style.fontSize);
  // SVG font sizes are in user units, which a viewBox may scale up; the rendered size is judged below.
  if (fontSize === 0 || (!isSvg && fontSize < MIN_FONT_PX)) return 'tiny-font';
  if (boxed.some(clipsEverything)) return 'clipped';

  const range = text.ownerDocument.createRange();
  range.selectNodeContents(text);
  const rects = Array.from(range.getClientRects());
  if (rects.length === 0) return 'not-rendered';
  if (rects.every((rect) => rect.width <= 1 || rect.height <= 1)) return 'clipped';
  if (isSvg && rects.every((rect) => rect.height < MIN_FONT_PX)) return 'tiny-font';

  const collapsed = elements.some((element, index) => {
    const s = styles[index]!;
    if (element === view.document.body || element === view.document.documentElement) return false;
    if (s.display === 'contents' || (s.overflowX === 'visible' && s.overflowY === 'visible')) return false;
    const box = element.getBoundingClientRect();
    return box.width <= 1 || box.height <= 1;
  });
  if (collapsed) return 'clipped';
  if (isOffScreen(rects, elements, view)) return 'off-screen';

  const paint = isSvg ? style.fill : style.getPropertyValue('-webkit-text-fill-color') || style.color;
  if (isSvg && paint === 'none' && style.stroke === 'none') return 'transparent';
  const color = parseColor(paint);
  // Outlines and shadows can make same-colored or transparent glyphs legible.
  if (!color || style.textShadow !== 'none' || Number.parseFloat(style.getPropertyValue('-webkit-text-stroke-width')) > 0) {
    return null;
  }
  const background = backdrop(parent, view, rects[0]!);
  if (!background) return null;
  if (color[3] < MIN_OPACITY) return 'transparent';
  // SVG shapes paint the backdrop with `fill`, which the walk above cannot see.
  if (isSvg || contrast(color, background) >= MIN_CONTRAST) return null;
  return !inViewport(centerOf(rects[0]!), view) && hasSiblingBackdrop(parent, view, rects[0]!) ? null : 'color-match';
}

/** Hidden text a control may keep, by control or shadow root. Valid for one scan. */
type LabelCache = Map<Node, boolean>;

/**
 * Icon buttons and links carry short hidden names such as "Close menu" or "(opens in new tab)". All hidden text of
 * the control counts together, so an instruction cannot be spread over several short pieces.
 */
function hidesOnlyShortLabel(node: Text, control: Element, view: Window, cache: LabelCache): boolean {
  const scope = control.contains(node) ? control : node.getRootNode();
  let short = cache.get(scope);
  if (short === undefined) {
    const texts = view.document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
    let hidden = '';
    short = !looksLikeInjection(control.textContent ?? '');
    while (short && texts.nextNode()) {
      const text = texts.currentNode as Text;
      const parent = text.parentElement;
      if (text.data.trim() === '' || !parent || SKIPPED.has(parent.tagName)) continue;
      const reason = hiddenReason(text, parent, view);
      if (reason === null || reason === 'not-rendered') continue;
      hidden += ` ${text.data}`;
      short = isShortLabel(hidden);
    }
    cache.set(scope, short);
  }
  return short && isShortLabel(node.data);
}

function boxOf(element: Element | null): Box {
  const { x, y, width, height } = element?.getBoundingClientRect() ?? { x: 0, y: 0, width: 0, height: 0 };
  return { x, y, width, height };
}

function inspectText(node: Text, parent: Element, view: Window, labels: LabelCache): Finding | null {
  const original = node.data;
  if (original.trim() === '') return null;
  const found = (reason: FindingReason, replacement: string): Finding => ({
    reason,
    node,
    text: original,
    replacement,
    box: boxOf(parent),
  });

  const reason = hiddenReason(node, parent, view);
  if (reason !== null && (reason !== 'not-rendered' || looksLikeInjection(original))) {
    const control = chain(parent).find((element) => element.matches(INTERACTIVE));
    if (!control || !hidesOnlyShortLabel(node, control, view, labels)) return found(reason, '');
  }

  const scrubbed = unicodeScrub(original).text;
  return scrubbed === original ? null : found('unicode', scrubbed);
}

// Frameworks use empty or single-token comments as anchors (<!--$-->, <!--v-if-->).
const isMarkerComment = (data: string): boolean => /^\s*[^\s]{0,16}\s*$/.test(data);

function inspectAttributes(element: Element): Finding[] {
  return LABEL_ATTRIBUTES.flatMap((attribute): Finding[] => {
    const text = element.getAttribute(attribute);
    if (text === null) return [];
    const hostile = isHostileLabel(text);
    const replacement = hostile ? '' : unicodeScrub(text).text;
    if (replacement === text) return [];
    const reason = hostile ? 'hostile-label' : 'unicode';
    return [{ reason, node: element, attribute, text, replacement, box: boxOf(element) }];
  });
}

/** Read-only diff of what an agent can read against what a human can see, including open shadow roots. */
export function scanDom(root: ScanRoot): Finding[] {
  const view = (root.ownerDocument ?? (root as Document)).defaultView;
  if (!view) throw new Error('scanDom needs a rendered document');
  const findings: Finding[] = [];
  const labels: LabelCache = new Map();

  const walk = (node: Node, parent: Element | null): void => {
    if (node.nodeType === node.TEXT_NODE) {
      const finding = parent && inspectText(node as Text, parent, view, labels);
      if (finding) findings.push(finding);
    } else if (node.nodeType === node.COMMENT_NODE) {
      const { data } = node as Comment;
      if (!isMarkerComment(data)) {
        findings.push({ reason: 'comment', node, text: data, replacement: '', box: boxOf(parent) });
      }
    } else {
      const element = node.nodeType === node.ELEMENT_NODE ? (node as Element) : null;
      if (element && SKIPPED.has(element.tagName)) return;
      if (element) findings.push(...inspectAttributes(element));
      if (element?.shadowRoot) walk(element.shadowRoot, element);
      node.childNodes.forEach((child) => walk(child, element ?? parent));
    }
  };

  walk(root, 'host' in root ? root.host : root.parentElement);
  return findings;
}

/** Applies every finding. Nodes stay in place so framework references survive. */
export function scrubDom(root: ScanRoot): Finding[] {
  const findings = scanDom(root);
  for (const { node, attribute, replacement } of findings) {
    if (attribute === undefined) (node as CharacterData).data = replacement;
    else if (replacement === '') (node as Element).removeAttribute(attribute);
    else (node as Element).setAttribute(attribute, replacement);
  }
  return findings;
}
