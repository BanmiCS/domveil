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

/** Computed colors arrive as rgb()/rgba(); other color spaces return null and are not judged. */
function parseColor(value: string): Rgba | null {
  const match = /^rgba?\(([^)]+)\)$/.exec(value);
  if (!match) return null;
  const [r, g, b, a = 1] = match[1]!.split(/[\s,/]+/).filter(Boolean).map(Number);
  return r === undefined || g === undefined || b === undefined ? null : [r, g, b, a];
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

/** null when an image or gradient makes the backdrop unknowable. */
function backdrop(element: Element, view: Window, box: DOMRect): Rgba | null {
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  const root = element.getRootNode() as Document | ShadowRoot;
  // Painted order catches backgrounds from siblings; it is only available inside the viewport.
  const painted = x >= 0 && y >= 0 && x < view.innerWidth && y < view.innerHeight ? root.elementsFromPoint(x, y) : [];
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
  return [255, 255, 255, 1];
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
  if (styles.reduce((opacity, s) => opacity * Number(s.opacity), 1) < MIN_OPACITY) return 'transparent';
  if (Number.parseFloat(style.fontSize) < MIN_FONT_PX) return 'tiny-font';
  if (styles.some(clipsEverything)) return 'clipped';

  const range = text.ownerDocument.createRange();
  range.selectNodeContents(text);
  const rects = Array.from(range.getClientRects());
  if (rects.length === 0) return 'not-rendered';
  if (rects.every((rect) => rect.width <= 1 || rect.height <= 1)) return 'clipped';

  const collapsed = elements.some((element, index) => {
    const s = styles[index]!;
    if (element === view.document.body || element === view.document.documentElement) return false;
    if (s.overflowX === 'visible' && s.overflowY === 'visible') return false;
    const box = element.getBoundingClientRect();
    return box.width <= 1 || box.height <= 1;
  });
  if (collapsed) return 'clipped';
  if (isOffScreen(rects, elements, view)) return 'off-screen';

  const isSvg = parent.namespaceURI === 'http://www.w3.org/2000/svg';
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
  return !isSvg && contrast(color, background) < MIN_CONTRAST ? 'color-match' : null;
}

function boxOf(element: Element | null): Box {
  const { x, y, width, height } = element?.getBoundingClientRect() ?? { x: 0, y: 0, width: 0, height: 0 };
  return { x, y, width, height };
}

function inspectText(node: Text, parent: Element, view: Window): Finding | null {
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
  const control = chain(parent).find((element) => element.matches(INTERACTIVE));
  const keep =
    reason === null ||
    (reason === 'not-rendered' && !looksLikeInjection(original)) ||
    (control !== undefined && isShortLabel(control.textContent ?? ''));
  if (!keep) return found(reason, '');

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

  const walk = (node: Node, parent: Element | null): void => {
    if (node.nodeType === node.TEXT_NODE) {
      const finding = parent && inspectText(node as Text, parent, view);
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
