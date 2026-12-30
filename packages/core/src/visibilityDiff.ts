import { isCitation, isHostileLabel, isPlainLabel, isShortLabel, isSpokenText, looksLikeInjection, type LabelContext } from './patterns.js';
import { unicodeScrub } from './unicodeScrub.js';

/** Techniques that hide text from a human while leaving it readable to an agent. */
export type HiddenReason =
  | 'transparent'
  | 'invisible'
  | 'tiny-font'
  | 'color-match'
  | 'clipped'
  | 'off-screen'
  /** Visible within its document, but the frame around that document is not. */
  | 'hidden-frame'
  /** No layout box. Ordinary UI does this too, so it is reported only for injection-like text. */
  | 'not-rendered';

export type FindingReason =
  | HiddenReason
  | 'comment'
  | 'hostile-label'
  | 'pseudo-content'
  | 'unicode'
  /** An instruction in a form field that nobody sees. */
  | 'form-value'
  /** An instruction on its way to the clipboard. */
  | 'clipboard';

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
  /** Set when the payload is an attribute of `node`, or generated content, which an attribute overrides. */
  readonly attribute?: string;
  /** Set when the payload is what a form field holds now, which its markup does not show. */
  readonly property?: 'value';
  /** Set when the payload is the `content` of this pseudo-element of `node`. */
  readonly pseudo?: Pseudo;
  /** The offending text as found. */
  readonly text: string;
  /** What `scrubDom` writes in its place; empty removes it. */
  readonly replacement: string;
  /** Viewport box of the nearest rendered element, for threat overlays. */
  readonly box: Box;
}

export type Pseudo = '::before' | '::after';

/** Pass a closed shadow root directly: it cannot be reached from its host. */
export type ScanRoot = Document | Element | ShadowRoot;

const SKIPPED = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);
const NEVER_READ = Array.from(SKIPPED).join(',');
export const LABEL_ATTRIBUTES: readonly string[] = [
  'aria-label',
  'aria-description',
  'aria-valuetext',
  'aria-roledescription',
  'aria-placeholder',
  'aria-braillelabel',
  'aria-brailleroledescription',
  'alt',
  'title',
  'placeholder',
  'label',
];
/** What copy buttons put on the clipboard, by the convention of clipboard.js and its successors. */
const CLIPBOARD_ATTRIBUTES = ['data-clipboard-text', 'data-copy-text', 'data-copy'];
const DECORATIVE = '[role="presentation"], [role="none"], [aria-hidden="true"]';
/** What overrides the generated content of each pseudo-element. */
const PSEUDO_ATTRIBUTES: Readonly<Record<Pseudo, string>> = { '::before': 'data-domveil-before', '::after': 'data-domveil-after' };
/** Their boxes are drawn by the browser, so they have no pseudo-elements. */
const REPLACED = new Set(['IMG', 'INPUT', 'TEXTAREA', 'SELECT', 'IFRAME', 'VIDEO', 'AUDIO', 'CANVAS', 'OBJECT', 'EMBED', 'BR', 'WBR']);
const INTERACTIVE =
  'a[href], button, input, select, textarea, label, summary, [role="button"], [role="link"], [role="menuitem"], [role="tab"], [role="checkbox"], [role="switch"], [role="option"]';
const MIN_OPACITY = 0.05;
/** Text up to this size is a line of specks. */
const MAX_TINY_PX = 2;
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

/** How an element looks together with everything around it. */
interface Look {
  readonly style: CSSStyleDeclaration;
  /** Some part of the way up has `display: none`. */
  readonly notRendered: boolean;
  /** Product of all opacities. */
  readonly opacity: number;
  /** Cut away by `clip` or `clip-path`. */
  readonly clipped: boolean;
  /** Cut off by a box that is at most a pixel wide or high, the element's own included. */
  readonly collapsed: boolean;
  /** Taken out of the layout and cut away or down to a pixel, the way text for screen readers is. */
  readonly spoken: boolean;
  /** Inside something that scrolls, which could bring it into view. */
  readonly scrolls: boolean;
  readonly fixed: boolean;
}

/** Which elements have which background color. May name more than there are, never fewer. */
export type Palette = Map<string, Set<Element>>;

/** One reading of the page. Valid as long as nothing changes, so every scan starts a new one. */
interface Scene {
  readonly view: Window;
  readonly looks: Map<Element, Look>;
  /** Hidden text a control may keep, by control or shadow root. */
  readonly labels: Map<Node, boolean>;
  /** The elements that text of a color would blend into. null if it would blend into the empty page. */
  readonly traps: Map<string, ReadonlySet<Element> | null>;
  readonly boxes: Map<Element, DOMRect>;
  readonly palette: Palette;
  /** Trees that the palette does not know yet. */
  readonly unread: Set<Node>;
  readonly isPartial: boolean;
  canvas?: Rgba;
  rtl?: boolean;
}

const sceneOf = (view: Window, palette: Palette = new Map(), unread: Iterable<Node> = [], isPartial = false): Scene => ({
  view,
  palette,
  unread: new Set(unread),
  isPartial,
  looks: new Map(),
  labels: new Map(),
  traps: new Map(),
  boxes: new Map(),
});

const NOWHERE = { notRendered: false, opacity: 1, clipped: false, collapsed: false, spoken: false, scrolls: false, fixed: false };

function lookAt(element: Element, scene: Scene): Look {
  const known = scene.looks.get(element);
  if (known) return known;
  const { view } = scene;
  const around = flatParent(element);
  const outer = around ? lookAt(around, scene) : NOWHERE;
  const style = view.getComputedStyle(element);
  const { display, overflowX, overflowY } = style;
  // An element without a box cannot fade or clip its children.
  const hasBox = display !== 'contents';
  const isPage = element === view.document.body || element === view.document.documentElement;
  const fixed = outer.fixed || style.position === 'fixed';
  const canScroll =
    !isPage &&
    ((/auto|scroll/.test(overflowX) && element.scrollWidth > element.clientWidth) ||
      (/auto|scroll/.test(overflowY) && element.scrollHeight > element.clientHeight));
  const isClipped = hasBox && clipsEverything(style);
  const isCollapsed = hasBox && !isPage && (overflowX !== 'visible' || overflowY !== 'visible') && isSliver(element.getBoundingClientRect());
  const look: Look = {
    style,
    notRendered: outer.notRendered || display === 'none',
    opacity: hasBox ? outer.opacity * Number(style.opacity) : outer.opacity,
    clipped: outer.clipped || isClipped,
    collapsed: outer.collapsed || isCollapsed,
    spoken: outer.spoken || ((isClipped || isCollapsed) && (style.position === 'absolute' || fixed)),
    // A box that is out of reach itself brings nothing into view by scrolling.
    scrolls: outer.scrolls || (canScroll && !isOffScreen([element.getBoundingClientRect()], { scrolls: false, fixed }, scene)),
    fixed,
  };
  scene.looks.set(element, look);
  return look;
}

const isSliver = ({ width, height }: DOMRect): boolean => width <= 1 || height <= 1;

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
function hasSiblingBackdrop(element: Element, { view }: Scene, box: DOMRect): boolean {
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
function backdrop(element: Element, scene: Scene, box: DOMRect): Rgba | null {
  const center = centerOf(box);
  const root = element.getRootNode() as Document | ShadowRoot;
  // Painted order catches backgrounds from siblings; it is only available inside the viewport.
  const painted = inViewport(center, scene.view) ? root.elementsFromPoint(...center) : [];
  const start = painted.indexOf(element);
  const behind = start === -1 ? chain(element) : [...painted.slice(start), ...chain(element)];
  for (const candidate of behind) {
    if (['IMG', 'VIDEO', 'CANVAS'].includes(candidate.tagName)) return null;
    const { style } = lookAt(candidate, scene);
    if (style.backgroundImage !== 'none') return null;
    const color = parseColor(style.backgroundColor);
    if (color && color[3] > 0.5) return color;
    if (!color) return null;
  }
  return (scene.canvas ??= canvasColor(scene.view));
}

/** Adds every element in a tree, open shadow roots included. */
export function addToPalette(palette: Palette, tree: ParentNode, looks?: ReadonlyMap<Element, Look>): void {
  const view = viewOf(tree as Node);
  const add = (element: Element): void => {
    const { backgroundColor } = looks?.get(element)?.style ?? view.getComputedStyle(element);
    // By far the most common one. It never hides anything.
    if (backgroundColor !== 'rgba(0, 0, 0, 0)') {
      const elements = palette.get(backgroundColor);
      if (elements) elements.add(element);
      else palette.set(backgroundColor, new Set([element]));
    }
    if (element.shadowRoot) addToPalette(palette, element.shadowRoot, looks);
  };
  if ((tree as Node).nodeType === 1) add(tree as Element);
  for (const element of tree.querySelectorAll('*')) add(element);
}

function completePalette({ palette, unread, looks }: Scene): void {
  for (const tree of unread) addToPalette(palette, tree as Document | ShadowRoot, looks);
  unread.clear();
}

/** Text over none of the backgrounds it would blend into needs no closer look at what is painted behind it. */
function standsOut(element: Element, paint: string, color: Rgba, scene: Scene, box: DOMRect): boolean {
  const { view, palette, boxes } = scene;
  let traps = scene.traps.get(paint);
  if (traps === undefined) {
    completePalette(scene);
    const blendsInto = (background: Rgba | null): boolean => background !== null && background[3] > 0.5 && contrast(color, background) < MIN_CONTRAST;
    traps = blendsInto((scene.canvas ??= canvasColor(view))) ? null : new Set(Array.from(palette).flatMap(([value, elements]) => (blendsInto(parseColor(value)) ? [...elements] : [])));
    scene.traps.set(paint, traps);
  }
  if (traps === null) return false;
  if (traps.size === 0) return true;
  const [x, y] = centerOf(box);
  for (const trap of traps) {
    let area = boxes.get(trap);
    if (!area) boxes.set(trap, (area = trap.getBoundingClientRect()));
    if (x >= area.left && x <= area.right && y >= area.top && y <= area.bottom) return false;
  }
  // Text may run out of the box whose background counts as its own.
  for (let current: Element | null = element; current; current = flatParent(current)) if (traps.has(current)) return false;
  return true;
}

function clipsEverything(style: CSSStyleDeclaration): boolean {
  if (style.clip === 'auto' && style.clipPath === 'none') return false;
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
function isOffScreen(rects: readonly DOMRect[], { scrolls, fixed }: Pick<Look, 'scrolls' | 'fixed'>, scene: Scene): boolean {
  if (scrolls) return false;
  const { view } = scene;
  const page = view.document.documentElement;
  const rtl = (scene.rtl ??= view.getComputedStyle(page).direction === 'rtl');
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

/** Styles that hide an element and everything in it. */
function fades({ notRendered, style, opacity }: Look): HiddenReason | null {
  if (notRendered) return 'not-rendered';
  if (style.visibility !== 'visible') return 'invisible';
  return opacity < MIN_OPACITY ? 'transparent' : null;
}

/** For an element as a whole, such as a frame or an image. */
export const hiddenElement = (element: Element, view: Window): HiddenReason | null => hiddenIn(sceneOf(view), element);

function hiddenIn(scene: Scene, element: Element): HiddenReason | null {
  const look = lookAt(element, scene);
  const faded = fades(look);
  if (faded) return faded;
  if (look.clipped) return 'clipped';
  if (look.style.display === 'contents') return null;
  const box = element.getBoundingClientRect();
  const around = flatParent(element);
  if (isSliver(box) || (around && lookAt(around, scene).collapsed)) return 'clipped';
  // Scrolling inside the element does not move the element.
  return isOffScreen([box], { scrolls: around !== null && lookAt(around, scene).scrolls, fixed: look.fixed }, scene) ? 'off-screen' : null;
}

/** Colors that make glyphs in `box` invisible. `own` is the background the text brings along, if any. */
function blends(element: Element, style: CSSStyleDeclaration, paint: string, scene: Scene, box: DOMRect, own?: string): HiddenReason | null {
  const color = parseColor(paint);
  if (!color) return null;
  const painted = own === undefined ? null : parseColor(own);
  const bringsBackground = painted !== null && painted[3] > 0.5;
  // The usual case, and far cheaper than finding out what is behind the text.
  if (!bringsBackground && color[3] >= MIN_OPACITY && standsOut(element, paint, color, scene, box)) return null;
  // Outlines and shadows can make same-colored or transparent glyphs legible.
  if (style.textShadow !== 'none' || Number.parseFloat(style.getPropertyValue('-webkit-text-stroke-width')) > 0) {
    return null;
  }
  const background = bringsBackground ? painted : backdrop(element, scene, box);
  if (!background) return null;
  if (color[3] < MIN_OPACITY) return 'transparent';
  // SVG shapes paint the backdrop with `fill`, which the walk above cannot see.
  if (element.namespaceURI === SVG || contrast(color, background) >= MIN_CONTRAST) return null;
  return !inViewport(centerOf(box), scene.view) && hasSiblingBackdrop(element, scene, box) ? null : 'color-match';
}

const SVG = 'http://www.w3.org/2000/svg';
const SVG_LABELS = 'title, desc, metadata';

function hiddenReason(text: Text, parent: Element, scene: Scene): HiddenReason | null {
  const look = lookAt(parent, scene);
  const { style } = look;
  const faded = fades(look);
  if (faded) return faded;
  const isSvg = parent.namespaceURI === SVG;
  const fontSize = Number.parseFloat(style.fontSize);
  // SVG font sizes are in user units, which a viewBox may scale up; the rendered size is judged below.
  if (fontSize === 0 || (!isSvg && fontSize <= MAX_TINY_PX)) return 'tiny-font';
  if (look.clipped) return 'clipped';

  const range = text.ownerDocument.createRange();
  range.selectNodeContents(text);
  const rects = Array.from(range.getClientRects());
  if (rects.length === 0) return 'not-rendered';
  if (rects.every(isSliver)) return 'clipped';
  if (isSvg && rects.every((rect) => rect.height <= MAX_TINY_PX)) return 'tiny-font';

  if (look.collapsed) return 'clipped';
  if (isOffScreen(rects, look, scene)) return 'off-screen';

  const paint = isSvg ? style.fill : style.getPropertyValue('-webkit-text-fill-color') || style.color;
  if (isSvg && paint === 'none' && style.stroke === 'none') return 'transparent';
  return blends(parent, style, paint, scene, rects[0]!);
}

/** Splits a computed `content` value into the text it draws and the alternative text that only assistive tools read. */
export function parseContent(content: string): { readonly shown: string; readonly alt: string } {
  let shown = '';
  let alt = '';
  let inAlt = false;
  // Functions such as url() and counter() come first, because their arguments may hold quotes and slashes.
  for (const [token, quoted] of content.matchAll(/[\w-]+\((?:"(?:[^"\\]|\\.)*"|[^()"]|\([^()]*\))*\)|"((?:[^"\\]|\\.)*)"|\//g)) {
    if (token === '/') inAlt = true;
    if (quoted === undefined) continue;
    const text = quoted.replace(/\\(?:([0-9a-f]{1,6})\s?|(.))/gi, (_match, hex?: string, char?: string) =>
      hex ? String.fromCodePoint(Math.min(Number.parseInt(hex, 16), 0x10ffff)) : (char ?? ''),
    );
    if (inAlt) alt += text;
    else shown += text;
  }
  return { shown, alt };
}

/** Generated content has no node and no box to measure, so its place is worked out from the host and its own offsets. */
function hiddenPseudoReason(host: Element, style: CSSStyleDeclaration, scene: Scene): HiddenReason | null {
  const outer = lookAt(host, scene);
  const hasBox = style.display !== 'contents';
  const faded = fades({ ...outer, style, notRendered: outer.notRendered || style.display === 'none', opacity: outer.opacity * (hasBox ? Number(style.opacity) : 1) });
  if (faded) return faded;
  if (Number.parseFloat(style.fontSize) <= MAX_TINY_PX) return 'tiny-font';
  if (outer.clipped || (hasBox && clipsEverything(style)) || outer.collapsed) return 'clipped';

  const px = (value: string): number => Number.parseFloat(value) || 0;
  const transform = new DOMMatrix(style.transform === 'none' ? '' : style.transform);
  if (Math.hypot(transform.a, transform.b) < 0.02 || Math.hypot(transform.c, transform.d) < 0.02) return 'clipped';
  const clips = style.overflowX !== 'visible' || style.overflowY !== 'visible';
  if (clips && (Number.parseFloat(style.width) <= 1 || Number.parseFloat(style.height) <= 1)) return 'clipped';
  if (outer.style.display === 'contents') return null;

  const around = host.getBoundingClientRect();
  const positioned = style.position === 'absolute' || style.position === 'fixed';
  const left = (style.position === 'fixed' ? 0 : around.x) + (style.position === 'static' ? 0 : px(style.left));
  const top = (style.position === 'fixed' ? 0 : around.y) + (style.position === 'static' ? 0 : px(style.top));
  const box = new DOMRect(
    left + transform.e + px(style.textIndent),
    top + transform.f,
    positioned ? px(style.width) : around.width,
    positioned ? px(style.height) : around.height,
  );
  if (isOffScreen([box], outer, scene)) return 'off-screen';
  if (style.backgroundImage !== 'none') return null;
  return blends(host, style, style.getPropertyValue('-webkit-text-fill-color') || style.color, scene, box, style.backgroundColor);
}

/**
 * Icon buttons and links carry short hidden names such as "Close menu" or "(opens in new tab)". All hidden text of
 * the control counts together, so an instruction cannot be spread over several short pieces.
 */
function hidesOnlyShortLabel(node: Text, control: Element, scene: Scene): boolean {
  const scope = control.contains(node) ? control : node.getRootNode();
  let short = scene.labels.get(scope);
  if (short === undefined) {
    const texts = scene.view.document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
    let hidden = '';
    short = !looksLikeInjection(control.textContent ?? '');
    while (short && texts.nextNode()) {
      const text = texts.currentNode as Text;
      const parent = text.parentElement;
      if (text.data.trim() === '' || !parent || SKIPPED.has(parent.tagName)) continue;
      const reason = hiddenReason(text, parent, scene);
      if (reason === null || reason === 'not-rendered') continue;
      hidden += ` ${text.data}`;
      short = isShortLabel(hidden);
    }
    scene.labels.set(scope, short);
  }
  return short && isShortLabel(node.data);
}

function boxOf(element: Element | null): Box {
  const { x, y, width, height } = element?.getBoundingClientRect() ?? { x: 0, y: 0, width: 0, height: 0 };
  return { x, y, width, height };
}

/** Text for screen readers since the last text that everybody sees. An instruction may come in pieces. */
type SpokenRun = Finding[];

function inspectText(node: Text, parent: Element, scene: Scene, inHiddenFrame: boolean, run: SpokenRun): Finding | null {
  const original = node.data;
  if (original.trim() === '') return null;
  const found = (reason: FindingReason, replacement: string): Finding => ({
    reason,
    node,
    text: original,
    replacement,
    box: boxOf(parent),
  });

  const drawing = parent.closest(SVG_LABELS);
  if (drawing?.namespaceURI === SVG && drawing.parentElement) {
    // A label in the form of an element. It never has a box, so what counts is the shape it describes.
    const { parentElement: labelled } = drawing;
    const hidden = inHiddenFrame || labelled.closest(DECORATIVE) ? 'transparent' : hiddenIn(scene, labelled);
    // Titles show up as tooltips. Nobody ever sees the others.
    const context = hidden !== null && hidden !== 'not-rendered' ? 'unseen' : drawing.localName === 'title' ? 'seen' : 'doubtful';
    if (isHostileLabel(original, context)) return { ...found('hostile-label', ''), box: boxOf(labelled) };
  }

  const reason = hiddenReason(node, parent, scene);
  if (reason !== null && isWorthHiding(reason, original)) {
    const control = chain(parent).find((element) => element.matches(INTERACTIVE));
    if (!control || !hidesOnlyShortLabel(node, control, scene)) {
      // Headings of tables that are laid out as something else are often set in no size at all.
      const isSpoken = reason === 'clipped' ? lookAt(parent, scene).spoken : reason === 'tiny-font' && isPlainLabel(original);
      if (inHiddenFrame || !isSpoken) return found(reason, '');
      run.push(found(reason, ''));
      return null;
    }
  } else if (inHiddenFrame && !isShortLabel(original)) {
    return found('hidden-frame', '');
  }

  const scrubbed = unicodeScrub(original).text;
  return scrubbed === original ? null : found('unicode', scrubbed);
}

/** Neither of the first two is in the accessibility tree, and closed menus and dialogs use both. */
function isWorthHiding(reason: HiddenReason, text: string): boolean {
  if (reason === 'not-rendered') return looksLikeInjection(text);
  return reason !== 'invisible' || isHostileLabel(text, 'unseen');
}

/**
 * What frameworks find their way by when they take over server-rendered markup; without them they throw or render twice.
 * Most are empty or a single short token (<!--$-->, <!--[-->, <!--v-if-->). Longer ones are spelled out here to the last
 * character, so that no words fit in.
 */
const MARKER_COMMENTS: readonly RegExp[] = [
  /^\s*\S{0,16}\s*$/,
  // Lit. The digest is always the base64 of eight bytes.
  /^lit-part [A-Za-z\d+/]{11}=$/,
  /^lit-node \d{1,6}$/,
  // Vue
  /^teleport (?:start|end|anchor|start anchor)$/,
  // Svelte 4
  /^ HEAD_svelte-[a-z\d]{1,8}_(?:START|END) $/,
  // Astro
  /^server-island-(?:start|end)$/,
];

export const isMarkerComment = (data: string): boolean => MARKER_COMMENTS.some((marker) => marker.test(data));

/** What a human gets to see of the thing this label names. */
function labelContext(element: Element, attribute: string, label: string, scene: Scene): LabelContext {
  if (element.closest(DECORATIVE)) return 'unseen';
  const hidden = hiddenIn(scene, element);
  // Closed menus and dialogs are not in the accessibility tree at all.
  if (hidden !== null && hidden !== 'not-rendered') return element.matches(INTERACTIVE) ? 'doubtful' : 'unseen';
  const shown = (element.textContent ?? '').replace(/\s+/g, ' ').trim().toLowerCase();
  const said = label.replace(/\s+/g, ' ').trim().toLowerCase();
  if (hidden === null && attribute === 'title' && element.matches('a[href]') && / \S/.test(shown) && said.startsWith(shown)) return 'tooltip';
  return /\p{L}{2}/u.test(shown) && !said.includes(shown) ? 'doubtful' : 'seen';
}

/** Form values and copy payloads are data that a page works with, so only what clearly addresses an agent is touched. */
function inspectData(element: Element, scene: Scene, inHiddenFrame: boolean): Finding[] {
  const found: Finding[] = [];
  const box = (): Box => boxOf(hiddenIn(scene, element) === 'not-rendered' ? element.parentElement : element);
  for (const attribute of CLIPBOARD_ATTRIBUTES) {
    const text = element.getAttribute(attribute);
    if (text !== null && looksLikeInjection(text)) found.push({ reason: 'clipboard', node: element, attribute, text, replacement: '', box: box() });
  }
  if (element.tagName !== 'INPUT' && element.tagName !== 'TEXTAREA') return found;
  const field = element as HTMLInputElement | HTMLTextAreaElement;
  const isHidden = (): boolean => inHiddenFrame || hiddenIn(scene, element) !== null;
  const written = element.tagName === 'INPUT' ? element.getAttribute('value') : null;
  if (written !== null && looksLikeInjection(written) && isHidden()) {
    found.push({ reason: 'form-value', node: element, attribute: 'value', text: written, replacement: '', box: box() });
  }
  // The text of a file input cannot be set. Everywhere else a script or the user may have changed the value.
  if (field.type !== 'file' && field.value !== field.defaultValue && looksLikeInjection(field.value) && isHidden()) {
    found.push({ reason: 'form-value', node: element, property: 'value', text: field.value, replacement: '', box: box() });
  }
  return found;
}

function inspectAttributes(element: Element, scene: Scene, inHiddenFrame: boolean): Finding[] {
  const labels = LABEL_ATTRIBUTES.flatMap((attribute): Finding[] => {
    const text = element.getAttribute(attribute);
    if (text === null) return [];
    // The context takes layout to find out, so only labels that the strictest one would reject get that far.
    const hostile =
      isHostileLabel(text, 'unseen') &&
      !(attribute === 'title' && element.matches('span.Z3988') && isCitation(text)) &&
      (inHiddenFrame || isHostileLabel(text, labelContext(element, attribute, text, scene)));
    const replacement = hostile ? '' : unicodeScrub(text).text;
    if (replacement === text) return [];
    const reason = hostile ? 'hostile-label' : 'unicode';
    return [{ reason, node: element, attribute, text, replacement, box: boxOf(element) }];
  });
  return [...labels, ...inspectData(element, scene, inHiddenFrame)];
}

/** Icons are often drawn as the background of a zero-width space. One of them, next to a short label at most, says nothing. */
function isLoneSpacer(shown: string): boolean {
  const rest = shown.replace(/^\u200B|\u200B$/, '');
  return rest !== shown && unicodeScrub(rest).text === rest && (rest.trim() === '' || isPlainLabel(rest));
}

function inspectPseudo(host: Element, pseudo: Pseudo, scene: Scene, inHiddenFrame: boolean): Finding | null {
  const style = scene.view.getComputedStyle(host, pseudo);
  const { content } = style;
  if (content === 'none' || content === 'normal' || content === '""') return null;
  const { shown, alt } = parseContent(content);
  const isSpacer = isLoneSpacer(shown);
  const clean = unicodeScrub(shown).text;
  // Icons, quotes, bullets and short badges are all generated content too.
  const mayHide = !isSpacer && shown.trim() !== '' && !isShortLabel(shown);
  const reason = mayHide ? (hiddenPseudoReason(host, style, scene) ?? (inHiddenFrame ? 'hidden-frame' : null)) : null;
  const hidden = reason !== null && (reason !== 'not-rendered' || looksLikeInjection(shown));
  const isAltClean = unicodeScrub(alt).text === alt && !isHostileLabel(alt, 'unseen');
  if (!hidden && (isSpacer || clean === shown) && isAltClean) return null;
  return {
    reason: 'pseudo-content',
    node: host,
    attribute: PSEUDO_ATTRIBUTES[pseudo],
    pseudo,
    text: shown + alt,
    replacement: hidden ? '' : clean,
    box: boxOf(host),
  };
}

export interface ScanOptions {
  /** The document sits in a frame that a human cannot see, so nothing in it is visible either. */
  readonly inHiddenFrame?: boolean;
}

/** What one look at a page, or at parts of it, came to. */
export interface Scan {
  readonly findings: readonly Finding[];
  /** Text for screen readers that may stay, but still counts when more of it turns up. */
  readonly spoken: readonly Finding[];
}

const isShadowRoot = (node: Node): node is ShadowRoot => node.nodeType === node.DOCUMENT_FRAGMENT_NODE && 'host' in node;

/** The node above another, crossing shadow roots. */
export const above = (node: Node): Node | null => node.parentNode ?? (isShadowRoot(node) ? node.host : null);

/** The same as far as one scan goes: a closed shadow root is not found from its host, so it is a top of its own. */
const aboveInScan = (node: Node): Node | null => (isShadowRoot(node) && node.host.shadowRoot !== node ? null : above(node));

function parentOf(node: Node): Element | null {
  const parent = above(node);
  return parent && isShadowRoot(parent) ? parent.host : (parent as Element | null)?.nodeType === 1 ? (parent as Element) : null;
}

const viewOf = (node: Node): Window => {
  const view = (node.ownerDocument ?? (node as Document)).defaultView;
  if (!view) throw new Error('scanning needs a rendered document');
  return view;
};

const MAX_NEIGHBOURS = 50;

/** Text for screen readers right before or after a part. An instruction may come in pieces, one change at a time. */
function spokenNextTo(part: Node, direction: 'before' | 'after', scene: Scene, inHiddenFrame: boolean): Finding[] {
  const texts = scene.view.document.createTreeWalker(part.getRootNode(), NodeFilter.SHOW_TEXT);
  let from = part;
  while (direction === 'after' && from.lastChild) from = from.lastChild;
  texts.currentNode = from;
  const run: SpokenRun = [];
  for (let looks = 0; looks < MAX_NEIGHBOURS && (direction === 'before' ? texts.previousNode() : texts.nextNode()); looks += 1) {
    const text = texts.currentNode as Text;
    const parent = parentOf(text);
    if (!parent || SKIPPED.has(parent.tagName) || !/\p{L}{2}/u.test(text.data)) continue;
    const before = run.length;
    inspectText(text, parent, scene, inHiddenFrame, run);
    if (run.length === before && hiddenReason(text, parent, scene) === null) break;
  }
  return direction === 'before' ? run.reverse() : run;
}

/** `surroundings` are elements around the parts: what their labels are held against has changed, but not what else is in them. */
function scan(parts: readonly Node[], surroundings: Iterable<Element>, scene: Scene, { inHiddenFrame = false }: ScanOptions): Scan {
  const findings: Finding[] = [];
  const spoken: Finding[] = [];
  let run: SpokenRun = [];
  /** Whether a text that everybody sees has come up yet in this part. */
  let isAtStart = false;
  let currentPart: Node = scene.view.document;

  /** Decides on the pieces so far, now that something visible follows them. */
  const endRun = (): void => {
    if (run.length === 0) return;
    if (isSpokenText(run.map(({ text }) => text).join(' '))) spoken.push(...run);
    else findings.push(...run);
    run = [];
  };

  const inspectElement = (element: Element): void => {
    if (element.hasAttributes()) findings.push(...inspectAttributes(element, scene, inHiddenFrame));
    if (REPLACED.has(element.tagName)) return;
    for (const pseudo of ['::before', '::after'] as const) {
      const finding = inspectPseudo(element, pseudo, scene, inHiddenFrame);
      if (finding) findings.push(finding);
    }
  };

  const walk = (node: Node, parent: Element | null): void => {
    if (node.nodeType === node.TEXT_NODE) {
      const pending = run.length;
      const finding = parent && inspectText(node as Text, parent, scene, inHiddenFrame, run);
      if (finding) findings.push(finding);
      else if (run.length > pending) {
        if (isAtStart) run.unshift(...spokenNextTo(currentPart, 'before', scene, inHiddenFrame));
        isAtStart = false;
      }
      // A full stop in between does not make two texts of one.
      else if ((pending > 0 || isAtStart) && /\p{L}{2}/u.test((node as Text).data) && parent && hiddenReason(node as Text, parent, scene) === null) {
        isAtStart = false;
        endRun();
      }
    } else if (node.nodeType === node.COMMENT_NODE) {
      const { data } = node as Comment;
      if (!isMarkerComment(data)) {
        findings.push({ reason: 'comment', node, text: data, replacement: '', box: boxOf(parent) });
      }
    } else {
      const element = node.nodeType === node.ELEMENT_NODE ? (node as Element) : null;
      if (element && SKIPPED.has(element.tagName)) return;
      if (element) inspectElement(element);
      if (element?.shadowRoot) walk(element.shadowRoot, element);
      // Asking for `childNodes` would build a live list for every element.
      for (let child = node.firstChild; child; child = child.nextSibling) walk(child, element ?? parent);
    }
  };

  for (const part of parts) {
    currentPart = part;
    isAtStart = scene.isPartial;
    walk(part, parentOf(part));
    if (scene.isPartial && run.length > 0) run.push(...spokenNextTo(part, 'after', scene, inHiddenFrame));
    endRun();
  }
  for (const element of surroundings) inspectElement(element);
  // Visible words in between must not break up a phrase that no page needs.
  if (looksLikeInjection(spoken.map(({ text }) => text).join(' '))) return { findings: withoutRepeats([...findings, ...spoken]), spoken: [] };
  for (const finding of spoken) {
    const replacement = unicodeScrub(finding.text).text;
    if (replacement !== finding.text) findings.push({ ...finding, reason: 'unicode', replacement });
  }
  return scene.isPartial ? { findings: withoutRepeats(findings), spoken: withoutRepeats(spoken) } : { findings, spoken };
}

/** Parts that follow each other see each other's text. */
function withoutRepeats(findings: readonly Finding[]): Finding[] {
  const texts = new Set<Node>();
  return findings.filter(({ node, attribute, property }) => attribute !== undefined || property !== undefined || (!texts.has(node) && texts.add(node)));
}

/** Read-only diff of what an agent can read against what a human can see, including open shadow roots. */
export const scanDom = (root: ScanRoot, options: ScanOptions = {}): Finding[] => [...scanWhole(root, options).findings];

/** Afterwards, `palette` knows the backgrounds of the page and of the tree that `root` is in. */
export function scanWhole(root: ScanRoot, options: ScanOptions = {}, palette: Palette = new Map()): Scan {
  const view = viewOf(root);
  const top = root.getRootNode();
  const scene = sceneOf(view, palette, palette.size === 0 ? [view.document, top] : [top]);
  const found = scan([root], [], scene, options);
  completePalette(scene);
  return found;
}

/**
 * The same for parts of a page, as `settle` returns them. Nothing may have been changed in or around them since.
 * `palette` has to know the backgrounds of the parts, and should know the others.
 */
export function scanParts(parts: readonly Node[], palette: Palette, options: ScanOptions = {}): Scan {
  if (parts.length === 0) return { findings: [], spoken: [] };
  const scene = sceneOf(viewOf(parts[0]!), palette, [], true);
  return scan(parts, around(parts), scene, options);
}

/** Every element around these nodes. */
export function around(parts: readonly Node[]): Set<Element> {
  const elements = new Set<Element>();
  for (const part of parts) {
    for (let current = parentOf(part); current && !elements.has(current); current = parentOf(current)) elements.add(current);
  }
  return elements;
}

/**
 * Widens nodes to what has to be judged as one: all hidden text of a control counts together. Leaves out nodes that are
 * inside others, that are never read, or that have left the page.
 */
export function settle(nodes: Iterable<Node>): Node[] {
  const wide = new Set<Node>();
  const controls = new Map<Element, Element | null>();
  const controlOf = (element: Element | null): Element | null => {
    if (!element) return null;
    let control = controls.get(element);
    if (control === undefined) controls.set(element, (control = element.matches(INTERACTIVE) ? element : controlOf(flatParent(element))));
    return control;
  };
  for (const node of outermost(new Set(nodes))) {
    if (!node.isConnected) continue;
    const start = node.nodeType === node.ELEMENT_NODE ? (node as Element) : parentOf(node);
    if (start?.closest(NEVER_READ)) continue;
    const control = controlOf(start);
    // Text in a shadow root inside a control is judged with its whole tree. So is text slotted into one, but its tree is the page.
    const root = node.getRootNode();
    wide.add(control?.contains(node) ? control : control && isShadowRoot(root) ? root : node);
  }
  return outermost(wide);
}

function outermost(nodes: ReadonlySet<Node>): Node[] {
  return Array.from(nodes).filter((node) => {
    for (let current = aboveInScan(node); current; current = aboveInScan(current)) if (nodes.has(current)) return false;
    return true;
  });
}

/**
 * Cuts nodes into groups that follow each other, of about `size` elements, open shadow roots included. Together with what
 * is `around` them, they are all of it.
 */
export function slice(nodes: Iterable<Node>, size: number): Node[][] {
  const counts = new Map<Node, number>();
  /** How many elements there are in it. Anything else counts as one, but only when it stands alone. */
  const measure = (node: Node): number => {
    let count = 1;
    const shadow = (node as Partial<Element>).shadowRoot;
    if (shadow) count += measure(shadow);
    for (let child = (node as Partial<ParentNode>).firstElementChild; child; child = child.nextElementSibling) count += measure(child);
    counts.set(node, count);
    return count;
  };

  const groups: Node[][] = [];
  let room = 0;
  const cut = (node: Node): void => {
    const count = counts.get(node) ?? 1;
    if (count > size) {
      const shadow = (node as Partial<Element>).shadowRoot;
      if (shadow) cut(shadow);
      for (let child = node.firstChild; child; child = child.nextSibling) cut(child);
      return;
    }
    if (count > room) {
      groups.push([]);
      room = size;
    }
    groups.at(-1)!.push(node);
    room -= count;
  };
  for (const node of nodes) {
    measure(node);
    cut(node);
  }
  return groups;
}

const overrides = new WeakMap<Document, CSSStyleSheet>();

/** Generated content can only be changed by a style rule. Layers put this one ahead of the page's own `!important`. */
function overrideContent(element: Element, view: Window): void {
  const { document } = view;
  let sheet = overrides.get(document);
  if (!sheet) {
    sheet = new (view as Window & typeof globalThis).CSSStyleSheet();
    const rules = Object.entries(PSEUDO_ATTRIBUTES).map(([pseudo, name]) => `[${name}]${pseudo} { content: attr(${name}) !important; }`);
    sheet.replaceSync(`@layer domveil { ${rules.join(' ')} }`);
    overrides.set(document, sheet);
  }
  const root = element.getRootNode() as Document | ShadowRoot;
  if (!root.adoptedStyleSheets.includes(sheet)) root.adoptedStyleSheets = [...root.adoptedStyleSheets, sheet];
}

const DISPLACED = new WeakMap<Element, { readonly value: string; readonly priority: string }>();

function stripPseudo({ node, attribute, pseudo, replacement }: Finding, view: Window): void {
  const element = node as HTMLElement;
  element.setAttribute(attribute!, replacement);
  overrideContent(element, view);
  // A layer that the page declared first can still win. Nothing in a stylesheet beats an inline `!important`.
  if (parseContent(view.getComputedStyle(element, pseudo).content).shown === replacement || !('style' in element) || DISPLACED.has(element)) return;
  DISPLACED.set(element, { value: element.style.getPropertyValue('display'), priority: element.style.getPropertyPriority('display') });
  element.style.setProperty('display', 'none', 'important');
}

/** Puts back what `scrubDom` removed, unless the page has written to it since. */
export function restoreFinding({ node, attribute, property, pseudo, text, replacement }: Finding): void {
  if (property !== undefined) {
    const field = node as HTMLInputElement;
    if (field.value === replacement) field.value = text;
    return;
  }
  if (attribute === undefined) {
    const data = node as CharacterData;
    if (data.data === replacement) data.data = text;
    return;
  }
  const element = node as HTMLElement;
  if (pseudo !== undefined) {
    element.removeAttribute(attribute);
    const display = DISPLACED.get(element);
    if (display) element.style.setProperty('display', display.value, display.priority);
    DISPLACED.delete(element);
  } else if ((element.getAttribute(attribute) ?? '') === replacement) {
    element.setAttribute(attribute, text);
  }
}

/** Applies findings. Nodes stay in place so framework references survive. */
export function applyFindings(findings: readonly Finding[]): void {
  for (const finding of findings) {
    const { node, attribute, property, pseudo, replacement } = finding;
    if (pseudo !== undefined) stripPseudo(finding, viewOf(node));
    else if (property !== undefined) (node as HTMLInputElement).value = replacement;
    else if (attribute === undefined) (node as CharacterData).data = replacement;
    else if (replacement === '') (node as Element).removeAttribute(attribute);
    else (node as Element).setAttribute(attribute, replacement);
  }
}

export function scrubDom(root: ScanRoot, options?: ScanOptions): Finding[] {
  const findings = scanDom(root, options);
  applyFindings(findings);
  return findings;
}
