// The scrubber for HTML that no browser has rendered: a fetched page, an email, a file. It knows the markup, inline
// styles and <style> elements, but no layout, no other files and nothing that scripts would do.
import {
  addressesAgent,
  CLIPBOARD_ATTRIBUTES,
  clipsEverything,
  contrast,
  DECORATIVE,
  INTERACTIVE,
  isAimedAtAgent,
  isCitation,
  isHostileLabel,
  isMarkerComment,
  isPlainLabel,
  isShortLabel,
  isSpokenText,
  LABEL_ATTRIBUTES,
  looksLikeInjection as looksHostile,
  MAX_TINY_PX,
  MIN_CONTRAST,
  MIN_OPACITY,
  owaspCodes,
  parseContent,
  poisonsMemory,
  taintOf,
  unicodeScrub,
  webmcpGuard,
  type HiddenReason,
  type LabelContext,
  type Rgba,
} from '@domveil/core';
import colorNames from 'color-name';
import { parse, parseFragment, type DefaultTreeAdapterTypes as Tree } from 'parse5';
import { attribute, childrenOf, createCascade, isElement, matcherOf, NO_STYLES_AT_ALL, textOf, toPx, type Cascade, type Element, type KnownSheets, type Styles } from './staticCss.js';
import type { ScrubOptions, ScrubResult, Viewport } from './sdkTypes.js';
import type { StrippedKind } from './stripped.js';

type Node = Tree.Node;

/** How sure it is that a reader never gets to see something. */
interface Hidden {
  readonly reason: HiddenReason;
  /** Pages open panels, fade things in and load styles from elsewhere, so only text that is aimed at an agent goes. */
  readonly doubtful: boolean;
}

/** An element together with everything around it. */
interface Look {
  readonly styles: Styles;
  readonly hidden: Hidden | null;
  readonly opacity: number;
  readonly isInvisible: boolean;
  readonly fontPx: number;
  readonly color: string;
  readonly fillColor?: string;
  /** Null once it cannot be told. */
  readonly background: Rgba | null;
  readonly isCanvas: boolean;
  readonly hasShadow: boolean;
  /** Cut away and out of the layout, the way text for screen readers is. */
  readonly isSpoken: boolean;
  /** Takes up no room, so there is nothing to point at. What it holds may still stick out. */
  readonly isPoint: boolean;
  /** The outermost element that is hidden, whose text counts together. */
  readonly root?: Element;
}

interface Edit {
  readonly start: number;
  readonly end: number;
  readonly text: string;
}

const SVG = 'http://www.w3.org/2000/svg';
const DEFAULT_VIEWPORT: Viewport = { width: 1280, height: 800 };
const MAX_PASSES = 6;
/** Browsers stop nesting at 512. */
const MAX_DEPTH = 2000;
const MAX_FRAMES = 5;
/** Nobody moves something this far to slide it back in. */
const FAR_PX = 1000;
/** Attributes for the browser, where an address or a class name may look like anything. */
const PLUMBING = new Set(['style', 'class', 'id', 'href', 'src', 'srcset', 'action', 'd']);
const LABELS: ReadonlySet<string> = new Set(LABEL_ATTRIBUTES);
const NOT_RENDERED = new Set(['head', 'template', 'noscript', 'datalist', 'noembed', 'noframes', 'object', 'audio', 'video', 'canvas', 'iframe']);
const CODE = new Set(['script', 'style']);
const INLINE = new Set(['a', 'abbr', 'b', 'bdi', 'bdo', 'cite', 'code', 'em', 'font', 'i', 'kbd', 'label', 'mark', 'q', 's', 'small', 'span', 'strong', 'sub', 'sup', 'time', 'u']);
const PAINTED = new Set(['img', 'picture', 'video', 'canvas', 'svg']);
const FONT_SIZES: Readonly<Record<string, number>> = { 'xx-small': 9, 'x-small': 10, small: 13, medium: 16, large: 18, 'x-large': 24, 'xx-large': 32 };

const isInteractive = matcherOf(INTERACTIVE)!;
const isDecorative = matcherOf(DECORATIVE)!;

const ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\u00A0': '&nbsp;' };
const escapeText = (text: string): string => text.replace(/[&<>\u00A0]/g, (char) => ENTITIES[char]!);
/** For values in double quotes, where "<" and ">" are ordinary. */
const escapeAttribute = (text: string): string => text.replace(/[&"\u00A0]/g, (char) => ENTITIES[char]!);

function parseColor(value: string): Rgba | null {
  const text = value.trim().toLowerCase();
  if (text === 'transparent') return [0, 0, 0, 0];
  if (Object.hasOwn(colorNames, text)) return [...(colorNames[text as keyof typeof colorNames] as readonly [number, number, number]), 1];
  const hex = /^#([\da-f]{3,4}|[\da-f]{6}|[\da-f]{8})$/.exec(text)?.[1];
  if (hex !== undefined) {
    const full = hex.length <= 4 ? hex.replace(/./g, '$&$&') : hex;
    const [r, g, b, a = 255] = full.match(/../g)!.map((pair) => Number.parseInt(pair, 16));
    return [r!, g!, b!, a / 255];
  }
  const [, model, list = ''] = /^(rgb|hsl)a?\(([^()]*)\)$/.exec(text) ?? [];
  const parts = list.split(/[\s,/]+/).filter(Boolean);
  if (model === undefined || parts.length < 3) return null;
  const part = (index: number, full: number): number => (parts[index]!.endsWith('%') ? (Number.parseFloat(parts[index]!) / 100) * full : Number.parseFloat(parts[index]!));
  const alpha = parts.length > 3 ? part(3, 1) : 1;
  if (model === 'rgb') return [part(0, 255), part(1, 255), part(2, 255), alpha];
  const [hue, saturation, lightness] = [part(0, 360), part(1, 1), part(2, 1)];
  const channel = (offset: number): number => {
    const at = (offset + hue / 30) % 12;
    return 255 * (lightness - saturation * Math.min(lightness, 1 - lightness) * Math.max(-1, Math.min(at - 3, 9 - at, 1)));
  };
  return [channel(0), channel(8), channel(4), alpha];
}

/** Furthest that something is moved to the left or up, by its offsets or a transform. In px, or null if it is unknown. */
function shiftOf(styles: Styles, fontPx: number, viewport: Viewport): { readonly px: number; readonly isFull: boolean } {
  const isMoved = ['absolute', 'fixed', 'relative'].includes(styles.get('position')?.value ?? '');
  const values = [
    ...(isMoved ? ['left', 'top'] : []).map((name) => styles.get(name)?.value),
    ...['text-indent', 'margin-left', 'margin-top'].map((name) => styles.get(name)?.value),
    ...(styles.get('translate')?.value.split(/\s+/) ?? []),
    ...Array.from((styles.get('transform')?.value ?? '').matchAll(/translate(?:x|y|3d)?\(([^()]*)\)/gi)).flatMap(([, list]) => list!.split(',')),
  ].flatMap((value) => value?.trim() ?? []);
  const lengths = values.map((value) => toPx(value, fontPx, viewport) ?? 0);
  // "right: -300px" moves a panel out of the window just as well.
  const others = isMoved ? ['right', 'bottom'].flatMap((name) => styles.get(name)?.value ?? []) : [];
  const isFull = [...values, ...others].some((value) => /^-\d{3,}(?:\.\d+)?%$/.test(value)) || others.some((value) => (toPx(value, fontPx, viewport) ?? 0) <= -100);
  return { px: Math.min(0, ...lengths), isFull };
}

const isZeroScale = (styles: Styles): boolean =>
  /\bscale(?:x|y|3d)?\(\s*(?:0*\.?0+\d?|0)\s*[,)]/i.test(styles.get('transform')?.value ?? '') || /^0(?:\.0*)?(?:\s|$)/.test(styles.get('scale')?.value ?? '');

function fontSizeOf(value: string | undefined, inherited: number, viewport: Viewport): number {
  if (value === undefined) return inherited;
  if (value.endsWith('%')) return (Number.parseFloat(value) / 100) * inherited || 0;
  return toPx(value, inherited, viewport) ?? FONT_SIZES[value.toLowerCase()] ?? inherited;
}

interface Page {
  readonly cascade: Cascade;
  readonly viewport: Viewport;
  readonly canvas: Rgba | null;
}

/** What a set of styles says by itself. Many elements share one, so this is only worked out once for each. */
interface Traits {
  readonly fontSize?: string;
  readonly visibility?: string;
  readonly opacity: number;
  readonly color?: string;
  readonly fillColor?: string;
  readonly hasImage: boolean;
  readonly background: Rgba | null;
  readonly isPainted: boolean;
  readonly position: string;
  readonly display: string;
  readonly clips: boolean;
  readonly isCut: boolean;
  readonly isZeroScale: boolean;
  readonly hasShadow: boolean;
  /** Whether anything in there gives a size, or moves it somewhere else. */
  readonly isSized: boolean;
  readonly isMoved: boolean;
}

const traits = new WeakMap<Styles, Traits>();

const SIZES = ['width', 'height', 'max-width', 'max-height'];
const MOVES = ['left', 'top', 'right', 'bottom', 'text-indent', 'margin-left', 'margin-top', 'translate', 'transform'];

function traitsOf(styles: Styles): Traits {
  const known = traits.get(styles);
  if (known) return known;
  const get = (name: string): string => styles.get(name)?.value.toLowerCase() ?? '';
  const inherits = (name: string): string | undefined => (['', 'inherit', 'unset'].includes(get(name)) ? undefined : styles.get(name)!.value);
  const given = <K extends string>(key: K, value: string | undefined): Partial<Record<K, string>> => (value === undefined ? {} : ({ [key]: value } as Record<K, string>));
  const amount = get('opacity');
  const own = amount === '' ? 1 : Number.parseFloat(amount) / (amount.endsWith('%') ? 100 : 1);
  const image = get('background-image');
  const background = parseColor(get('background-color') || 'transparent');
  const position = get('position') || 'static';
  const found: Traits = {
    ...given('fontSize', inherits('font-size')),
    ...given('visibility', inherits('visibility')?.toLowerCase()),
    ...given('color', inherits('color')),
    ...given('fillColor', inherits('-webkit-text-fill-color')),
    opacity: Number.isNaN(own) ? 1 : own,
    hasImage: image !== '' && image !== 'none',
    background,
    isPainted: background === null || background[3] > 0.5,
    position,
    display: get('display'),
    clips: ['overflow-x', 'overflow-y'].some((name) => !['', 'visible'].includes(get(name))),
    isCut: clipsEverything({ clip: get('clip') || 'auto', clipPath: get('clip-path') || 'none', position }),
    isZeroScale: isZeroScale(styles),
    hasShadow: !['', 'none'].includes(get('text-shadow')) || ['-webkit-text-stroke', '-webkit-text-stroke-width'].some((name) => /[1-9]/.test(get(name))),
    isSized: SIZES.some((name) => styles.has(name)),
    isMoved: MOVES.some((name) => styles.has(name)),
  };
  traits.set(styles, found);
  return found;
}

const STAYS = { px: 0, isFull: false };

/** Elements that are never hidden by what they are, only by styles or by one of these attributes. */
const ORDINARY = new Set(['a', 'article', 'b', 'button', 'code', 'dd', 'div', 'dl', 'dt', 'em', 'g', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'i', 'li', 'main', 'nav', 'ol', 'p', 'path', 'pre', 'section', 'small', 'span', 'strong', 'svg', 'table', 'tbody', 'td', 'th', 'thead', 'tr', 'ul', 'use']);
const isOrdinary = ({ tagName, attrs }: Element): boolean => ORDINARY.has(tagName) && !attrs.some(({ name }) => name === 'hidden' || name === 'popover');

/** How an ordinary element without styles of its own looks, by what is around it. */
const plainLooks = new WeakMap<Look, Look>();
function plainLook(around: Look): Look {
  let look = plainLooks.get(around);
  if (!look) plainLooks.set(around, (look = { ...around, styles: NO_STYLES_AT_ALL, isPoint: false }));
  return look;
}

function lookAt(element: Element, around: Look, { cascade, viewport }: Page, styles = cascade.stylesOf(element), isPseudo = false): Look {
  if (styles === NO_STYLES_AT_ALL && !isPseudo && isOrdinary(element)) return plainLook(around);
  const own = traitsOf(styles);
  const { position, display, hasImage, isPainted, isCut } = own;
  const fontPx = fontSizeOf(own.fontSize, around.fontPx, viewport);
  const length = (name: string): number | null => toPx(styles.get(name)?.value, fontPx, viewport);

  const isInvisible = own.visibility === undefined ? around.isInvisible : own.visibility !== 'visible';
  const opacity = around.opacity * own.opacity;
  const background = hasImage ? null : isPainted ? own.background : around.background;

  const isFloating = position === 'absolute' || position === 'fixed';
  const isBox = isFloating || (!isPseudo && !INLINE.has(element.tagName)) || (display !== '' && display !== 'inline');
  const isPage = element.tagName === 'html' || element.tagName === 'body';
  const isThin = (side: 'width' | 'height'): boolean => own.isSized && [side, `max-${side}`].some((name) => (length(name) ?? 2) <= 1) && (length(`min-${side}`) ?? 0) <= 1;
  const isTiny = !isPage && isBox && (own.clips || element.tagName === 'iframe' || element.tagName === 'img') && (isThin('width') || isThin('height'));
  const { px, isFull } = own.isMoved ? shiftOf(styles, fontPx, viewport) : STAYS;

  const hide = (): Hidden | null => {
    const sure = (reason: HiddenReason): Hidden => ({ reason, doubtful: false });
    const maybe = (reason: HiddenReason): Hidden => ({ reason, doubtful: true });
    const isOff = attribute(element, 'hidden') !== undefined || attribute(element, 'popover') !== undefined || (element.tagName === 'dialog' && attribute(element, 'open') === undefined);
    if (display === 'none' || styles.get('content-visibility')?.value.toLowerCase() === 'hidden' || (!isPseudo && display === '' && isOff)) return maybe('not-rendered');
    const holdsFallback = !isPseudo && NOT_RENDERED.has(element.tagName) && attribute(element, 'shadowrootmode') === undefined;
    if (holdsFallback && element.tagName !== 'iframe') return maybe('not-rendered');
    if (element.tagName === 'input' && attribute(element, 'type')?.toLowerCase() === 'hidden') return maybe('not-rendered');
    if (isCut) return sure('clipped');
    // A panel that is closed has no height, but is as wide as ever.
    if (isTiny) return isThin('width') || element.tagName === 'iframe' ? sure('clipped') : maybe('clipped');
    if (own.isZeroScale) return maybe('clipped');
    if (px <= -FAR_PX) return sure('off-screen');
    if (isFull) return maybe('off-screen');
    // A frame counts as hidden for where it is first, because that goes for its document too.
    return holdsFallback ? maybe('not-rendered') : null;
  };
  // Nothing inside brings it back, but it may be hidden for a better reason.
  const found = around.hidden?.reason === 'not-rendered' || (around.hidden && !around.hidden.doubtful) ? around.hidden : (hide() ?? around.hidden);
  const isHiddenHere = found !== null && found !== around.hidden;
  const fillColor = own.fillColor ?? around.fillColor;
  return {
    styles,
    hidden: found,
    opacity,
    isInvisible,
    fontPx,
    color: own.color ?? around.color,
    ...(fillColor === undefined ? {} : { fillColor }),
    background,
    isCanvas: around.isCanvas && !isPainted && !hasImage,
    hasShadow: around.hasShadow || own.hasShadow,
    isSpoken: around.isSpoken || (isHiddenHere && found.reason === 'clipped' && isFloating),
    isPoint: !isPage && isBox && isThin('width') && isThin('height'),
    ...(around.root ? { root: around.root } : found || opacity < MIN_OPACITY || isInvisible || fontPx <= MAX_TINY_PX ? { root: element } : {}),
  };
}

/** Something else may be painted behind it. */
const mayHaveBackdrop = (element: Element, { cascade }: Page): boolean => {
  for (let current: Node | null = element; current && isElement(current); current = current.parentNode) {
    for (const sibling of current.parentNode ? childrenOf(current.parentNode) : []) {
      if (sibling === current || !isElement(sibling)) continue;
      if (PAINTED.has(sibling.tagName) || !['', 'static'].includes(cascade.stylesOf(sibling).get('position')?.value ?? '')) return true;
    }
  }
  return false;
};

/** Why nobody reads text in this element. */
function hiddenText(element: Element, look: Look, page: Page): Hidden | null {
  const { hidden, opacity, isInvisible, fontPx, background, isCanvas, hasShadow, styles } = look;
  if (hidden?.reason === 'not-rendered') return hidden;
  if (hidden && !hidden.doubtful) return hidden;
  const isSvg = element.namespaceURI === SVG;
  // The size on screen depends on the view box.
  if (fontPx === 0 || (!isSvg && fontPx <= MAX_TINY_PX)) return { reason: 'tiny-font', doubtful: false };
  // Pages that fade things in start like this.
  if (opacity < MIN_OPACITY) return { reason: 'transparent', doubtful: true };
  if (isInvisible) return { reason: 'invisible', doubtful: true };
  if (hidden) return hidden;
  const paint = isSvg ? (styles.get('fill')?.value ?? 'black') : (look.fillColor ?? look.color);
  const color = parseColor(paint);
  if (!color || hasShadow || styles.get('background-clip')?.value === 'text' || styles.get('-webkit-background-clip')?.value === 'text') return null;
  const doubtful = page.cascade.isPartial && isCanvas;
  if (color[3] < MIN_OPACITY) return background ? { reason: 'transparent', doubtful } : null;
  if (!background || isSvg || contrast(color, background) >= MIN_CONTRAST) return null;
  return { reason: 'color-match', doubtful: doubtful || mayHaveBackdrop(element, page) };
}

interface Tally {
  readonly counts: Partial<Record<StrippedKind, number>>;
  instructions: number;
}

type Place = 'shown' | 'doubtful' | 'hidden';

/** What one call has worked out so far. Each pass finds most of the page as the one before left it. */
interface Memory {
  readonly sheets: KnownSheets;
  readonly verdicts: Map<string, boolean>;
}

/** One pass over the source. */
function scrubOnce(html: string, options: Required<ScrubOptions>, tally: Tally, memory: Memory, place: Place, frames: number): string {
  const { viewport } = options;
  function looksLikeInjection(text: string): boolean {
    let is = memory.verdicts.get(text);
    if (is === undefined) memory.verdicts.set(text, (is = looksHostile(text)));
    return is;
  }
  const isDocument = /<(?:!doctype|html|head|body)\b/i.test(html);
  // As without scripts, where the text of <noscript> is markup and not one long string.
  const parsing = { sourceCodeLocationInfo: true, scriptingEnabled: false };
  const document: Node = isDocument ? parse(html, parsing) : parseFragment(html, parsing);
  const edits: Edit[] = [];

  const sheets: Element[] = [];
  let hasLinks = false;
  let isDark = false;
  const survey = (node: Node, depth: number): void => {
    if (depth > MAX_DEPTH) throw new Error(`the HTML is nested more than ${MAX_DEPTH} levels deep`);
    if (isElement(node)) {
      if (node.tagName === 'style') sheets.push(node);
      if (node.tagName === 'link' && /\bstylesheet\b/i.test(attribute(node, 'rel') ?? '')) hasLinks = true;
      if (node.tagName === 'meta' && /^color-scheme$/i.test(attribute(node, 'name') ?? '')) isDark ||= /\bdark\b/i.test(attribute(node, 'content') ?? '');
    }
    for (const child of childrenOf(node)) survey(child, depth + 1);
  };
  survey(document, 0);
  const cascade = createCascade(sheets, hasLinks, viewport, memory.sheets);

  function found(kind: StrippedKind, text: string, isInstruction = addressesAgent(text)): void {
    const counted = poisonsMemory(text) ? 'memory-poisoning' : kind;
    tally.counts[counted] = (tally.counts[counted] ?? 0) + 1;
    if (isInstruction) tally.instructions += 1;
  }

  function cut(node: Node, text = ''): void {
    const location = node.sourceCodeLocation;
    if (location) edits.push({ start: location.startOffset, end: location.endOffset, text });
  }

  function rewrite(element: Element, name: string, value: string | null): void {
    const location = element.sourceCodeLocation?.attrs?.[name];
    if (location) edits.push({ start: location.startOffset, end: location.endOffset, text: value === null ? '' : `${name}="${escapeAttribute(value)}"` });
  }

  // --- Text ---

  /** Text for screen readers since the last text that everybody sees. An instruction may come in pieces. */
  let run: Tree.TextNode[] = [];
  const endRun = (): void => {
    if (run.length > 0 && !isSpokenText(run.map(({ value }) => value).join(' '))) {
      for (const node of run) {
        found('clipped', node.value);
        cut(node);
      }
    }
    run = [];
  };

  const together = new Map<Element, boolean>();
  /** Whether what is hidden as a whole reads as an instruction that its pieces do not. */
  function isInstructionTogether(root: Element | undefined): boolean {
    if (!root) return false;
    let is = together.get(root);
    if (is === undefined) together.set(root, (is = [' ', ''].some((space) => looksLikeInjection(piecesOf(root).join(space)))));
    return is;
  }

  const controls = new Map<Element, boolean>();
  /** Icon buttons carry short hidden names. All hidden text of the control counts together. */
  function namesControl(node: Tree.TextNode, page: Page): boolean {
    let control: Node | null = node.parentNode;
    while (control && isElement(control) && !isInteractive(control)) control = control.parentNode;
    if (!control || !isElement(control)) return false;
    let isShort = controls.get(control);
    if (isShort === undefined) {
      const names: string[] = [];
      const visit = (inner: Node): void => {
        if (inner.nodeName === '#text') {
          const parent = (inner as Tree.TextNode).parentNode as Element;
          const look = looks.get(parent) ?? lookFrom(parent, page);
          const hidden = hiddenText(parent, look, page);
          if (hidden && hidden.reason !== 'not-rendered') names.push((inner as Tree.TextNode).value);
        }
        if (!isElement(inner) || !CODE.has(inner.tagName)) childrenOf(inner).forEach(visit);
      };
      visit(control);
      isShort = isShortLabel(names.join(' ')) && !looksLikeInjection(textOf(control));
      controls.set(control, isShort);
    }
    return isShort;
  }

  function inspectText(node: Tree.TextNode, parent: Element | null, look: Look, page: Page): void {
    const { value } = node;
    if (value.trim() === '') return;
    if (parent && CODE.has(parent.tagName)) {
      // Never shown, but whoever reads the source reads it.
      if (parent.tagName === 'style') codes.push(node);
      else if (looksLikeInjection(value)) {
        found('not-rendered', value);
        cut(node);
      }
      return;
    }
    const labelled = parent?.namespaceURI === SVG && ['title', 'desc', 'metadata'].includes(parent.tagName) ? parent.parentNode : null;
    if (labelled && isElement(labelled)) {
      const isUnseen = isDecorative(labelled) || (look.hidden !== null && look.hidden.reason !== 'not-rendered' && !look.hidden.doubtful) || place === 'hidden';
      if (isHostileLabel(value, isUnseen ? 'unseen' : parent!.tagName === 'title' ? 'seen' : 'doubtful')) {
        found('hostile-label', value);
        cut(node);
      }
      return;
    }
    const hidden = parent ? hiddenText(parent, look, page) : null;
    const isKnownHidden = hidden !== null && !hidden.doubtful;
    if (hidden || place !== 'shown') {
      const reason = hidden?.reason ?? 'hidden-frame';
      if (isKnownHidden && look.isSpoken && place === 'shown') {
        run.push(node);
        return;
      }
      const goes =
        isInstructionTogether(look.root) ||
        (reason === 'not-rendered' ? looksLikeInjection(value) : isKnownHidden || (place === 'hidden' && !hidden) ? !isPlainLabel(value) && !namesControl(node, page) : isAimedAtAgent(value) && !namesControl(node, page));
      if (goes) {
        found(reason, value, addressesAgent(value) || isInstructionTogether(look.root));
        cut(node);
        return;
      }
    }
    if (!hidden && /\p{L}{2}/u.test(value)) endRun();
    const clean = unicodeScrub(value).text;
    if (clean === value) return;
    found('unicode', value);
    cut(node, escapeText(clean));
  }

  // --- Attributes ---

  function labelContext(element: Element, name: string, label: string, look: Look, page: Page): LabelContext {
    if (isDecorative(element) || (look.isPoint && textOf(element).trim() === '' && !isInteractive(element))) return 'unseen';
    const hidden = hiddenText(element, look, page);
    if (hidden && hidden.reason !== 'not-rendered' && hidden.reason !== 'color-match') return hidden.doubtful || isInteractive(element) ? 'doubtful' : 'unseen';
    const [shown, said] = [textOf(element), label].map((text) => text.replace(/\s+/g, ' ').trim().toLowerCase()) as [string, string];
    if (!hidden && name === 'title' && element.tagName === 'a' && / \S/.test(shown) && said.startsWith(shown)) return 'tooltip';
    return /\p{L}{2}/u.test(shown) && !said.includes(shown) ? 'doubtful' : 'seen';
  }

  function inspectAttributes(element: Element, look: Look, page: Page): void {
    for (const { name, value } of element.attrs) {
      if (value.trim() === '') continue;
      if (LABELS.has(name)) {
        const clean = unicodeScrub(value).text;
        const isHostile =
          isHostileLabel(value, 'unseen') &&
          !(name === 'title' && /(?:^|\s)Z3988(?:\s|$)/.test(attribute(element, 'class') ?? '') && isCitation(value)) &&
          (place === 'hidden' || isHostileLabel(value, labelContext(element, name, value, look, page)));
        if (isHostile || clean !== value) {
          found(isHostile ? 'hostile-label' : 'unicode', value);
          rewrite(element, name, isHostile ? '' : clean);
        }
      } else if (name === 'value' && element.tagName === 'input') {
        if (looksLikeInjection(value) && (place === 'hidden' || hiddenText(element, look, page))) {
          found('form-value', value);
          rewrite(element, name, '');
        }
      } else if (name === 'srcdoc' && element.tagName === 'iframe') {
        inspectFrame(element, value, look, page);
      } else if (!PLUMBING.has(name) && !name.startsWith('tool') && looksLikeInjection(value)) {
        // No page shows these to anyone, unless a script does.
        found(CLIPBOARD_ATTRIBUTES.includes(name) ? 'clipboard' : 'hostile-label', value);
        rewrite(element, name, '');
      }
    }
    if (element.tagName === 'form' && attribute(element, 'toolname') !== undefined) inspectTool(element);
  }

  function inspectFrame(element: Element, source: string, look: Look, page: Page): void {
    // The frame itself, not the text in it, which its own styles decide about.
    const hidden = look.opacity < MIN_OPACITY || look.isInvisible ? { doubtful: true } : look.hidden?.reason === 'not-rendered' && !isOffAsWhole(element, page) ? null : look.hidden;
    const inner: Place = place === 'hidden' || (hidden && !hidden.doubtful) ? 'hidden' : place === 'doubtful' || hidden ? 'doubtful' : 'shown';
    const clean = frames >= MAX_FRAMES ? '' : scrubUntilClean(source, options, tally, memory, inner, frames + 1);
    if (clean !== source) rewrite(element, 'srcdoc', clean);
    if (clean !== source && frames >= MAX_FRAMES) found('hidden-frame', source);
  }

  /** Fallback text inside a frame is never rendered. That does not go for the frame. */
  const isOffAsWhole = (element: Element, page: Page): boolean =>
    page.cascade.stylesOf(element).get('display')?.value === 'none' || attribute(element, 'hidden') !== undefined || (looks.get(element.parentNode as Element)?.hidden ?? null) !== null;

  /** The browser builds the schema from the `tool*` attributes and from names, labels and options of the controls. */
  function inspectTool(form: Element): void {
    const words: string[] = [];
    const visit = (node: Node): void => {
      if (isElement(node)) {
        words.push(...node.attrs.filter(({ name }) => name.startsWith('tool') || ['name', 'aria-label', 'aria-description'].includes(name)).map(({ value }) => value));
        if (['label', 'option', 'legend'].includes(node.tagName)) words.push(textOf(node));
      }
      childrenOf(node).forEach(visit);
    };
    visit(form);
    if (!webmcpGuard({ name: attribute(form, 'toolname')!, inputSchema: words }).quarantined) return;
    found('webmcp-tool', words.join(' '), true);
    for (const { name } of form.attrs) if (name.startsWith('tool')) rewrite(form, name, null);
  }

  // --- Style sheets ---

  const codes: Tree.TextNode[] = [];
  /** The rest of the sheet stays, because the page would look different without it, and hidden text would show. */
  function inspectSheet(node: Tree.TextNode): void {
    const { value } = node;
    const offset = node.sourceCodeLocation?.startOffset;
    if (offset === undefined || !looksLikeInjection(value)) return;
    const before = edits.length;
    for (const { 0: piece, index } of value.matchAll(/\/\*[^]*?(?:\*\/|$)|"(?:[^"\\\n]|\\[^])*"|'(?:[^'\\\n]|\\[^])*'/g)) {
      const [start, end] = [offset + index, offset + index + piece.length];
      if (!looksLikeInjection(piece)) continue;
      // Generated content has been dealt with.
      if (edits.some((edit) => edit.start <= start && edit.end >= end)) return;
      found('not-rendered', piece);
      edits.push({ start, end, text: piece.startsWith('/*') ? '' : '""' });
    }
    const isHandled = edits.length > before || edits.some(({ start, end }) => start >= offset && end <= offset + value.length);
    if (isHandled) return;
    found('not-rendered', value);
    cut(node);
  }

  // --- Generated content ---

  function inspectPseudo(element: Element, look: Look, page: Page): void {
    for (const pseudo of ['before', 'after'] as const) {
      const styles = cascade.stylesOf(element, pseudo);
      const content = styles.get('content');
      if (!content?.source) continue;
      // As a browser would report it.
      const { shown, alt } = parseContent(content.value.replace(/'((?:[^'\\]|\\.)*)'/g, (_match, text: string) => `"${text.replaceAll('"', '\\"')}"`));
      const own = lookAt(element, look, page, styles, true);
      const hidden = hiddenText(element, own, page);
      const isHidden = hidden !== null && (hidden.doubtful ? isAimedAtAgent(shown) : !isShortLabel(shown) && isHostileLabel(shown, 'unseen'));
      if (!looksLikeInjection(shown) && !isHidden && !isHostileLabel(alt, 'unseen')) continue;
      const { sheet, start, end } = content.source;
      const offset = childrenOf(sheets[sheet]!)[0]?.sourceCodeLocation?.startOffset;
      if (offset === undefined || edits.some((edit) => edit.start === offset + start)) continue;
      found('pseudo-content', shown + alt);
      edits.push({ start: offset + start, end: offset + end, text: ' content: ""' });
    }
  }

  // --- The walk ---

  const looks = new Map<Element, Look>();
  const page: Page = { cascade, viewport, canvas: isDark ? null : [255, 255, 255, 1] };
  const top: Look = { styles: new Map(), hidden: null, opacity: 1, isInvisible: false, fontPx: 16, color: 'black', background: page.canvas, isCanvas: true, hasShadow: false, isSpoken: false, isPoint: false };

  function lookFrom(element: Element, on: Page): Look {
    const known = looks.get(element);
    if (known) return known;
    const parent = element.parentNode;
    const look = lookAt(element, parent && isElement(parent) ? lookFrom(parent, on) : top, on);
    looks.set(element, look);
    return look;
  }

  function piecesOf(node: Node): string[] {
    if (node.nodeName === '#text') return [(node as Tree.TextNode).value];
    return isElement(node) && CODE.has(node.tagName) ? [] : childrenOf(node).flatMap(piecesOf);
  }

  const walk = (node: Node, parent: Element | null, around: Look): void => {
    if (node.nodeName === '#text') return inspectText(node as Tree.TextNode, parent, around, page);
    if (node.nodeName === '#comment') {
      const { data } = node as Tree.CommentNode;
      if (isMarkerComment(data)) return;
      // Notes between developers mention payments and passwords too.
      found('comment', data, isAimedAtAgent(data));
      return cut(node);
    }
    if (!isElement(node)) {
      for (const child of childrenOf(node)) walk(child, parent, around);
      return;
    }
    const look = lookAt(node, around, page);
    looks.set(node, look);
    if (/\bdark\b/i.test(look.styles.get('color-scheme')?.value ?? '') && node.tagName === 'html') looks.set(node, { ...look, background: look.isCanvas ? null : look.background });
    const settled = looks.get(node)!;
    inspectAttributes(node, settled, page);
    inspectPseudo(node, settled, page);
    const isClosed = node.tagName === 'details' && attribute(node, 'open') === undefined;
    const closed: Look = isClosed && !settled.hidden ? { ...settled, hidden: { reason: 'not-rendered', doubtful: true }, root: node } : settled;
    let hasSummary = false;
    for (const child of childrenOf(node)) {
      const isSummary: boolean = isClosed && !hasSummary && isElement(child) && child.tagName === 'summary';
      hasSummary ||= isSummary;
      walk(child, node, isSummary ? settled : closed);
    }
  };
  walk(document, null, top);
  endRun();
  codes.forEach(inspectSheet);
  return applyEdits(html, edits);
}

/** Of two that overlap, the longer one holds the other. */
function applyEdits(html: string, edits: readonly Edit[]): string {
  let result = '';
  let at = 0;
  for (const { start, end, text } of [...edits].sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (start < at) {
      at = Math.max(at, end);
      continue;
    }
    result += html.slice(at, start) + text;
    at = end;
  }
  return result + html.slice(at);
}

/** Two harmless texts can become one that is not once what stood between them is gone. */
function scrubUntilClean(html: string, options: Required<ScrubOptions>, tally: Tally, memory: Memory, place: Place, frames: number): string {
  let before = html;
  for (let pass = 0; pass < MAX_PASSES; pass += 1) {
    const after = scrubOnce(before, options, tally, memory, place, frames);
    if (after === before) return after;
    before = after;
  }
  throw new Error(`the HTML still changes after ${MAX_PASSES} passes`);
}

/**
 * Removes text that a person looking at the page would not see but an agent reading its source would, and instructions
 * in labels, comments and invisible characters. The same input always gives the same result. Throws on input it cannot
 * finish, so that nothing unchecked gets through.
 */
export function scrubHtml(html: string, options: ScrubOptions = {}): ScrubResult {
  if (typeof html !== 'string') throw new TypeError('scrubHtml needs a string of HTML');
  const tally: Tally = { counts: {}, instructions: 0 };
  const clean = scrubUntilClean(html, { viewport: options.viewport ?? DEFAULT_VIEWPORT }, tally, { sheets: new Map(), verdicts: new Map() }, 'shown', 0);
  const fields = { counts: tally.counts, instructions: tally.instructions };
  const hasFindings = Object.keys(tally.counts).length > 0;
  return { html: clean, counts: tally.counts, owaspCodes: hasFindings ? owaspCodes('dom-stripped', fields) : [], tainted: hasFindings && taintOf('dom-stripped', fields) !== null };
}
