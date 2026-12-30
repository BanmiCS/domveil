// Works out which declarations of inline styles and <style> elements apply to an element, without a browser. Takes only
// the properties that can hide text. Everything that depends on layout, scripts or files elsewhere is out of its reach.
import { compile, type Options } from 'css-select';
import { parse as parseSelector, type Selector } from 'css-what';
import type { DefaultTreeAdapterTypes as Tree } from 'parse5';
import type { Viewport } from './sdkTypes.js';

export type Element = Tree.Element;
type Node = Tree.Node;

export type Pseudo = '' | 'before' | 'after';

/** A value and where it stands in its style sheet, which is counted from 0. */
export interface Declared {
  readonly value: string;
  readonly source?: { readonly sheet: number; readonly start: number; readonly end: number };
}
export type Styles = ReadonlyMap<string, Declared>;

export const isElement = (node: Node): node is Element => 'tagName' in node;
export const attribute = (element: Element, name: string): string | undefined => element.attrs.find((attr) => attr.name === name)?.value;
export const childrenOf = (node: Node): readonly Node[] => ('content' in node ? node.content.childNodes : 'childNodes' in node ? node.childNodes : []);

export function textOf(node: Node): string {
  if (node.nodeName === '#text') return (node as Tree.TextNode).value;
  return childrenOf(node).map(textOf).join('');
}

// --- Selectors ---

const ADAPTER: NonNullable<Options<Node, Element>['adapter']> = {
  isTag: isElement,
  getAttributeValue: attribute,
  hasAttrib: (element, name) => attribute(element, name) !== undefined,
  getChildren: (node) => [...childrenOf(node)],
  getName: (element) => element.tagName,
  getParent: (element) => element.parentNode,
  getSiblings: (node) => ('parentNode' in node && node.parentNode ? node.parentNode.childNodes : [node]),
  getText: textOf,
  removeSubsets: (nodes) => nodes.filter((node) => !nodes.some((other) => other !== node && isInside(node, other))),
};

function isInside(node: Node, outer: Node): boolean {
  for (let current: Node | null = node; current; current = 'parentNode' in current ? current.parentNode : null) if (current === outer) return true;
  return false;
}

const never = (): boolean => false;
/** Of a page that nobody has touched yet. */
const PSEUDOS = {
  hover: never,
  active: never,
  visited: never,
  focus: never,
  'focus-visible': never,
  'focus-within': never,
  target: never,
  'popover-open': never,
  modal: never,
  fullscreen: never,
  defined: () => true,
};

/** Null for a selector that does not exist, or that is not supported here. */
export function matcherOf(selector: string | Selector[][]): ((element: Element) => boolean) | null {
  try {
    return compile<Node, Element>(selector, { adapter: ADAPTER, pseudos: PSEUDOS, relativeSelector: false });
  } catch (error) {
    // Nested too deep to work out, which must not pass for a selector that matches nothing.
    if (error instanceof RangeError) throw error;
    return null;
  }
}

type Specificity = readonly [number, number, number];

const compareSpecificity = (a: Specificity, b: Specificity): number => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

function specificityOf(tokens: readonly Selector[]): Specificity {
  let [ids, classes, tags] = [0, 0, 0];
  for (const token of tokens) {
    if (token.type === 'tag') tags += 1;
    // "#x" is an attribute that has to be equal; only "[id=x]" says how to compare case.
    else if (token.type === 'attribute') token.name === 'id' && token.ignoreCase === 'quirks' ? (ids += 1) : (classes += 1);
    else if (token.type === 'pseudo') {
      if (token.name === 'where') continue;
      const inner = Array.isArray(token.data) ? token.data.map(specificityOf).sort(compareSpecificity).at(-1) : undefined;
      if (!['is', 'not', 'has', 'matches'].includes(token.name)) classes += 1;
      if (inner) [ids, classes, tags] = [ids + inner[0], classes + inner[1], tags + inner[2]];
    }
  }
  return [ids, classes, tags];
}

/** What an element needs to have to match at all, so that most rules are never tried. */
function keyOf(tokens: readonly Selector[]): string {
  for (let index = tokens.length - 1; index >= 0; index -= 1) {
    const token = tokens[index]!;
    if (token.type === 'attribute' && token.ignoreCase === 'quirks' && (token.name === 'id' || token.name === 'class')) return `${token.name === 'id' ? '#' : '.'}${token.value}`;
    if (token.type === 'tag') return token.name.toLowerCase();
    if (!['attribute', 'pseudo', 'universal'].includes(token.type)) break;
  }
  return '*';
}

// --- Style sheets ---

interface RawDeclaration {
  readonly name: string;
  readonly value: string;
  readonly important: boolean;
  readonly start: number;
  readonly end: number;
}

interface RawRule {
  readonly selector: string;
  readonly isLayered: boolean;
  readonly declarations: RawDeclaration[];
}

const MAX_SELECTOR_CHARS = 10_000;
const MAX_NESTING = 32;
/** Their blocks say nothing about an element as it stands. */
const NO_STYLES = /^@(?:-\w+-)?(?:keyframes|font-face|font-feature-values|font-palette-values|property|page|counter-style|starting-style|view-transition|position-try|container|function)\b/i;

/** The index behind a string, comment, escape or bracket that starts here, or just the next one. */
function skip(css: string, at: number): number {
  const char = css[at];
  if (char === '\\') return at + 2;
  if (char === '/' && css[at + 1] === '*') {
    const end = css.indexOf('*/', at + 2);
    return end === -1 ? css.length : end + 2;
  }
  if (char === '"' || char === "'") {
    let index = at + 1;
    while (index < css.length && css[index] !== char && css[index] !== '\n') index += css[index] === '\\' ? 2 : 1;
    return index + 1;
  }
  if (char === '(' || char === '[') {
    const closers: string[] = [];
    let index = at;
    while (index < css.length && css[index] !== '}') {
      const inner = css[index]!;
      if (inner === '(' || inner === '[') closers.push(inner === '(' ? ')' : ']');
      else if (inner === closers.at(-1)) closers.pop();
      else {
        index = skip(css, index);
        continue;
      }
      index += 1;
      if (closers.length === 0) return index;
    }
    return index;
  }
  return at + 1;
}

const withoutComments = (css: string): string => css.replace(/\/\*[^]*?(?:\*\/|$)/g, ' ');

export function parseDeclaration(css: string, start: number, end: number): RawDeclaration | null {
  const text = withoutComments(css.slice(start, end));
  const colon = text.indexOf(':');
  if (colon === -1) return null;
  const name = text.slice(0, colon).trim();
  const important = /!\s*important\s*$/i.exec(text);
  const value = text.slice(colon + 1, important?.index).trim();
  return { name: name.startsWith('--') ? name : name.toLowerCase(), value, important: important !== null, start, end };
}

/** Length in px, or null if that cannot be told. */
export function toPx(value: string | undefined, fontPx: number, viewport: Viewport): number | null {
  const [, digits, unit = ''] = /^([+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?)(px|pt|pc|in|cm|mm|q|em|rem|ex|ch|v[wh]|[sld]v[wh]|)$/i.exec(value?.trim() ?? '') ?? [];
  if (digits === undefined) return null;
  const amount = Number(digits);
  const factor: Readonly<Record<string, number>> = { px: 1, pt: 4 / 3, pc: 16, in: 96, cm: 96 / 2.54, mm: 96 / 25.4, q: 96 / 101.6, em: fontPx, rem: 16, ex: fontPx / 2, ch: fontPx / 2 };
  const known = factor[unit.toLowerCase()];
  if (known !== undefined) return amount * known;
  if (unit === '') return amount === 0 ? 0 : null;
  return (amount / 100) * (unit.toLowerCase().endsWith('w') ? viewport.width : viewport.height);
}

/** Whether a media query holds on a screen of this size. What is not known here does not hold. */
export function mediaMatches(query: string, viewport: Viewport): boolean {
  return query.split(',').some((part) => {
    const text = part.trim().toLowerCase();
    if (text === '') return true;
    const [, negated, type = 'all', rest = text] = /^(?:(not|only)\s+)?(all|screen|print|speech)\b(?:\s+and\s+(.+))?$/.exec(text) ?? [];
    const features = rest === text && !/^\(/.test(text) ? [] : rest.split(/\s+and\s+/);
    const holds = type !== 'print' && type !== 'speech' && features.every((feature) => featureHolds(feature, viewport));
    return negated === 'not' ? !holds : holds;
  });
}

function featureHolds(feature: string, viewport: Viewport): boolean {
  const text = feature.replace(/^\(|\)$/g, '').trim();
  const [, bound, side, length] = /^(min|max)-(width|height)\s*:\s*(\S+)$/.exec(text) ?? [];
  if (bound !== undefined) {
    const limit = toPx(length, 16, viewport);
    return limit !== null && (bound === 'min' ? viewport[side as keyof Viewport] >= limit : viewport[side as keyof Viewport] <= limit);
  }
  const [, first, name, comparison, second] = /^(?:(\S+)\s*<=?\s*)?(width|height)\s*(?:([<>]=?)\s*(\S+))?$/.exec(text) ?? [];
  if (name !== undefined) {
    const size = viewport[name as keyof Viewport];
    const [low, limit] = [toPx(first, 16, viewport), toPx(second, 16, viewport)];
    return (first === undefined || (low !== null && low <= size)) && (comparison === undefined || (limit !== null && (comparison.startsWith('<') ? size <= limit : size >= limit)));
  }
  return /^(?:prefers-color-scheme\s*:\s*light|orientation\s*:\s*landscape|hover(?:\s*:\s*hover)?|pointer(?:\s*:\s*fine)?|any-hover\s*:\s*hover|any-pointer\s*:\s*fine|prefers-reduced-motion\s*:\s*no-preference|color)$/.test(text);
}

/** `&` stands for the rule around. */
const nest = (selector: string, around: string | null): string => {
  if (around === null) return selector.replaceAll('&', ':root');
  return selector
    .split(/,(?![^()[\]]*[)\]])/)
    .map((part) => (part.includes('&') ? part.replaceAll('&', `:is(${around})`) : `:is(${around}) ${part.trim()}`))
    .join(',');
};

interface Sheet {
  readonly rules: readonly RawRule[];
  /** Brings in styles from elsewhere. */
  readonly imports: boolean;
}

export function parseSheet(css: string, viewport: Viewport): Sheet {
  const rules: RawRule[] = [];
  let imports = false;
  let at = 0;

  /** Up to the end of the block, or of the sheet. `rule` is what declarations belong to. */
  function block(rule: RawRule | null, isActive: boolean, isLayered: boolean, depth: number): void {
    let start = at;
    while (at < css.length) {
      const char = css[at];
      if (char === '}') {
        declare(rule, start, isActive);
        at += 1;
        if (depth > 0) return;
        start = at;
      } else if (char === ';') {
        const text = css.slice(start, at).trimStart();
        if (/^@import\b/i.test(text)) imports = true;
        else declare(rule, start, isActive);
        at += 1;
        start = at;
      } else if (char === '{') {
        const prelude = withoutComments(css.slice(start, at)).trim();
        at += 1;
        // The value of a custom property may be a block.
        if (rule && prelude.startsWith('--')) at = pastBlock(at);
        else {
          open(prelude, rule, isActive, isLayered, depth);
          start = at;
        }
      } else at = skip(css, at);
    }
    declare(rule, start, isActive);
  }

  function pastBlock(from: number): number {
    let index = from;
    for (let depth = 1; index < css.length && depth > 0; ) {
      if (css[index] === '{') depth += 1;
      if (css[index] === '}') depth -= 1;
      index = css[index] === '{' || css[index] === '}' ? index + 1 : skip(css, index);
    }
    return index;
  }

  function declare(rule: RawRule | null, start: number, isActive: boolean): void {
    const declaration = rule && isActive ? parseDeclaration(css, start, at) : null;
    if (declaration) rule!.declarations.push(declaration);
  }

  function open(prelude: string, rule: RawRule | null, isActive: boolean, isLayered: boolean, depth: number): void {
    if (depth >= MAX_NESTING || NO_STYLES.test(prelude)) {
      at = pastBlock(at);
    } else if (prelude.startsWith('@')) {
      const media = /^@media\b(.*)$/is.exec(prelude);
      block(rule, isActive && (!media || mediaMatches(media[1]!, viewport)), isLayered || /^@layer\b/i.test(prelude), depth + 1);
    } else {
      const selector = nest(prelude, rule?.selector ?? null);
      const inner: RawRule = { selector, isLayered, declarations: [] };
      if (selector.length <= MAX_SELECTOR_CHARS) rules.push(inner);
      block(inner, isActive, isLayered, depth + 1);
    }
  }

  block(null, true, false, 0);
  return { rules, imports };
}

// --- Cascade ---

const LONGHANDS: Readonly<Record<string, (value: string) => readonly (readonly [string, string])[]>> = {
  overflow: (value) => {
    const [x = '', y = x] = value.split(/\s+/);
    return [['overflow-x', x], ['overflow-y', y]];
  },
  inset: (value) => {
    const [top = '', right = top, bottom = top, left = right] = value.split(/\s+/);
    return [['top', top], ['right', right], ['bottom', bottom], ['left', left]];
  },
  margin: (value) => {
    const [top = '', right = top, , left = right] = value.split(/\s+/);
    return [['margin-top', top], ['margin-left', left]];
  },
  font: (value) => {
    const size = /(?:^|\s)((?:[\d.]+(?:px|pt|pc|in|cm|mm|q|em|rem|ex|ch|v[wh]|%)|0|(?:xx?-)?(?:small|large)|medium|smaller|larger))(?:\s*\/|\s)/i.exec(value)?.[1];
    return size === undefined ? [] : [['font-size', size]];
  },
  background: (value) => {
    const image = /(?:url|gradient|image|image-set|element|paint)\(/i.test(value) ? value : 'none';
    const color = value.replace(/(?:[\w-]*(?:url|gradient|image|image-set|element|paint))\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)/gi, ' ').match(/#[\da-f]+|(?:rgb|hsl|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)a?\((?:[^()]|\([^()]*\))*\)|(?<![\w-])[a-z]+(?![\w-])/gi) ?? [];
    const known = color.filter((word) => !/^(?:none|repeat|no|scroll|fixed|local|center|top|left|right|bottom|cover|contain|auto|border|padding|content|box|text|round|space)$/i.test(word));
    return [['background-image', image], ['background-color', known.at(-1) ?? 'transparent'], ...(/\btext\b/i.test(value) ? ([['background-clip', 'text']] as const) : [])];
  },
};

const RELEVANT = new Set(
  (
    'display visibility content-visibility opacity font-size color background-color background-image background-clip -webkit-background-clip clip clip-path position ' +
    'overflow-x overflow-y width height max-width max-height min-width min-height left right top bottom transform scale translate text-indent margin-left margin-top ' +
    'content text-shadow -webkit-text-fill-color -webkit-text-stroke -webkit-text-stroke-width color-scheme fill stroke float'
  ).split(' '),
);

interface Applied {
  readonly declared: Declared;
  /** Compared from left to right. */
  readonly rank: readonly number[];
}

/** A declaration with everything about it that is the same for each element it applies to. */
interface Ranked extends Applied {
  readonly name: string;
}

interface CompiledRule {
  /** Tells it from every other one. */
  readonly id: number;
  readonly matches: (element: Element) => boolean;
  /** Its selector is a single class or id, so whatever has that matches. */
  readonly isPlain: boolean;
  readonly declarations: readonly Ranked[];
}

const outranks = (a: readonly number[], b: readonly number[]): boolean => {
  const at = a.findIndex((value, index) => value !== b[index]);
  return at === -1 || a[at]! > b[at]!;
};

type Hints = readonly (readonly [string, string])[];
const NO_HINTS: Hints = [];
const HINTING = new Set(['body', 'font', 'iframe', 'img', 'table', 'tr', 'td', 'th']);

/** Attributes that say the same as a style, and lose to every rule. */
function hintsOf(element: Element): Hints {
  if (!HINTING.has(element.tagName) && element.namespaceURI !== 'http://www.w3.org/2000/svg') return NO_HINTS;
  const of = (name: string, property = name): readonly (readonly [string, string])[] => {
    const value = attribute(element, name);
    return value === undefined ? [] : [[property, value]];
  };
  const length = (name: string): readonly (readonly [string, string])[] => of(name).map(([property, value]) => [property, /^\s*[\d.]+\s*$/.test(value) ? `${value.trim()}px` : value]);
  if (element.namespaceURI === 'http://www.w3.org/2000/svg') {
    return [...['opacity', 'fill', 'stroke', 'display', 'visibility', 'color', 'clip-path', 'transform'].flatMap((name) => of(name)), ...length('font-size')];
  }
  switch (element.tagName) {
    case 'body':
      return [...of('text', 'color'), ...of('bgcolor', 'background-color'), ...of('background', 'background-image')];
    case 'font':
      return of('color');
    case 'iframe':
    case 'img':
      return [...length('width'), ...length('height')];
    case 'table':
    case 'tr':
    case 'td':
    case 'th':
      return [...of('bgcolor', 'background-color'), ...of('background', 'background-image')];
    default:
      return [];
  }
}

export interface Cascade {
  /** Some styles come from a file that is not there. */
  readonly isPartial: boolean;
  /** Elements that look the same by their own styles may share one map. */
  stylesOf(element: Element, pseudo?: Pseudo): Styles;
}

const MAX_VARIABLE_DEPTH = 16;

/** Fills in `var()`. Null if there is nothing to fill in, which makes the declaration invalid. */
function resolve(value: string, variables: Variables, depth = 0): string | null {
  const at = value.search(/\bvar\(/i);
  if (at === -1) return value;
  const end = skip(value, at + 3);
  const [name = '', ...fallback] = value.slice(at + 4, end - 1).split(',');
  const found = lookUp(variables, name.trim()) ?? (fallback.length > 0 ? fallback.join(',').trim() : undefined);
  if (found === undefined || depth >= MAX_VARIABLE_DEPTH || value.length > MAX_SELECTOR_CHARS) return null;
  return resolve(`${value.slice(0, at)}${found}${value.slice(end)}`, variables, depth + 1);
}

/** Declarations as they compete with others, with shorthands taken apart. */
function rankAll(declarations: readonly RawDeclaration[], rankFor: (declaration: RawDeclaration, index: number) => readonly number[], sheet?: number): readonly Ranked[] {
  return declarations.flatMap((declaration, index): Ranked[] => {
    const { name, value, start, end } = declaration;
    const isShorthand = Object.hasOwn(LONGHANDS, name);
    if (!isShorthand && !RELEVANT.has(name) && !name.startsWith('--')) return [];
    const rank = rankFor(declaration, index);
    const source = sheet !== undefined ? { source: { sheet, start, end } } : {};
    // With a variable in it, a shorthand can only be taken apart once that is known.
    const parts = isShorthand && !/\bvar\(/i.test(value) ? LONGHANDS[name]!(value) : [];
    return [{ name, declared: { value, ...source }, rank }, ...parts.map(([longhand, part]) => ({ name: longhand, declared: { value: part, ...source }, rank }))];
  });
}

/** An inline style beats every sheet. Layers lose to the rest, but win among important declarations. */
const rankOf = ({ important }: RawDeclaration, isInline: boolean, isLayered: boolean, specificity: Specificity, at: number): readonly number[] => [important ? 1 : 0, isInline ? 1 : 0, isLayered === important ? 1 : 0, ...specificity, at];

/** Of an element that nothing styles. */
export const NO_STYLES_AT_ALL: Styles = new Map();

/** Large pages have hundreds of custom properties, so an element that sets one only notes that one. */
interface Variables {
  readonly own: ReadonlyMap<string, string>;
  readonly around: Variables | null;
  readonly depth: number;
}
const NO_VARIABLES: Variables = { own: new Map(), around: null, depth: 0 };
/** With more layers than this, looking something up would take longer than a copy. */
const MAX_LAYERS = 8;

function layer(own: ReadonlyMap<string, string>, around: Variables): Variables {
  if (around.depth < MAX_LAYERS) return { own, around, depth: around.depth + 1 };
  const layers: ReadonlyMap<string, string>[] = [own];
  for (let current: Variables | null = around; current; current = current.around) layers.unshift(current.own);
  return { own: new Map(layers.flatMap((each) => [...each])), around: null, depth: 0 };
}

function lookUp(variables: Variables, name: string): string | undefined {
  for (let current: Variables | null = variables; current; current = current.around) {
    const value = current.own.get(name);
    if (value !== undefined) return value;
  }
  return undefined;
}

interface Computed {
  readonly styles: Styles;
  readonly variables: Variables;
}

/** A style sheet that has been read, which is the same for every page that has it in the same place. */
interface ReadSheet {
  readonly rules: readonly { readonly pseudo: Pseudo; readonly key: string; readonly rule: CompiledRule }[];
  readonly imports: boolean;
}
/** What was read before, by place and content. Only good for one viewport. */
export type KnownSheets = Map<string, ReadSheet>;

/** More rules than fit into one sheet, so that every rule of a later one comes later. */
const SHEET_SPAN = 2 ** 32;

function readSheet(css: string, place: number, viewport: Viewport): ReadSheet {
  const { rules, imports } = parseSheet(css, viewport);
  const found: ReadSheet['rules'][number][] = [];
  rules.forEach((rule, order) => {
    if (!rule.declarations.some(({ name }) => RELEVANT.has(name) || Object.hasOwn(LONGHANDS, name) || name.startsWith('--'))) return;
    let selectors: Selector[][];
    try {
      selectors = parseSelector(rule.selector);
    } catch {
      // Browsers drop such a rule as well.
      return;
    }
    for (const tokens of selectors) {
      const last = tokens.at(-1);
      const name = last && 'name' in last && (last.type === 'pseudo-element' || last.type === 'pseudo') ? last.name : '';
      const pseudo: Pseudo = name === 'before' || name === 'after' ? name : '';
      if (last?.type === 'pseudo-element' && pseudo === '') continue;
      const host = pseudo === '' ? tokens : tokens.slice(0, -1);
      const subject = host.length === 0 || !['attribute', 'pseudo', 'universal', 'tag'].includes(host.at(-1)!.type) ? [...host, { type: 'universal', namespace: null } as Selector] : host;
      const matches = matcherOf([subject]);
      if (!matches) continue;
      const at = place * SHEET_SPAN + order;
      const specificity = specificityOf(tokens);
      const declarations = rankAll(rule.declarations, (declaration, index) => rankOf(declaration, false, rule.isLayered, specificity, at + index / (rule.declarations.length + 1)), place);
      const key = keyOf(subject);
      const isPlain = subject.length === 1 && /^[.#]/.test(key);
      found.push({ pseudo, key, rule: { id: place * SHEET_SPAN + found.length, matches, isPlain, declarations } });
    }
  });
  return { rules: found, imports };
}

export function createCascade(sheets: readonly Element[], hasLinks: boolean, viewport: Viewport, known: KnownSheets = new Map()): Cascade {
  const buckets: Readonly<Record<Pseudo, Map<string, CompiledRule[]>>> = { '': new Map(), before: new Map(), after: new Map() };
  let isPartial = hasLinks;
  sheets.forEach((sheet, place) => {
    if (!mediaMatches(attribute(sheet, 'media') ?? '', viewport)) return;
    const css = textOf(sheet);
    const name = `${place} ${css}`;
    let read = known.get(name);
    if (!read) known.set(name, (read = readSheet(css, place, viewport)));
    isPartial ||= read.imports;
    for (const { pseudo, key, rule } of read.rules) {
      const bucket = buckets[pseudo].get(key);
      if (bucket) bucket.push(rule);
      else buckets[pseudo].set(key, [rule]);
    }
  });

  const computed: Readonly<Record<Pseudo, Map<Element, Computed>>> = { '': new Map(), before: new Map(), after: new Map() };

  interface Candidates {
    readonly rules: readonly CompiledRule[];
    /** The same for equal lists. Unset if the element itself has to be asked. */
    readonly name?: string;
  }
  const NOBODY: Candidates = { rules: [], name: '' };
  const nameOf = (rules: readonly CompiledRule[]): string => rules.map(({ id }) => id).join();

  /** Rows of a table and the like have the same names over and over. */
  const candidates: Readonly<Record<Pseudo, Map<string, Candidates>>> = { '': new Map(), before: new Map(), after: new Map() };
  function candidatesFor(element: Element, pseudo: Pseudo): Candidates {
    const rules = buckets[pseudo];
    if (rules.size === 0) return NOBODY;
    let [id, classes] = ['', ''];
    for (const { name, value } of element.attrs) {
      if (name === 'class') classes = value;
      else if (name === 'id' && rules.has(`#${value}`)) id = value;
    }
    const signature = `${element.tagName}\n${id}\n${classes}`;
    let found = candidates[pseudo].get(signature);
    if (!found) {
      const keys = ['*', element.tagName.toLowerCase(), `#${id}`, ...classes.split(/\s+/).map((each) => `.${each}`)];
      const all = [...new Set(keys.flatMap((key) => rules.get(key) ?? []))];
      found = { rules: all, ...(all.every(({ isPlain }) => isPlain) ? { name: nameOf(all) } : {}) };
      candidates[pseudo].set(signature, found);
    }
    return found;
  }

  /** Elements with the same declarations and the same variables around them look the same. */
  const shared = new Map<Variables, Map<string, Computed>>();

  function compute(element: Element, pseudo: Pseudo, around: Variables): Computed {
    const candidate = candidatesFor(element, pseudo);
    const rules = candidate.name === undefined ? candidate.rules.filter(({ isPlain, matches }) => isPlain || matches(element)) : candidate.rules;
    const hints = pseudo === '' ? hintsOf(element) : NO_HINTS;
    const inline = pseudo === '' ? attribute(element, 'style') : undefined;
    if (rules.length === 0 && hints.length === 0 && inline === undefined) return { styles: NO_STYLES_AT_ALL, variables: around };

    const signature = `${candidate.name ?? nameOf(rules)}|${hints.length === 0 ? '' : JSON.stringify(hints)}|${inline ?? ''}`;
    let alike = shared.get(around);
    if (!alike) shared.set(around, (alike = new Map()));
    let result = alike.get(signature);
    if (!result) alike.set(signature, (result = settle(collect(rules, hints, inline), around)));
    return result;
  }

  /** What wins for each property, before variables are filled in. */
  function collect(rules: readonly CompiledRule[], hints: Hints, inline: string | undefined): ReadonlyMap<string, Applied> {
    const applied = new Map<string, Applied>();
    const apply = ({ name, declared, rank }: Ranked): void => {
      const before = applied.get(name);
      if (!before || outranks(rank, before.rank)) applied.set(name, { declared, rank });
    };
    for (const [name, value] of hints) apply({ name, declared: { value }, rank: [0, 0, -1] });
    for (const { declarations } of rules) declarations.forEach(apply);
    if (inline !== undefined) {
      const own = parseSheet(`*{${inline.replaceAll('}', ' ')}}`, viewport).rules[0]?.declarations ?? [];
      rankAll(own, (declaration, index) => rankOf(declaration, true, false, [0, 0, 0], index)).forEach(apply);
    }
    return applied;
  }

  function settle(applied: ReadonlyMap<string, Applied>, around: Variables): Computed {
    const own = [...applied].filter(([name]) => name.startsWith('--'));
    const variables = own.length === 0 ? around : layer(new Map(own.map(([name, { declared }]) => [name, declared.value])), around);
    const styles = new Map<string, Declared>();
    const ranks = new Map<string, readonly number[]>();
    const set = (name: string, declared: Declared, rank: readonly number[]): void => {
      const before = ranks.get(name);
      if (before && !outranks(rank, before)) return;
      styles.set(name, declared);
      ranks.set(name, rank);
    };
    for (const [name, { declared, rank }] of applied) {
      if (name.startsWith('--')) continue;
      const value = resolve(declared.value, variables);
      if (value === null) continue;
      if (!Object.hasOwn(LONGHANDS, name)) set(name, value === declared.value ? declared : { ...declared, value }, rank);
      else if (value !== declared.value) for (const [longhand, part] of LONGHANDS[name]!(value)) set(longhand, { ...declared, value: part }, rank);
    }
    return { styles, variables };
  }

  function computedOf(element: Element, pseudo: Pseudo): Computed {
    const known = computed[pseudo].get(element);
    if (known) return known;
    const parent = pseudo !== '' ? element : element.parentNode && isElement(element.parentNode) ? element.parentNode : null;
    const result = compute(element, pseudo, parent ? computedOf(parent, '').variables : NO_VARIABLES);
    computed[pseudo].set(element, result);
    return result;
  }

  return { isPartial, stylesOf: (element, pseudo = '') => computedOf(element, pseudo).styles };
}
