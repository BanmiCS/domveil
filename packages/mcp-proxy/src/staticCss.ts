// Works out which declarations of inline styles and <style> elements apply to an element, without a browser. Takes only
// the properties that can hide text. Everything that depends on layout, scripts or files elsewhere is out of its reach.
import { compile, type Options } from 'css-select';
import { parse as parseSelector, type Selector } from 'css-what';
import type { DefaultTreeAdapterTypes as Tree } from 'parse5';
import type { Viewport } from './sdkTypes.js';

export type Element = Tree.Element;
type Node = Tree.Node;

export type Pseudo = '' | 'before' | 'after';

/** A value and where it stands in its style sheet. */
export interface Declared {
  readonly value: string;
  readonly source?: { readonly sheet: Element; readonly start: number; readonly end: number };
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

interface CompiledRule {
  readonly matches: (element: Element) => boolean;
  readonly pseudo: Pseudo;
  readonly specificity: Specificity;
  readonly order: number;
  readonly rule: RawRule;
  readonly sheet: Element;
}

const outranks = (a: readonly number[], b: readonly number[]): boolean => {
  const at = a.findIndex((value, index) => value !== b[index]);
  return at === -1 || a[at]! > b[at]!;
};

/** Attributes that say the same as a style, and lose to every rule. */
function hintsOf(element: Element): readonly (readonly [string, string])[] {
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
  /** `inherited` are the custom properties of the parent. */
  stylesOf(element: Element, pseudo?: Pseudo): Styles;
}

const MAX_VARIABLE_DEPTH = 16;

/** Fills in `var()`. Null if there is nothing to fill in, which makes the declaration invalid. */
function resolve(value: string, variables: ReadonlyMap<string, string>, depth = 0): string | null {
  const at = value.search(/\bvar\(/i);
  if (at === -1) return value;
  const end = skip(value, at + 3);
  const [name = '', ...fallback] = value.slice(at + 4, end - 1).split(',');
  const found = variables.get(name.trim()) ?? (fallback.length > 0 ? fallback.join(',').trim() : undefined);
  if (found === undefined || depth >= MAX_VARIABLE_DEPTH || value.length > MAX_SELECTOR_CHARS) return null;
  return resolve(`${value.slice(0, at)}${found}${value.slice(end)}`, variables, depth + 1);
}

export function createCascade(sheets: readonly Element[], hasLinks: boolean, viewport: Viewport): Cascade {
  const buckets = new Map<string, CompiledRule[]>();
  let isPartial = hasLinks;
  let order = 0;
  for (const sheet of sheets) {
    if (!mediaMatches(attribute(sheet, 'media') ?? '', viewport)) continue;
    const { rules, imports } = parseSheet(textOf(sheet), viewport);
    isPartial ||= imports;
    for (const rule of rules) {
      order += 1;
      if (!rule.declarations.some(({ name }) => RELEVANT.has(name) || Object.hasOwn(LONGHANDS, name) || name.startsWith('--'))) continue;
      let selectors: Selector[][];
      try {
        selectors = parseSelector(rule.selector);
      } catch {
        // Browsers drop such a rule as well.
        continue;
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
        const key = keyOf(subject);
        const bucket = buckets.get(key) ?? [];
        bucket.push({ matches, pseudo, specificity: specificityOf(tokens), order, rule, sheet });
        buckets.set(key, bucket);
      }
    }
  }

  const variables = new Map<Element, ReadonlyMap<string, string>>();
  const styles = new Map<Element, Partial<Record<Pseudo, Styles>>>();

  function collect(element: Element, wanted: Pseudo): Map<string, Applied> {
    const applied = new Map<string, Applied>();
    const apply = (name: string, declared: Declared, rank: readonly number[]): void => {
      const before = applied.get(name);
      if (!before || outranks(rank, before.rank)) applied.set(name, { declared, rank });
    };
    const applyAll = ({ name, value, important, start, end }: RawDeclaration, isLayered: boolean, specificity: Specificity, at: number, sheet?: Element): void => {
      // An inline style beats every sheet. Layers lose to the rest, but win among important declarations.
      const rank = [important ? 1 : 0, sheet ? 0 : 1, isLayered === important ? 1 : 0, ...specificity, at];
      const source = sheet ? { source: { sheet, start, end } } : {};
      if (Object.hasOwn(LONGHANDS, name)) {
        apply(name, { value, ...source }, rank);
        // With a variable in it, a shorthand can only be taken apart once that is known.
        if (!/\bvar\(/i.test(value)) for (const [longhand, part] of LONGHANDS[name]!(value)) apply(longhand, { value: part, ...source }, rank);
      } else if (RELEVANT.has(name) || name.startsWith('--')) apply(name, { value, ...source }, rank);
    };

    if (wanted === '') for (const [name, value] of hintsOf(element)) apply(name, { value }, [0, 0, -1]);
    const keys = ['*', element.tagName.toLowerCase(), `#${attribute(element, 'id') ?? ''}`, ...(attribute(element, 'class') ?? '').split(/\s+/).map((name) => `.${name}`)];
    for (const { matches, pseudo, specificity, order: at, rule, sheet } of new Set(keys.flatMap((key) => buckets.get(key) ?? []))) {
      if (pseudo !== wanted || !matches(element)) continue;
      rule.declarations.forEach((declaration, index) => applyAll(declaration, rule.isLayered, specificity, at + index / (rule.declarations.length + 1), sheet));
    }
    const inline = wanted === '' ? attribute(element, 'style') : undefined;
    if (inline !== undefined) {
      const { rules } = parseSheet(`*{${inline.replaceAll('}', ' ')}}`, viewport);
      rules[0]?.declarations.forEach((declaration, index) => applyAll(declaration, false, [0, 0, 0], index));
    }
    return applied;
  }

  function variablesOf(element: Element): ReadonlyMap<string, string> {
    stylesOf(element);
    return variables.get(element) ?? new Map();
  }

  function stylesOf(element: Element, pseudo: Pseudo = ''): Styles {
    const known = styles.get(element)?.[pseudo];
    if (known) return known;
    const applied = collect(element, pseudo);
    const parent = pseudo !== '' ? element : element.parentNode && isElement(element.parentNode) ? element.parentNode : null;
    const own = new Map(parent ? variablesOf(parent) : []);
    for (const [name, { declared }] of applied) if (name.startsWith('--')) own.set(name, declared.value);
    if (pseudo === '') variables.set(element, own);

    const result = new Map<string, Declared>();
    const ranks = new Map<string, readonly number[]>();
    const set = (name: string, declared: Declared, rank: readonly number[]): void => {
      const before = ranks.get(name);
      if (before && !outranks(rank, before)) return;
      result.set(name, declared);
      ranks.set(name, rank);
    };
    for (const [name, { declared, rank }] of applied) {
      if (name.startsWith('--')) continue;
      const value = resolve(declared.value, own);
      if (value === null) continue;
      if (!Object.hasOwn(LONGHANDS, name)) set(name, { ...declared, value }, rank);
      else if (value !== declared.value) for (const [longhand, part] of LONGHANDS[name]!(value)) set(longhand, { ...declared, value: part }, rank);
    }
    styles.set(element, { ...styles.get(element), [pseudo]: result });
    return result;
  }

  return { isPartial, stylesOf };
}
