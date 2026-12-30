// Changes values inside a JSON file and leaves every other byte as it is: order, indentation, line endings, escapes and
// numbers that JSON.parse would round.

export type JsonPath = readonly (string | number)[];

export type JsonEdit =
  /** Replaces a value, or adds the last key of the path to its object. */
  | { readonly set: JsonPath; readonly value: unknown }
  /** Adds an item to the end of an array. */
  | { readonly append: JsonPath; readonly value: unknown };

interface Located {
  readonly start: number;
  readonly end: number;
  /** For objects and arrays, in the order of the text. A repeated key is in here twice. */
  readonly children?: readonly { readonly key: string | number; readonly value: Located }[];
}

const SPACE = /[ \t\r\n]/;

/** Only for text that JSON.parse has accepted. */
function locate(text: string): Located {
  let at = 0;
  const skip = (): void => {
    while (at < text.length && SPACE.test(text[at]!)) at += 1;
  };
  const string = (): string => {
    const start = at;
    for (at += 1; text[at] !== '"'; at += 1) if (text[at] === '\\') at += 1;
    at += 1;
    return JSON.parse(text.slice(start, at)) as string;
  };
  const value = (): Located => {
    skip();
    const start = at;
    const open = text[at];
    if (open === '"') {
      string();
      return { start, end: at };
    }
    if (open !== '{' && open !== '[') {
      while (at < text.length && !/[,\]} \t\r\n]/.test(text[at]!)) at += 1;
      return { start, end: at };
    }
    const children: { key: string | number; value: Located }[] = [];
    at += 1;
    for (;;) {
      skip();
      if (text[at] === '}' || text[at] === ']') break;
      if (text[at] === ',') {
        at += 1;
        continue;
      }
      let key: string | number = children.length;
      if (open === '{') {
        key = string();
        skip();
        at += 1; // the colon
      }
      children.push({ key, value: value() });
    }
    at += 1;
    return { start, end: at, children };
  };
  return value();
}

function find(root: Located, path: JsonPath): Located | undefined {
  // The last of several equal keys is the one that counts.
  return path.reduce<Located | undefined>((node, key) => node?.children?.filter((child) => child.key === key).at(-1)?.value, root);
}

const lineBreakOf = (text: string): string => (text.includes('\r\n') ? '\r\n' : '\n');

/** Whitespace in front of the line that holds this position. */
function indentAt(text: string, position: number): string {
  const start = text.lastIndexOf('\n', position - 1) + 1;
  return /^[ \t]*/.exec(text.slice(start))![0];
}

const unitOf = (text: string): string => /[{[]\r?\n([ \t]+)/.exec(text)?.[1] ?? '  ';

/** On one line, with the usual spaces. */
function inline(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(inline).join(', ')}]`;
  if (typeof value !== 'object' || value === null) return JSON.stringify(value);
  const members = Object.entries(value).map(([key, item]) => `${JSON.stringify(key)}: ${inline(item)}`);
  return members.length > 0 ? `{ ${members.join(', ')} }` : '{}';
}

function format(value: unknown, text: string, indent: string, onOneLine: boolean): string {
  if (onOneLine) return inline(value);
  return JSON.stringify(value, null, unitOf(text)).split('\n').join(`${lineBreakOf(text)}${indent}`);
}

const splice = (text: string, start: number, end: number, replacement: string): string => text.slice(0, start) + replacement + text.slice(end);

function insert(text: string, container: Located, label: string, value: unknown): string {
  const { children = [], start, end } = container;
  const last = children.at(-1);
  const eol = lineBreakOf(text);
  if (last) {
    const isSpread = text.slice(start, last.value.start).includes('\n');
    const indent = indentAt(text, last.value.start);
    return splice(text, last.value.end, last.value.end, `,${isSpread ? `${eol}${indent}` : ' '}${label}${format(value, text, indent, !isSpread)}`);
  }
  // An empty "{}" says nothing about style, so the rest of the file does.
  const isSpread = text.includes('\n') || text.trim() === '{}';
  const outer = indentAt(text, start);
  const indent = outer + unitOf(text);
  const [open, close] = [text[start]!, text[end - 1]!];
  return splice(text, start, end, isSpread ? `${open}${eol}${indent}${label}${format(value, text, indent, false)}${eol}${outer}${close}` : `${open}${label}${inline(value)}${close}`);
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** The same change to the parsed value, to check the text against. */
function applyTo(root: unknown, edit: JsonEdit): void {
  const path = 'set' in edit ? edit.set.slice(0, -1) : edit.append;
  const parent = path.reduce<unknown>((value, key) => (value as Record<string | number, unknown> | undefined)?.[key], root);
  if ('append' in edit) {
    if (!Array.isArray(parent)) throw new Error('there is no list to add to');
    parent.push(edit.value);
    return;
  }
  const key = edit.set.at(-1)!;
  if (!isObject(parent) && !Array.isArray(parent)) throw new Error('there is nothing to add to');
  Object.defineProperty(parent, key, { value: edit.value, enumerable: true, configurable: true, writable: true });
}

/** Throws unless the result means exactly what it should. */
export function editJson(source: string, edits: readonly JsonEdit[]): string {
  const expected: unknown = JSON.parse(source);
  let text = source;
  for (const edit of edits) {
    applyTo(expected, edit);
    const root = locate(text);
    if ('append' in edit) {
      text = insert(text, find(root, edit.append)!, '', edit.value);
      continue;
    }
    const existing = find(root, edit.set);
    if (existing) {
      const isSpread = text.slice(existing.start, existing.end).includes('\n');
      text = splice(text, existing.start, existing.end, format(edit.value, text, indentAt(text, existing.start), !isSpread));
    } else text = insert(text, find(root, edit.set.slice(0, -1))!, `${JSON.stringify(edit.set.at(-1))}: `, edit.value);
  }
  if (JSON.stringify(JSON.parse(text)) !== JSON.stringify(expected)) throw new Error('the file could not be changed without changing something else in it');
  return text;
}
