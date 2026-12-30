// Writes a DOM out as HTML, piece by piece, so that each removal can be pointed at.
import type { Finding } from '@domveil/core';

export interface Token {
  readonly open: string;
  readonly data: string;
  readonly close: string;
  /** The text, comment or element that `data` belongs to. */
  readonly node?: Node;
  readonly attribute?: string;
}

export interface Piece {
  readonly text: string;
  readonly isRemoved: boolean;
}

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const RAW = new Set(['style', 'script', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext']);

const plain = (open: string): Token => ({ open, data: '', close: '' });
const ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '\u00A0': '&nbsp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
/** As a browser writes them. The result is only ever shown as text. */
const escapeText = (text: string): string => text.replace(/[&\u00A0<>]/g, (char) => ENTITIES[char]!);
const escapeValue = (text: string): string => text.replace(/[&\u00A0"]/g, (char) => ENTITIES[char]!);

/** The document inside a frame, if it can be reached. */
export const innerDocument = (element: Element): Document | null => (element.localName === 'iframe' ? (element as HTMLIFrameElement).contentDocument : null);

export function tokensOf(node: Node): Token[] {
  const inside = (parent: Node): Token[] => Array.from(parent.childNodes).flatMap(tokensOf);
  switch (node.nodeType) {
    case Node.TEXT_NODE:
      return [{ open: '', data: (node as Text).data, close: '', node }];
    case Node.COMMENT_NODE:
      return [{ open: '<!--', data: (node as Comment).data, close: '-->', node }];
    case Node.DOCUMENT_TYPE_NODE:
      return [plain(`<!DOCTYPE ${(node as DocumentType).name}>`)];
    case Node.ELEMENT_NODE: {
      const element = node as Element;
      const name = element.localName;
      const { shadowRoot } = element;
      const framed = innerDocument(element);
      return [
        plain(`<${name}`),
        ...Array.from(element.attributes, (attribute): Token => ({ open: ` ${attribute.name}="`, data: attribute.value, close: '"', node, attribute: attribute.name })),
        plain('>'),
        ...(shadowRoot ? [plain(`<template shadowrootmode="${shadowRoot.mode}">`), ...inside(shadowRoot), plain('</template>')] : []),
        ...(framed ? [plain('\n#document\n'), ...inside(framed), plain('\n')] : inside(name === 'template' ? (element as HTMLTemplateElement).content : element)),
        ...(VOID.has(name) ? [] : [plain(`</${name}>`)]),
      ];
    }
    default:
      return inside(node);
  }
}

/** As it stands in HTML. */
export function written({ data, node, attribute }: Token, text = data): string {
  if (attribute !== undefined) return escapeValue(text);
  return node?.nodeType === Node.TEXT_NODE && !RAW.has(node.parentElement?.localName ?? '') ? escapeText(text) : text;
}

export const textOf = (tokens: readonly Token[]): string => tokens.map((token) => token.open + written(token) + token.close).join('');

/** What is missing from `text` in `replacement`. The scrubber only ever takes characters out. */
function piecesOf(text: string, replacement: string): Piece[] {
  if (replacement === '') return [{ text, isRemoved: true }];
  const pieces: { text: string; isRemoved: boolean }[] = [];
  const kept = Array.from(replacement);
  let next = 0;
  for (const char of text) {
    const isRemoved = char !== kept[next];
    if (!isRemoved) next += 1;
    const last = pieces.at(-1);
    if (last?.isRemoved === isRemoved) last.text += char;
    else pieces.push({ text: char, isRemoved });
  }
  return pieces;
}

/** The markup from before, cut where something was taken out. */
export function compare(tokens: readonly Token[], findings: readonly Finding[]): Piece[] {
  return tokens.flatMap((token): Piece[] => {
    const finding = token.node && findings.find(({ node, attribute, pseudo, property }) => node === token.node && attribute === token.attribute && pseudo === undefined && property === undefined);
    if (!finding) return [{ text: token.open + written(token) + token.close, isRemoved: false }];
    // An attribute goes as a whole. Of a comment, the empty shell stays.
    if (token.attribute !== undefined && finding.replacement === '') return [{ text: token.open + written(token) + token.close, isRemoved: true }];
    const pieces = piecesOf(token.data, finding.replacement).map(({ text, isRemoved }) => ({ text: written(token, text), isRemoved }));
    return [{ text: token.open, isRemoved: false }, ...pieces, { text: token.close, isRemoved: false }];
  });
}
