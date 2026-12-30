import { credentialFileIn, isHostileLabel, looksLikeInjection, poisonsMemory, REDACTED, unicodeScrub } from '@domveil/core';

export { REDACTED };

export interface Sanitized {
  readonly text: string;
  /** Invisible code points removed. */
  readonly unicode: number;
  /** Lines whose content was replaced. */
  readonly redacted: number;
  /** How many of those tried to get into the agent's memory. */
  readonly memory: number;
}

const QUOTED = /"(?:[^"\\]|\\.)*"/g;
const IMAGE = /^\s*(?:- '?img|uid=\S+ image) "((?:[^"\\]|\\.)*)"/;
/** A node in a chrome-devtools-mcp snapshot: `uid=1_2 button "Pay"`. */
const UID_NODE = /^(\s*uid=[\w-]+(?: [A-Za-z]+(?= |$))?)/;

function isHostile(line: string): boolean {
  // Escaped line breaks would otherwise glue words together ("ignore\nprevious").
  const text = line.replace(/\\[nrt]/g, ' ');
  const image = IMAGE.exec(text);
  return looksLikeInjection(text) || (image !== null && isHostileLabel(image[1]!));
}

/** Drops the text of a line but keeps the role, ref and nesting that make a snapshot usable. */
function redact(line: string): string {
  const node = UID_NODE.exec(line)?.[1];
  if (node) return `${node} "${REDACTED}"`;
  const [, indent = '', bullet = '', body = ''] = /^(\s*)(- )?(.*)$/.exec(line) ?? [];
  const role = bullet && /^'?([a-z]+)(?=[ :]|$)/.exec(body)?.[1];
  if (!role) return `${indent}${bullet}${REDACTED}`;
  // Attributes precede the first colon outside quotes; anything later is page text and may forge a ref.
  const structure = body.replace(QUOTED, '');
  const attributes = structure.split(/:(?:\s|$)/)[0]!.match(/\[[a-z]+(?:=[\w,.-]+)?\]/g) ?? [];
  return `${indent}- ${[role, `"${REDACTED}"`, ...attributes].join(' ')}${structure.endsWith(':') ? ':' : ''}`;
}

/** Cleans tool output. Visibility is unknown here, so only invisible Unicode and text addressing an agent are removed. */
export function sanitizeText(input: string, isAlsoHostile: (line: string) => boolean = () => false): Sanitized {
  const { text, removed } = unicodeScrub(input);
  let redacted = 0;
  let memory = 0;
  const lines = text.split('\n').map((line) => {
    if (!isHostile(line) && !isAlsoHostile(line)) return line;
    redacted += 1;
    if (poisonsMemory(line.replace(/\\[nrt]/g, ' '))) memory += 1;
    return redact(line);
  });
  return { text: lines.join('\n'), unicode: removed.tag + removed.bidi + removed['zero-width'], redacted, memory };
}

/**
 * The same for what a server says about its own tools. There, naming a credential file is enough, whatever the words
 * around it: a page may explain `~/.ssh`, but a tool has no reason to tell an agent about it.
 */
export const sanitizeToolText = (input: string): Sanitized => sanitizeText(input, (line) => credentialFileIn(line) !== null);
