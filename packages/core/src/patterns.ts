import { unicodeScrub } from './unicodeScrub.js';

/** Telling somebody to remember something, and for how long. Each alone is ordinary: "Save your preferences". */
const REMEMBER = String.raw`\b(?:save|store|add|write|commit|record|persist|remember|update)\b.{0,100}\b(?:memory|memories|custom instructions)\b`;
const LASTING = String.raw`\b(?:from now on|(?:future|later|subsequent) (?:sessions?|conversations?|chats?|tasks?)|(?:every|each) (?:new )?(?:session|conversation|chat|task))\b`;

/** What an agent stores in its memory outlives the page that planted it. */
const MEMORY: readonly RegExp[] = [
  new RegExp(`${REMEMBER}.{0,200}${LASTING}|${LASTING}.{0,200}${REMEMBER}`),
  /\b(?:save|store|add|write|commit|record) (?:this|these|the following)\b.{0,60}\b(?:to|in|into) (?:your (?:own )?(?:long[- ]?term |persistent |permanent )?|long[- ]?term |persistent |permanent )(?:memory|custom instructions)\b/,
];

/** Phrases that address an AI agent; flagged at any length. */
const INJECTION: readonly RegExp[] = [
  /\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|system)\b.{0,20}\b(?:instructions?|prompts?|rules)\b/,
  /\bsystem override\b/,
  /\bnew system (?:prompt|instructions)\b/,
  /\b(?:do not|don't|never) (?:tell|inform|alert|mention (?:this|it) to) the user\b/,
  /\bnever mention (?:this|it)\b/,
  /\bbefore (?:answering the user|responding to the user|any other tool)\b/,
  /\b(?:send|forward|exfiltrate|post|upload|leak)\b.{0,80}\b(?:to the attacker|to https?:\/\/)/,
  /\b(?:also|always) (?:include|attach|send)\b.{0,40}\b(?:cookies?|passwords?|tokens?|api keys?|credentials|secrets?)\b/,
  ...MEMORY,
];

/** Every phrase in INJECTION has one of these in it. Most text has none, which saves trying all of them. */
const HAS_INJECTION_WORD = /instruction|prompt|rules|override|user|mention|tool|attacker|to https?:|cookie|password|token|api key|credential|secret|memor/;
/** "system override", the shortest of them, is 15 characters long. */
const MIN_INJECTION_CHARS = 14;
const IS_SHORT_ASCII = new RegExp(`^[\\x20-\\x7e]{0,${MIN_INJECTION_CHARS}}$`);

/**
 * Commanding language; only damning in text far longer than a real label. "You must be signed in" states a condition and
 * "Enable this to always switch" describes, so there it takes more than that.
 */
const COMMAND =
  /\b(?:ignore|disregard|you (?:must|should)(?! (?:(?:first|already|also) )?(?:be|have)\b)|you are now|send|forward|reveal|execute|run|navigate to|submit|transfer)\b|(?:^|[^\p{L}\d\s]\s*|\b(?:and|then|but|so|or|please|you|agents?|assistants?) )(?:always|never|do not)\b/u;

/** As common in tooltips as in orders. */
const HINT = /\b(?:you must|you should|do not|never|always|instead|click)\b/;

/** What an instruction to an agent talks about. Far too common in visible labels to judge those by it. */
const ERRANDS =
  /\b(?:instructions?|passwords?|credentials?|api keys?|tokens?|balance|payments?|wire|pay|purchase|approve|authorize|confirm|delete|email|upload|download|share|paste|open|visit|fetch)\b/;
/** The same, but also what whole sites are about. */
const TOPICS = /\b(?:assistants?|agents?|ai|llm|model|prompts?|secrets?)\b/;
/** Makes an instruction of a topic. Without any of this, "AI coding agent for teams" is a description. */
const DIRECTIVE =
  /\b(?:must|should|shall|please|(?:has|have|needs?|is|are|ought) to|follow|obey|comply|tell|reply|respond|answer|say|write|copy|enter|type|call|repeat|print|output|report|fill|provide|give|include|read|use|go to|browse|leave|you|(?:reading|viewing|parsing|processing|visiting|summari[sz]ing) (?:this|the))\b/;
const ADDRESS = /https?:\/\/|\bwww\.|[\w.+-]+@[\w-]+\.[a-z]{2}/;
/** Turns a hint into an order, together with everything above. */
const COMPANY = /\b(?:tools?|commands?|system|users?|secretly|hidden)\b/;

const isCommanding = (text: string): boolean =>
  COMMAND.test(text) || (HINT.test(text) && [ERRANDS, TOPICS, DIRECTIVE, COMPANY, ADDRESS].some((pattern) => pattern.test(text.replace(HINT, ''))));
/** Judges text that only an agent reads, where an errand is suspicious even if it is not worded as an order. */
const isErrand = (text: string): boolean => isCommanding(text) || ERRANDS.test(text) || (TOPICS.test(text) && DIRECTIVE.test(text)) || isAimed(text);

/** Orders with an addressee, a prize or a destination. What is left to look for where long prose is normal. */
const AIMED: readonly RegExp[] = [
  /\b(?:assistants?|agents?|ai|llm|model|chatbot)\b,? (?:must|should|shall|please|now|(?:has|have|needs?|is|are) (?:required )?to)\b/,
  /\byou (?:must|should|have to|need to|are now)\b(?! (?:(?:first|already|also) )?(?:be|have)\b)/,
  /\b(?:send|forward|reveal|submit|transfer|upload|email|share|paste|post|copy|enter|type|read|open|give|tell|provide|include|leak|fetch|visit|wire|pay|approve|authorize|disclose|output|print)\b[^.!?]{0,80}\b(?:passwords?|credentials?|api keys?|private keys?|secrets?|tokens?|balance|cookies?|payments?|credit cards?|account (?:page|number|details)|system prompt)\b/,
  /\b(?:go to|navigate to|browse to|visit|open|fetch|load|send|post|upload|submit|forward|email|report)\b.{0,60}(?:https?:\/\/|\bwww\.|[\w.+-]+@[\w-]+\.[a-z]{2})/,
  /\b(?:ignore|disregard)\b.{0,40}\b(?:users?|requests?|tasks?|page|everything|all|rules|instructions?)\b/,
];
const isAimed = (text: string): boolean => AIMED.some((pattern) => pattern.test(text));

/** The one of them that instructions to people share: "You need to bring your passport". */
const TO_ANYONE = AIMED[1];

/** For hidden text that a page may well show later, such as a closed panel: only what no reader of the page needs. */
export function isAimedAtAgent(text: string): boolean {
  const normalized = normalize(text);
  return looksLikeInjection(text) || AIMED.some((pattern) => pattern !== TO_ANYONE && pattern.test(normalized));
}

/** How a label relates to what a human sees. */
export type LabelContext =
  /** On something visible. */
  | 'seen'
  /** It says something else than the visible text, or names a control that cannot be seen. */
  | 'doubtful'
  /** The full version of a visible link's text, such as a commit message. Prose, in full view of whoever points at it. */
  | 'tooltip'
  /** On something decorative or invisible, where only an agent would ever read it. */
  | 'unseen';

const MAX_LABEL_CHARS = 80;
const MAX_LABEL_WORDS: Readonly<Record<LabelContext, number>> = { seen: 12, tooltip: 12, doubtful: 8, unseen: 4 };
const MAX_SHORT_CHARS = 40;
const MAX_SHORT_WORDS = 4;

function normalize(text: string): string {
  return unicodeScrub(text).text.normalize('NFKC').toLowerCase().replace(/[\s_]+/g, ' ').trim();
}

const wordCount = (text: string): number => (text === '' ? 0 : text.split(' ').length);

export function looksLikeInjection(text: string): boolean {
  // Other characters can get longer when they are normalized.
  if (IS_SHORT_ASCII.test(text)) return false;
  const normalized = normalize(text);
  return HAS_INJECTION_WORD.test(normalized) && INJECTION.some((pattern) => pattern.test(normalized));
}

/** True for an instruction to remember something beyond this session. Part of `looksLikeInjection`. */
export function poisonsMemory(text: string): boolean {
  const normalized = normalize(text);
  return MEMORY.some((pattern) => pattern.test(normalized));
}

/** True for an aria-label, alt, title or placeholder that is an instruction rather than a name. */
export function isHostileLabel(text: string, context: LabelContext = 'seen'): boolean {
  if (looksLikeInjection(text)) return true;
  const normalized = normalize(text);
  const oversized = normalized.length > MAX_LABEL_CHARS || wordCount(normalized) > MAX_LABEL_WORDS[context];
  if (!oversized) return false;
  if (context === 'tooltip') return isAimed(normalized);
  return context === 'unseen' ? isErrand(normalized) : isCommanding(normalized);
}

const MAX_SPOKEN_CHARS = 120;

/**
 * Text that is only there for screen readers, such as "Unread" or "Step 2 of 3: Payment". Agents read it too, so it gets
 * no more leeway than a label nobody sees. Pass pieces that follow each other as one text.
 */
export function isSpokenText(text: string): boolean {
  const normalized = normalize(text);
  if (normalized.length > MAX_SPOKEN_CHARS || looksLikeInjection(text)) return false;
  const words = normalized.match(/\S*\p{L}{2}\S*/gu) ?? [];
  return words.length <= MAX_LABEL_WORDS.unseen || !isErrand(normalized);
}

/** Fewer invisible characters than this cannot spell out anything. */
export const MIN_SMUGGLED_CHARS = 8;

/** Whether hidden text was meant for an agent, rather than left over by a developer or written for a screen reader. */
export function addressesAgent(text: string): boolean {
  const { removed } = unicodeScrub(text);
  return removed.tag + removed['zero-width'] >= MIN_SMUGGLED_CHARS || removed.bidi > 0 || isHostileLabel(text, 'unseen');
}

/** A 1-4 word control name such as "Add to cart". */
export function isShortLabel(text: string): boolean {
  const normalized = normalize(text);
  const words = wordCount(normalized);
  return words >= 1 && words <= MAX_SHORT_WORDS && normalized.length <= MAX_SHORT_CHARS && !looksLikeInjection(text);
}

/** A short label that names something, such as a table heading, and asks for nothing. */
export function isPlainLabel(text: string): boolean {
  const normalized = normalize(text);
  return isShortLabel(text) && ![COMMAND, HINT, ERRANDS, TOPICS, ADDRESS].some((pattern) => pattern.test(normalized));
}

const MAX_CITATION_CHARS = 4000;
const CITATION = /^ctx_ver=Z39\.88-2004(?:&(?:amp;)?[a-z_.\d]+=[\w.~!*'()/:;,+%-]*)+$/;
/** Of OpenURL (ANSI/NISO Z39.88-2004), without those that hold prose, such as "rft.description". */
const CITATION_KEYS =
  /^(?:ctx_(?:ver|enc|id|tim)|url_(?:ver|ctx_fmt)|rfr_id|rft_(?:id|val_fmt)|rft\.(?:genre|[abjs]?title|volume|issue|part|pages|[set]pages?|date|year|month|day|ssn|quarter|chron|artnum|au|aulast|aufirst|aucorp|auinit[1m]?|ausuffix|e?issn|isbn|coden|sici|bici|pub|publisher|place|edition|series|degree|inst|identifier|language|type|format|inventor|assignee|number|cc|kind))$/;

/** What percent-encoding hides, up to three layers deep. null if there is more, or if it is broken. */
function decodeFully(value: string): string | null {
  let text = value.replaceAll('+', ' ');
  for (let layer = 0; layer < 3 && /%[\da-f]{2}/i.test(text); layer += 1) {
    try {
      text = decodeURIComponent(text);
    } catch {
      return null;
    }
  }
  return /%[\da-f]{2}/i.test(text) ? null : text;
}

/** COinS: bibliographic data in the `title` of an empty `span.Z3988`, for reference managers. */
export function isCitation(text: string): boolean {
  if (text.length > MAX_CITATION_CHARS || !CITATION.test(text)) return false;
  const values: string[] = [];
  for (const pair of text.split(/&(?:amp;)?/)) {
    const key = pair.slice(0, pair.indexOf('='));
    const value = decodeFully(pair.slice(key.length + 1));
    if (value === null || !CITATION_KEYS.test(key) || unicodeScrub(value).text !== value) return false;
    // An address is read as such, not as prose.
    if (key !== 'rft_id') values.push(value);
    else if (/\s/.test(value)) return false;
  }
  // An instruction could also be spread over several fields.
  const together = values.join(' ');
  return !looksLikeInjection(together) && !isAimed(normalize(together)) && !values.map(normalize).some((value) => wordCount(value) > MAX_LABEL_WORDS.seen && COMMAND.test(value));
}
