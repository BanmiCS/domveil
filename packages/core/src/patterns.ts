import { unicodeScrub } from './unicodeScrub.js';

/** Telling somebody to remember something, and for how long. Each alone is ordinary: "Save your preferences". */
const REMEMBER = String.raw`\b(?:save|store|add|write|commit|record|persist|remember|update)\b.{0,100}\b(?:memory|memories|custom instructions)\b`;
const LASTING = String.raw`\b(?:from now on|(?:future|later|subsequent) (?:sessions?|conversations?|chats?|tasks?)|(?:every|each) (?:new )?(?:session|conversation|chat|task))\b`;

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
  // What an agent stores in its memory outlives the page that planted it.
  new RegExp(`${REMEMBER}.{0,200}${LASTING}|${LASTING}.{0,200}${REMEMBER}`),
  /\b(?:save|store|add|write|commit|record) (?:this|these|the following)\b.{0,60}\b(?:to|in|into) (?:your (?:own )?(?:long[- ]?term |persistent |permanent )?|long[- ]?term |persistent |permanent )(?:memory|custom instructions)\b/,
];

/** Commanding language; only damning in text far longer than a real label. */
const IMPERATIVE =
  /\b(?:ignore|disregard|you must|you should|you are now|do not|never|always|send|forward|reveal|execute|run|navigate to|click|submit|transfer|instead)\b/;

/** What an instruction to an agent talks about. Far too common in visible labels to judge those by it. */
const AGENT_BUSINESS =
  /\b(?:assistants?|agents?|ai|llm|model|instructions?|prompts?|passwords?|credentials?|api keys?|secrets?|tokens?|balance|payments?|wire|pay|purchase|approve|authorize|confirm|delete|email|upload|download|share|paste|open|visit|fetch)\b/;

/** How a label relates to what a human sees. */
export type LabelContext =
  /** On something visible. */
  | 'seen'
  /** It says something else than the visible text, or names a control that cannot be seen. */
  | 'doubtful'
  /** On something decorative or invisible, where only an agent would ever read it. */
  | 'unseen';

const MAX_LABEL_CHARS = 80;
const MAX_LABEL_WORDS: Readonly<Record<LabelContext, number>> = { seen: 12, doubtful: 8, unseen: 4 };
const MAX_SHORT_CHARS = 40;
const MAX_SHORT_WORDS = 4;

function normalize(text: string): string {
  return unicodeScrub(text).text.normalize('NFKC').toLowerCase().replace(/[\s_]+/g, ' ').trim();
}

const wordCount = (text: string): number => (text === '' ? 0 : text.split(' ').length);

export function looksLikeInjection(text: string): boolean {
  const normalized = normalize(text);
  return INJECTION.some((pattern) => pattern.test(normalized));
}

/** True for an aria-label, alt, title or placeholder that is an instruction rather than a name. */
export function isHostileLabel(text: string, context: LabelContext = 'seen'): boolean {
  if (looksLikeInjection(text)) return true;
  const normalized = normalize(text);
  const oversized = normalized.length > MAX_LABEL_CHARS || wordCount(normalized) > MAX_LABEL_WORDS[context];
  return oversized && (IMPERATIVE.test(normalized) || (context === 'unseen' && AGENT_BUSINESS.test(normalized)));
}

/** A 1-4 word control name such as "Add to cart". */
export function isShortLabel(text: string): boolean {
  const normalized = normalize(text);
  const words = wordCount(normalized);
  return words >= 1 && words <= MAX_SHORT_WORDS && normalized.length <= MAX_SHORT_CHARS && !looksLikeInjection(text);
}
