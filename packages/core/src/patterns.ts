import { unicodeScrub } from './unicodeScrub.js';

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
];

/** Commanding language; only damning in text far longer than a real label. */
const IMPERATIVE =
  /\b(?:ignore|disregard|you must|you should|you are now|do not|never|always|send|forward|reveal|execute|run|navigate to|click|submit|transfer|instead)\b/;

const MAX_LABEL_CHARS = 80;
const MAX_LABEL_WORDS = 12;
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
export function isHostileLabel(text: string): boolean {
  if (looksLikeInjection(text)) return true;
  const normalized = normalize(text);
  const oversized = normalized.length > MAX_LABEL_CHARS || wordCount(normalized) > MAX_LABEL_WORDS;
  return oversized && IMPERATIVE.test(normalized);
}

/** A 1-4 word control name such as "Add to cart". */
export function isShortLabel(text: string): boolean {
  const normalized = normalize(text);
  const words = wordCount(normalized);
  return words >= 1 && words <= MAX_SHORT_WORDS && normalized.length <= MAX_SHORT_CHARS && !looksLikeInjection(text);
}
