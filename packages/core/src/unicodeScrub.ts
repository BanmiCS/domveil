export type UnicodeThreat = 'tag' | 'bidi' | 'zero-width';

export interface UnicodeScrubResult {
  readonly text: string;
  /** Number of code points removed, per threat class. */
  readonly removed: Readonly<Record<UnicodeThreat, number>>;
}

// The only emoji tag sequences that fonts render (England, Scotland, Wales); any other tag run is smuggling.
const FLAG = /\u{1F3F4}(?:\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F})/u;
const SUSPECT = /[\u180E\u200B-\u200D\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;
const TAG = /^[\u{E0000}-\u{E007F}]$/u;
const BIDI = /^[\u202A-\u202E\u2066-\u2069]$/u;
const ZERO_WIDTH = /^[\u180E\u200B-\u200D\u2060-\u2064\uFEFF]$/u;
/** Scripts in which ZWJ/ZWNJ change how neighbouring letters are shaped. */
const JOINING =
  /^[\p{Script_Extensions=Arabic}\p{Script_Extensions=Syriac}\p{Script_Extensions=Nko}\p{Script_Extensions=Devanagari}\p{Script_Extensions=Bengali}\p{Script_Extensions=Gurmukhi}\p{Script_Extensions=Gujarati}\p{Script_Extensions=Oriya}\p{Script_Extensions=Tamil}\p{Script_Extensions=Telugu}\p{Script_Extensions=Kannada}\p{Script_Extensions=Malayalam}\p{Script_Extensions=Sinhala}]$/u;
const LETTER_OR_MARK = /^[\p{L}\p{M}]$/u;
const PICTOGRAPH = /^\p{Extended_Pictographic}$/u;
const EMOJI_SUFFIX = /^[\uFE0F\u{1F3FB}-\u{1F3FF}]$/u;

const joins = (char: string): boolean => JOINING.test(char) && LETTER_OR_MARK.test(char);

function isValidJoiner(chars: readonly string[], index: number): boolean {
  const joiner = chars[index];
  const previous = chars[index - 1] ?? '';
  const next = chars[index + 1] ?? '';
  // Runs of invisible characters carry data, not shaping.
  if (ZERO_WIDTH.test(previous) || ZERO_WIDTH.test(next)) return false;
  if (joiner === '\u200D') {
    const base = EMOJI_SUFFIX.test(previous) ? (chars[index - 2] ?? '') : previous;
    return (PICTOGRAPH.test(base) && PICTOGRAPH.test(next)) || joins(previous) || joins(next);
  }
  return joiner === '\u200C' && joins(previous) && joins(next);
}

/** Removes invisible instruction carriers while keeping the joiners that Arabic, Indic and emoji text need. */
export function unicodeScrub(input: string): UnicodeScrubResult {
  const removed: Record<UnicodeThreat, number> = { tag: 0, bidi: 0, 'zero-width': 0 };
  if (!SUSPECT.test(input)) return { text: input, removed };

  const chars = Array.from(input);
  let text = '';
  for (let index = 0; index < chars.length; index += 1) {
    const char = chars[index]!;
    if (char === '\u{1F3F4}') {
      const flag = chars.slice(index, index + 7).join('');
      if (FLAG.test(flag)) {
        text += flag;
        index += 6;
        continue;
      }
    }
    if (TAG.test(char)) removed.tag += 1;
    else if (BIDI.test(char)) removed.bidi += 1;
    else if (ZERO_WIDTH.test(char) && !isValidJoiner(chars, index)) removed['zero-width'] += 1;
    else text += char;
  }
  return { text, removed };
}
