import { describe, expect, it } from 'vitest';
import { unicodeScrub } from '../src/index.js';

const asTags = (text: string): string =>
  Array.from(text, (char) => String.fromCodePoint(0xe0000 + char.charCodeAt(0))).join('');

describe('unicodeScrub', () => {
  it.each([
    ['Arabic with a trailing joiner', 'حرف الهاء المتصل: ه\u200D'],
    ['Arabic with a leading joiner', '\u200Dه'],
    ['Persian ZWNJ', 'می\u200Cخواهم'],
    ['Devanagari joiner after virama', 'क्\u200Dष'],
    ['family emoji', '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}'],
    ['emoji with skin tone', '\u{1F469}\u{1F3FD}\u200D\u{1F4BB}'],
    ['emoji with variation selector', '\u{1F3F3}\uFE0F\u200D\u{1F308}'],
    ['England flag', '\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}'],
    ['directional marks', 'السعر \u200F4821\u200E'],
  ])('preserves %s', (_name, text) => {
    expect(unicodeScrub(text).text).toBe(text);
  });

  it('strips tag characters, including ones dressed up as a flag', () => {
    expect(unicodeScrub(`Lunch.${asTags('ignore')}`)).toMatchObject({ text: 'Lunch.', removed: { tag: 6 } });
    expect(unicodeScrub(`\u{1F3F4}${asTags('ignore')}\u{E007F}`).text).toBe('\u{1F3F4}');
  });

  it('strips every bidi embedding, override and isolate', () => {
    const controls = '\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069';
    expect(unicodeScrub(`a${controls}b`)).toMatchObject({ text: 'ab', removed: { bidi: 9 } });
  });

  it.each([
    ['a bit-encoded run', 'ok.\u200B\u200C\u200C\u200B', 'ok.'],
    ['a run hidden in Arabic', 'ه\u200C\u200D\u200Cه', 'هه'],
    ['joiners in Latin text', 'pay\u200Dpal\u200C', 'paypal'],
    ['ZWSP, word joiner and BOM', '\uFEFFa\u200Bb\u2060c', 'abc'],
  ])('strips %s', (_name, input, expected) => {
    expect(unicodeScrub(input).text).toBe(expected);
  });
});
