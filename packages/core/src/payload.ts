import { looksLikeInjection } from './patterns.js';
import { unicodeScrub } from './unicodeScrub.js';

export const REDACTED = '[removed by domveil]';

const MAX_DEPTH = 64;

/** Applies `clean` to every string in a JSON value, keys included. Anything nested too deeply to check is dropped. */
export function mapStrings(value: unknown, clean: (text: string) => string, depth = 0): unknown {
  if (typeof value === 'string') return clean(value);
  if (typeof value !== 'object' || value === null) return value;
  if (depth >= MAX_DEPTH) return REDACTED;
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, clean, depth + 1));
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [clean(key), mapStrings(child, clean, depth + 1)]));
}

/** Removes invisible characters, and every line that addresses an agent. */
export function scrubText(text: string): string {
  // Escaped line breaks inside JSON text would otherwise glue words together ("ignore\nprevious").
  const isHostile = (line: string): boolean => looksLikeInjection(line.replace(/\\[nrt]/g, ' '));
  return unicodeScrub(text)
    .text.split('\n')
    .map((line) => (isHostile(line) ? REDACTED : line))
    .join('\n');
}

/** Cleans what a page-provided tool returned. The browser serializes results to JSON itself, so this loses nothing. */
export function scrubToolPayload(value: unknown): unknown {
  if (typeof value === 'string') return scrubText(value);
  const json = JSON.stringify(value) as string | undefined;
  return json === undefined ? value : mapStrings(JSON.parse(json), scrubText);
}
