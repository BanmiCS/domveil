import { credentialFileIn, looksLikeInjection, unicodeScrub, type ToolSchema, type ToolThreat } from '@domveil/core';
import { sanitizeToolText } from './sanitize.js';

export interface ScrubbedTool<T> {
  /** Null when the threat is in a part the server matches on, such as a name or an enum value. */
  readonly tool: T | null;
  readonly unicode: number;
  readonly redacted: number;
  readonly reasons: readonly ToolThreat['reason'][];
}

/** Schema keywords whose text only a reader looks at, so it can change without breaking a call. */
const PROSE = new Set(['description', 'title', '$comment']);
/** Keywords whose keys are names chosen by the server, where "description" may be a parameter. */
const NAME_MAPS = new Set(['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas']);
const MAX_DEPTH = 32;

/** Cleans a tool that belongs to the server itself. Unlike a page-provided tool it is kept whenever it still works. */
export function scrubTool<T extends ToolSchema>(tool: T): ScrubbedTool<T> {
  let unicode = 0;
  let redacted = 0;
  const reasons = new Set<ToolThreat['reason']>();

  const requireClean = (text: string): string => {
    const { removed } = unicodeScrub(text);
    if (removed.tag + removed.bidi + removed['zero-width'] > 0) reasons.add('hidden-unicode');
    if (looksLikeInjection(text)) reasons.add('injection');
    if (credentialFileIn(text) !== null) reasons.add('credential-file');
    return text;
  };

  const walk = (value: unknown, prose: boolean, names: boolean, depth: number): unknown => {
    if (typeof value === 'string') {
      if (!prose) return requireClean(value);
      const sanitized = sanitizeToolText(value);
      unicode += sanitized.unicode;
      redacted += sanitized.redacted;
      return sanitized.text;
    }
    if (typeof value !== 'object' || value === null) return value;
    if (depth >= MAX_DEPTH) {
      reasons.add('too-deep');
      return value;
    }
    if (Array.isArray(value)) return value.map((item) => walk(item, false, false, depth + 1));
    return Object.fromEntries(
      Object.entries(value).map(([key, child]) => [requireClean(key), walk(child, !names && PROSE.has(key), !names && NAME_MAPS.has(key), depth + 1)]),
    );
  };

  const scrubbed = walk(tool, false, false, 0) as T;
  return { tool: reasons.size > 0 ? null : scrubbed, unicode, redacted, reasons: [...reasons] };
}
