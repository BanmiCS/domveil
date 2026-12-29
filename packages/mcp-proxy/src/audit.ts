import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export type AuditFields = Readonly<Record<string, unknown>>;
/** Never pass tool arguments, URLs or page text: they may contain secrets. */
export type Audit = (event: string, fields?: AuditFields) => void;

/**
 * Appends one JSON object per line. The proxy and the browser server share the file; each line is a single
 * O_APPEND write. Throws when the log cannot be written.
 */
export function openAuditLog(path: string, session: string): Audit {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const append = (line: string): void => appendFileSync(path, line, { mode: 0o600 });
  append('');
  return (event, fields = {}) => append(`${JSON.stringify({ ts: new Date().toISOString(), session, event, ...fields })}\n`);
}
