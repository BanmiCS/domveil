// Output for the terminal.
import { unicodeScrub } from '@domveil/core';

/** Names come from web pages, servers and config files, so they must not be able to drive the terminal or forge a row. */
export function printable(value: unknown, limit = Number.POSITIVE_INFINITY): string {
  const text = unicodeScrub(String(value ?? 'unknown')).text.replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, ' ').trim() || 'unknown';
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

/** Left-aligned columns. The first row is the heading. */
export function formatTable(rows: readonly (readonly string[])[]): string {
  const widths = rows[0]!.map((_, column) => Math.max(...rows.map((row) => row[column]!.length)));
  return rows.map((row) => row.map((cell, column) => cell.padEnd(widths[column]!)).join('  ').trimEnd()).join('\n');
}
