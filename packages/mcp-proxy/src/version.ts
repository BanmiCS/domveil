import { readFileSync } from 'node:fs';

/** Filled in by build.mjs. */
declare const __DOMVEIL_VERSION__: string | undefined;

/** What package.json says, next to the directory that the bundle and the sources are in. */
function readVersion(): string {
  try {
    const { name, version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { name?: unknown; version?: unknown };
    if (name === 'domveil' && typeof version === 'string') return version;
  } catch {
    // The hook runs from a copy in ~/.domveil, which has no package.json next to it. The build knows as well.
  }
  return typeof __DOMVEIL_VERSION__ === 'string' ? __DOMVEIL_VERSION__ : 'unknown';
}

export const VERSION: string = readVersion();
