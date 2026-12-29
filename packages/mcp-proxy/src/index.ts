import { fileURLToPath } from 'node:url';

export * from './audit.js';
export * from './egressWall.js';
export * from './filter.js';
export * from './sanitize.js';

/** Bundled browser script for `--init-script` or `context.addInitScript({ path })`. */
export const initScriptPath = fileURLToPath(new URL('./init-script.js', import.meta.url));
