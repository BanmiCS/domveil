import { fileURLToPath } from 'node:url';

export * from './egressWall.js';

/** Bundled browser script for `--init-script` or `context.addInitScript({ path })`. */
export const initScriptPath = fileURLToPath(new URL('./init-script.js', import.meta.url));
