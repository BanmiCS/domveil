import { fileURLToPath } from 'node:url';

/** Bundled browser script for `--init-script` or `context.addInitScript({ path })`. */
export const initScriptPath = fileURLToPath(new URL('./init-script.js', import.meta.url));
