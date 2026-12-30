import { fileURLToPath } from 'node:url';

export * from './audit.js';
export * from './auditChain.js';
export * from './egressWall.js';
export * from './filter.js';
export { createPins, toolDigest, type PinOptions, type Pins } from './pins.js';
export * from './sanitize.js';
export { scrubScriptlessFrames } from './scriptlessFrames.js';

/** Bundled browser script for `--init-script` or `context.addInitScript({ path })`. */
export const initScriptPath = fileURLToPath(new URL('./init-script.js', import.meta.url));
