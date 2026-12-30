/** Filled in by build.mjs, because parts of the bundle are used far away from package.json. */
declare const __DOMVEIL_VERSION__: string | undefined;

export const VERSION: string = typeof __DOMVEIL_VERSION__ === 'string' ? __DOMVEIL_VERSION__ : '0.0.0-source';
