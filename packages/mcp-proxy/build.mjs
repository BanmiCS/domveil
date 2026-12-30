// Bundles the CLI into dist/ with nothing left to install: @domveil/core is private and compiled in.
// Core is linked from the workspace root rather than listed in package.json, which is published as it is.
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire, isBuiltin } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, defaultClientConditions, defaultServerConditions } from 'vite';

const root = fileURLToPath(new URL('.', import.meta.url));
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const shared = { root, configFile: false, logLevel: 'warn', define: { __DOMVEIL_VERSION__: JSON.stringify(version) } };
const SOURCE_CONDITION = 'domveil-source';

/** ws tries these native addons and does without them. A bundle cannot look for packages, so they fail right away. */
const withoutAddons = {
  name: 'without-native-addons',
  resolveId: (id) => (id === 'bufferutil' || id === 'utf-8-validate' ? `\0${id}.cjs` : undefined),
  load: (id) => (/^\0(?:bufferutil|utf-8-validate)\.cjs$/.test(id) ? 'module.exports = {}; throw new Error("not bundled");' : undefined),
};

const node = await build({
  ...shared,
  plugins: [withoutAddons],
  resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] },
  ssr: { noExternal: true, target: 'node', resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] } },
  build: {
    ssr: true,
    target: 'node20',
    minify: false,
    emptyOutDir: true,
    rolldownOptions: {
      // init-page and init-script are loaded by path from inside @playwright/mcp.
      input: { cli: 'src/cli.ts', index: 'src/index.ts', 'init-page': 'src/init-page.ts' },
      output: { format: 'es', entryFileNames: '[name].js', chunkFileNames: 'shared-[hash].js' },
    },
  },
});

// A file of its own: `domveil protect` copies it to where no package manager cleans up.
const hook = await build({
  ...shared,
  resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] },
  ssr: { noExternal: true, target: 'node', resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] } },
  build: {
    ssr: true,
    target: 'node20',
    minify: false,
    emptyOutDir: false,
    rolldownOptions: {
      input: { 'domveil-hook': 'src/domveil-hook.ts' },
      // Named so that it is a module in any directory, whatever a package.json further up says.
      output: { format: 'es', entryFileNames: '[name].mjs' },
    },
  },
});
if (hook.output.length !== 1) throw new Error('the hook must be a single file');

const forBrowser = (name) =>
  build({
    ...shared,
    resolve: { conditions: [SOURCE_CONDITION, ...defaultClientConditions] },
    build: {
      emptyOutDir: false,
      minify: false,
      target: 'es2022',
      lib: { entry: `src/${name}.ts`, formats: ['iife'], name: 'domveil', fileName: () => `${name}.js` },
    },
  });
const browser = await Promise.all(['init-script', 'frame-script'].map(forBrowser));

const chunks = [node, hook, browser].flat(2).flatMap(({ output }) => output).filter(({ type }) => type === 'chunk');
const own = new Set(chunks.map(({ fileName }) => fileName));
const unresolved = chunks.flatMap((chunk) => [...chunk.imports, ...chunk.dynamicImports]).filter((id) => !own.has(id) && !isBuiltin(id));
if (unresolved.length > 0) throw new Error(`the bundle is not standalone, it imports ${unresolved.join(', ')}`);

// ws is compiled in, and its license asks to be passed on.
const require = createRequire(import.meta.url);
const wsLicense = readFileSync(join(dirname(require.resolve('ws/package.json')), 'LICENSE'), 'utf8');
writeFileSync(join(root, 'dist/THIRD_PARTY_LICENSES.txt'), `This package contains ws (https://github.com/websockets/ws):\n\n${wsLicense}`);
