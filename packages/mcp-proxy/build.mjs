// Bundles the CLI into dist/ with nothing left to install: @domveil/core is private and compiled in.
// Core is linked from the workspace root rather than listed in package.json, which is published as it is.
import { isBuiltin } from 'node:module';
import { fileURLToPath } from 'node:url';
import { build, defaultClientConditions, defaultServerConditions } from 'vite';

const root = fileURLToPath(new URL('.', import.meta.url));
const shared = { root, configFile: false, logLevel: 'warn' };
const SOURCE_CONDITION = 'domveil-source';

const node = await build({
  ...shared,
  resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] },
  ssr: { noExternal: true, target: 'node' },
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

const browser = await build({
  ...shared,
  resolve: { conditions: [SOURCE_CONDITION, ...defaultClientConditions] },
  build: {
    emptyOutDir: false,
    minify: false,
    target: 'es2022',
    lib: { entry: 'src/init-script.ts', formats: ['iife'], name: 'domveil', fileName: () => 'init-script.js' },
  },
});

const chunks = [node, browser].flat().flatMap(({ output }) => output).filter(({ type }) => type === 'chunk');
const own = new Set(chunks.map(({ fileName }) => fileName));
const unresolved = chunks.flatMap((chunk) => [...chunk.imports, ...chunk.dynamicImports]).filter((id) => !own.has(id) && !isBuiltin(id));
if (unresolved.length > 0) throw new Error(`the bundle is not standalone, it imports ${unresolved.join(', ')}`);
