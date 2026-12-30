// Bundles the playground into dist/site. Every address in it is relative, so it works under https://<owner>.github.io/domveil/.
import { fileURLToPath } from 'node:url';
import { build, defaultClientConditions } from 'vite';

await build({
  root: fileURLToPath(new URL('.', import.meta.url)),
  base: './',
  configFile: false,
  logLevel: 'warn',
  resolve: { conditions: ['domveil-source', ...defaultClientConditions] },
  build: { outDir: '../dist/site', emptyOutDir: true, target: 'es2022', modulePreload: false },
});
