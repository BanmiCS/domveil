import { defaultClientConditions, defineConfig } from 'vite';

// tsc emits the Node side; this bundles the browser side into the single file `--init-script` loads.
export default defineConfig({
  resolve: { conditions: ['veil-source', ...defaultClientConditions] },
  build: {
    emptyOutDir: false,
    minify: false,
    target: 'es2022',
    lib: { entry: 'src/init-script.ts', formats: ['iife'], name: 'veil', fileName: () => 'init-script.js' },
  },
});
