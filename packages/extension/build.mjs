// Bundles the unpacked extension into dist/unpacked and zips it to <repo>/dist/domveil-extension.zip.
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, renameSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, defaultClientConditions } from 'vite';

const root = fileURLToPath(new URL('.', import.meta.url));
const unpacked = join(root, 'dist/unpacked');
const release = join(root, '../../dist');

// One build per entry: a content script cannot import chunks, so each output is self-contained.
for (const [index, entry] of ['content', 'background', 'popup'].entries()) {
  await build({
    root,
    configFile: false,
    logLevel: 'warn',
    resolve: { conditions: ['domveil-source', ...defaultClientConditions] },
    build: {
      outDir: unpacked,
      emptyOutDir: index === 0,
      minify: false,
      target: 'es2022',
      modulePreload: false,
      rolldownOptions: {
        input: join(root, `src/${entry}.ts`),
        output: { format: entry === 'content' ? 'iife' : 'es', entryFileNames: `${entry}.js` },
      },
    },
  });
}
cpSync(join(root, 'static'), unpacked, { recursive: true });

// zip appends to an existing archive, so write a fresh one and move it over the old.
mkdirSync(release, { recursive: true });
const scratch = mkdtempSync(join(release, '.zip-'));
execFileSync('zip', ['-qrX', join(scratch, 'domveil-extension.zip'), '.'], { cwd: unpacked });
renameSync(join(scratch, 'domveil-extension.zip'), join(release, 'domveil-extension.zip'));
rmdirSync(scratch);
