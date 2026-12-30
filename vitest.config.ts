import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultClientConditions, defaultServerConditions } from 'vite';
import { defineConfig } from 'vitest/config';

// Where Playwright keeps its browsers, which it would look for in the home directory of the tests.
const CACHE = { darwin: join(homedir(), 'Library/Caches'), win32: join(homedir(), 'AppData/Local') }[process.platform as string] ?? (process.env['XDG_CACHE_HOME'] || join(homedir(), '.cache'));
const BROWSERS = process.env['PLAYWRIGHT_BROWSERS_PATH'] || join(CACHE, 'ms-playwright');

// Resolve workspace packages to TypeScript source so unit tests never run against a stale dist/.
const SOURCE_CONDITION = 'domveil-source';

export default defineConfig({
  resolve: { conditions: [SOURCE_CONDITION, ...defaultClientConditions] },
  ssr: { resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] } },
  test: {
    environment: 'node',
    // Nothing under test may touch the user's own files, so "~" is somewhere else.
    env: { HOME: join(tmpdir(), `domveil-test-${process.pid}`), DOMVEIL_TAINT_FILE: join(tmpdir(), `domveil-test-${process.pid}`, 'taint-state.json'), PLAYWRIGHT_BROWSERS_PATH: BROWSERS },
    include: ['packages/*/test/**/*.test.ts', 'tests/unit/**/*.test.ts'],
  },
});
