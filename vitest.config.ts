import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultClientConditions, defaultServerConditions } from 'vite';
import { defineConfig } from 'vitest/config';

// Resolve workspace packages to TypeScript source so unit tests never run against a stale dist/.
const SOURCE_CONDITION = 'domveil-source';

export default defineConfig({
  resolve: { conditions: [SOURCE_CONDITION, ...defaultClientConditions] },
  ssr: { resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] } },
  test: {
    environment: 'node',
    // Nothing under test may touch the user's own record.
    env: { DOMVEIL_TAINT_FILE: join(tmpdir(), `domveil-test-${process.pid}`, 'taint-state.json') },
    include: ['packages/*/test/**/*.test.ts', 'tests/unit/**/*.test.ts'],
  },
});
