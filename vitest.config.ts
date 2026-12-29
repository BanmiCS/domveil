import { defaultClientConditions, defaultServerConditions } from 'vite';
import { defineConfig } from 'vitest/config';

// Resolve workspace packages to TypeScript source so unit tests never run against a stale dist/.
const SOURCE_CONDITION = 'domveil-source';

export default defineConfig({
  resolve: { conditions: [SOURCE_CONDITION, ...defaultClientConditions] },
  ssr: { resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] } },
  test: {
    environment: 'node',
    include: ['packages/*/test/**/*.test.ts', 'tests/unit/**/*.test.ts'],
  },
});
