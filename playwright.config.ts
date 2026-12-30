import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defineConfig, devices } from '@playwright/test';

// Inherited by the workers and everything they start, so that no test touches the user's own record.
process.env['DOMVEIL_TAINT_FILE'] ??= join(tmpdir(), `domveil-test-${process.pid}`, 'taint-state.json');
process.env['DOMVEIL_TRUST_FILE'] ??= join(tmpdir(), `domveil-test-${process.pid}`, 'trusted-origins.json');
process.env['DOMVEIL_POLICY_FILE'] ??= join(tmpdir(), `domveil-test-${process.pid}`, 'policy.json');

export default defineConfig({
  testDir: './tests/attacks',
  testMatch: '**/*.spec.ts',
  outputDir: './test-results',
  fullyParallel: true,
  forbidOnly: true,
  // Traps are deterministic: a flaky pass is a failure, so never retry.
  retries: 0,
  reporter: 'list',
  use: { headless: true, trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
