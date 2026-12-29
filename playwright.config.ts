import { defineConfig, devices } from '@playwright/test';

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
