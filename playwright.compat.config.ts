import base from './playwright.config.js';

/** `pnpm test:compat`: applications the size of real ones, with and without protection. */
export default { ...base, testDir: './tests/compat', outputDir: './test-results/compat', use: { ...base.use, actionTimeout: 10_000 } };
