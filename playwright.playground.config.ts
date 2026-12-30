import base from './playwright.config.js';

/** `pnpm test:playground`: the public playground, built and served under the path it has on GitHub Pages. */
export default { ...base, testDir: './tests/playground', outputDir: './test-results/playground', use: { ...base.use, actionTimeout: 10_000 } };
