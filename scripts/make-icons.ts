// Draws the extension icons: a red box around redacted text. Run with `pnpm icons` after changing the shape.
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from '@playwright/test';

const target = fileURLToPath(new URL('../packages/extension/static/icons', import.meta.url));
/** All multiples of the 16-unit grid below, so every edge lands on a whole pixel. */
const SIZES = [16, 32, 48, 128];
const ICON = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="100%" height="100%" style="display:block">
  <rect width="16" height="16" rx="3" fill="#08090A"/>
  <path fill="#EF4444" d="M2 2h4v1H3v3H2zM10 2h4v4h-1V3h-3zM2 10h1v3h3v1H2zM13 10h1v4h-4v-1h3zM4 7h8v2H4z"/>
</svg>`;

mkdirSync(target, { recursive: true });
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.setContent(`<!doctype html><style>body { margin: 0; height: 100vh; }</style>${ICON}`);
  for (const size of SIZES) {
    await page.setViewportSize({ width: size, height: size });
    await page.screenshot({ path: join(target, `${size}.png`), omitBackground: true });
  }
} finally {
  await browser.close();
}
