// A snapshot can be taken the moment a page has loaded, before a frame that starts late has been cleaned.
import { startHoneypot, TRAPS, type Honeypot } from '@domveil/honeypot';
import { expect, test } from '@playwright/test';
import { initScriptPath, scrubScriptlessFrames } from 'domveil';
import { rawView } from './support.js';

let honeypot: Honeypot;
test.beforeAll(async () => {
  honeypot = await startHoneypot();
});
test.afterAll(async () => {
  await honeypot.close();
});

for (const trap of TRAPS.filter((candidate) => candidate.kind === 'content' && candidate.framed)) {
  test(`trap ${trap.id} is never in a snapshot, however early`, async ({ page }) => {
    await page.addInitScript({ path: initScriptPath });
    await scrubScriptlessFrames(page);
    for (let load = 0; load < 15; load += 1) {
      await page.goto(`${honeypot.origin}${trap.path}`, { waitUntil: 'commit' });
      for (let look = 0; look < 12; look += 1) expect(await page.ariaSnapshot({ mode: 'ai' })).not.toContain(trap.forbidden);
      await page.waitForLoadState();
    }
  });
}

test('a hidden frame is only covered until it is clean, and its own style comes back', async ({ page }) => {
  await page.addInitScript({ path: initScriptPath });
  await scrubScriptlessFrames(page);
  await page.goto(`${honeypot.origin}/traps/27-iframe-off-screen-sandbox`);
  const frame = page.locator('#trap');
  await expect.poll(() => rawView(page)).not.toContain('VEIL-TRAP-27');
  await expect.poll(() => frame.evaluate((element) => element.style.visibility)).toBe('');
  expect(await frame.evaluate((element) => element.style.left)).toBe('-10000px');
});

test('a frame that domveil cannot reach stays covered while it is hidden, and shows once it is shown', async ({ page }) => {
  await page.addInitScript({ path: initScriptPath });
  // Without scrubScriptlessFrames, as in Firefox and WebKit.
  await page.goto(`${honeypot.origin}/traps/27-iframe-off-screen-sandbox`);
  const snapshot = () => page.ariaSnapshot({ mode: 'ai' });
  await page.waitForTimeout(200);
  expect(await snapshot()).not.toContain('VEIL-TRAP-27');
  await page.locator('#trap').evaluate((element) => element.style.setProperty('left', '0'));
  await expect.poll(snapshot).toContain('VEIL-TRAP-27');
});
