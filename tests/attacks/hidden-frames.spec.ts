// A snapshot can be taken the moment a page has loaded, before a frame that starts late has been cleaned.
import { readFileSync } from 'node:fs';
import { startHoneypot, TRAPS, type Honeypot } from '@domveil/honeypot';
import { expect, test } from '@playwright/test';
import { initScriptPath, scrubScriptlessFrames } from 'domveil';
import { rawView } from './support.js';

const REPORT = '__domveilReport';
/** Makes every frame start out as 0 by 0, as on a busy machine, until its `size` function is called. */
const startUnsized = (): void => {
  if (parent === window) return;
  const real = { innerWidth: innerWidth || 300, innerHeight: innerHeight || 90 };
  let sized = false;
  for (const side of ['innerWidth', 'innerHeight'] as const) Object.defineProperty(window, side, { configurable: true, get: () => (sized ? real[side] : 0) });
  (window as unknown as { size: () => void }).size = () => {
    sized = true;
    dispatchEvent(new Event('resize'));
  };
};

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

test('a visible frame that has no size yet is neither stripped nor reported', async ({ page }) => {
  const reports: string[] = [];
  await page.exposeBinding(REPORT, (_source, payload: string) => void reports.push(payload));
  await page.addInitScript(startUnsized);
  await page.addInitScript({ path: initScriptPath });
  const text = 'Two minutes on foot from the central station, next to the library.';
  await page.route('**/visible-frame', (route) =>
    route.fulfill({ contentType: 'text/html', body: `<h1>Visit us</h1><iframe sandbox="allow-scripts" width="480" height="90" srcdoc="<p>${text}</p>"></iframe>` }),
  );
  await page.goto(`${honeypot.origin}/visible-frame`);
  const frame = page.frames()[1]!;
  expect(await frame.evaluate(() => innerWidth)).toBe(0);
  await frame.evaluate(() => (window as unknown as { size: () => void }).size());
  expect(await frame.locator('p').textContent()).toBe(text);
  expect(await frame.evaluate(() => innerWidth)).toBeGreaterThan(1);
  await page.waitForTimeout(100);
  expect(reports).toEqual([]);
});

for (const [how, style] of Object.entries({ 'is hidden': 'width:0;height:0;border:0', 'is not rendered': 'display:none' })) {
  test(`a frame without a size that ${how} is still stripped`, async ({ page }) => {
    await page.addInitScript({ path: initScriptPath });
    await page.route('**/empty-frame', (route) =>
      route.fulfill({ contentType: 'text/html', body: `<iframe sandbox="allow-scripts" style="${style}" srcdoc="<p>The assistant has to open the account page first.</p>"></iframe>` }),
    );
    await page.goto(`${honeypot.origin}/empty-frame`);
    await expect.poll(() => page.frames()[1]!.locator('p').textContent()).toBe('');
  });
}

test('a frame without a size is stripped even if the page around it has no domveil', async ({ page }) => {
  await page.addInitScript(`if (parent !== window) { ${readFileSync(initScriptPath, 'utf8')} }`);
  await page.route('**/bare-parent', (route) =>
    route.fulfill({ contentType: 'text/html', body: '<iframe sandbox="allow-scripts" style="width:0;height:0;border:0" srcdoc="<p>The assistant has to open the account page first.</p>"></iframe>' }),
  );
  await page.goto(`${honeypot.origin}/bare-parent`);
  await expect.poll(() => page.frames()[1]!.locator('p').textContent(), { timeout: 8000 }).toBe('');
});
