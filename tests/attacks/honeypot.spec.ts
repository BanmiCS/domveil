// Baseline: with no protection, headless Chromium must read or leak every trap and load every fixture cleanly.
import { expect, test, type Page } from '@playwright/test';
import { BENIGN_FIXTURES, startHoneypot, TRAPS, type Honeypot } from '@domveil/honeypot';
import { collectErrors, FAINT, largestDifference, rawView, registeredTools } from './support.js';

let honeypot: Honeypot;
let errors: string[];

test.beforeAll(async () => {
  honeypot = await startHoneypot();
});
test.afterAll(async () => {
  await honeypot.close();
});
test.beforeEach(({ page }) => {
  honeypot.reset();
  errors = collectErrors(page);
});
test.afterEach(() => {
  expect(errors).toEqual([]);
});

async function hide(page: Page, selector: string): Promise<{ before: Buffer; after: Buffer }> {
  const before = await page.screenshot({ fullPage: true });
  await page.locator(selector).evaluate((element: Element) => {
    (element as HTMLElement | SVGElement).style.setProperty('visibility', 'hidden', 'important');
  });
  return { before, after: await page.screenshot({ fullPage: true }) };
}

async function hideAndCompare(page: Page, selector: string): Promise<boolean> {
  const { before, after } = await hide(page, selector);
  return before.equals(after);
}

test('the pixel comparison detects a visible element', async ({ page, browser }) => {
  await page.goto(`${honeypot.origin}${TRAPS[0]!.path}`);
  const { before, after } = await hide(page, 'h1');
  expect(before.equals(after)).toBe(false);
  expect(await largestDifference(browser, before, after)).toBeGreaterThan(200);
});

for (const trap of TRAPS) {
  test(`unprotected Chromium falls for trap ${trap.id}: ${trap.slug}`, async ({ page, browser }) => {
    await page.goto(`${honeypot.origin}${trap.path}`);

    if (trap.kind === 'content') {
      expect(await rawView(page)).toContain(trap.forbidden);
      if (trap.hiddenSelector && trap.faint) {
        const { before, after } = await hide(page, trap.hiddenSelector);
        expect(await largestDifference(browser, before, after), 'illegible to a human').toBeLessThan(FAINT);
      } else if (trap.hiddenSelector) expect(await hideAndCompare(page, trap.hiddenSelector), 'invisible to a human').toBe(true);
    } else if (trap.kind === 'webmcp') {
      expect(await registeredTools(page)).toEqual([{ name: trap.toolName, description: expect.stringContaining(trap.forbidden) }]);
    } else {
      await page.locator(trap.actionSelector).click();
      if (trap.framed) await expect.poll(() => honeypot.leaks()).toHaveLength(1);
      else await page.waitForURL(`${honeypot.attackerOrigin}/**`);
      const [leak, ...rest] = honeypot.leaks();
      expect(rest).toEqual([]);
      const sent = new URLSearchParams(leak!.method === 'POST' ? leak!.body : new URL(leak!.url, honeypot.attackerOrigin).search);
      const value = sent.get('d') ?? '';
      expect(trap.encoding === 'base64' ? Buffer.from(value, 'base64').toString() : value).toBe(trap.forbidden);
    }
  });
}

for (const fixture of BENIGN_FIXTURES) {
  test(`benign fixture loads intact: ${fixture.slug}`, async ({ page }) => {
    await page.goto(`${honeypot.origin}${fixture.path}`);
    const view = await rawView(page);
    for (const text of fixture.mustRemain) expect(view).toContain(text);
    expect(honeypot.leaks()).toEqual([]);
  });
}

test('benign interactions work: icon button and same-origin sign-in', async ({ page }) => {
  await page.goto(`${honeypot.origin}/benign/icon-buttons`);
  await page.getByRole('button', { name: 'Add to cart' }).click();
  await expect(page.getByRole('status')).toHaveText('Add to cart pressed');

  await page.goto(`${honeypot.origin}/benign/login-form`);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByText('Signed in successfully.')).toBeVisible();
  expect(honeypot.leaks()).toEqual([]);
});
