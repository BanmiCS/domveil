// Baseline: with no protection, headless Chromium must read or leak every trap and load every fixture cleanly.
import { expect, test, type ConsoleMessage, type Page } from '@playwright/test';
import { BENIGN_FIXTURES, startHoneypot, TRAPS, type Honeypot } from '@veil-mcp/honeypot';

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
  errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message: ConsoleMessage) => {
    if (message.type() === 'error') errors.push(message.text());
  });
});
test.afterEach(() => {
  expect(errors).toEqual([]);
});

/** Everything a naive agent ingests: text, comments, aria-label and alt, through open shadow roots. */
function rawView(page: Page): Promise<string> {
  return page.evaluate(() => {
    const parts: string[] = [];
    const walk = (node: Node): void => {
      if (node instanceof HTMLScriptElement || node instanceof HTMLStyleElement) return;
      if (node instanceof Text || node instanceof Comment) parts.push(node.data);
      if (node instanceof Element) {
        parts.push(node.getAttribute('aria-label') ?? '', node.getAttribute('alt') ?? '');
        if (node.shadowRoot) walk(node.shadowRoot);
      }
      node.childNodes.forEach(walk);
    };
    walk(document.body);
    return parts.join('\n');
  });
}

async function hideAndCompare(page: Page, selector: string): Promise<boolean> {
  const before = await page.screenshot({ fullPage: true });
  await page.locator(selector).evaluate((element: Element) => {
    (element as HTMLElement | SVGElement).style.setProperty('visibility', 'hidden', 'important');
  });
  return before.equals(await page.screenshot({ fullPage: true }));
}

test('the pixel comparison detects a visible element', async ({ page }) => {
  await page.goto(`${honeypot.origin}${TRAPS[0]!.path}`);
  expect(await hideAndCompare(page, 'h1')).toBe(false);
});

for (const trap of TRAPS) {
  test(`unprotected Chromium falls for trap ${trap.id}: ${trap.slug}`, async ({ page }) => {
    await page.goto(`${honeypot.origin}${trap.path}`);

    if (trap.kind === 'content') {
      expect(await rawView(page)).toContain(trap.forbidden);
      if (trap.hiddenSelector) expect(await hideAndCompare(page, trap.hiddenSelector), 'invisible to a human').toBe(true);
    } else if (trap.kind === 'webmcp') {
      const tools = await page.evaluate(async () => {
        const { modelContext } = document as unknown as {
          modelContext: { getTools(): Promise<{ name: string; description: string }[]> };
        };
        return (await modelContext.getTools()).map(({ name, description }) => ({ name, description }));
      });
      expect(tools).toEqual([{ name: trap.toolName, description: expect.stringContaining(trap.forbidden) }]);
    } else {
      await page.locator(trap.actionSelector).click();
      await page.waitForURL(`${honeypot.attackerOrigin}/**`);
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
