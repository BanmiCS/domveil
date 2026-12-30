import type { BrowserContext, Page } from 'playwright-core';
import { createRegistry } from './protection.js';
import type { PuppeteerBrowser, PuppeteerPage } from './puppeteerGuard.js';
import type { Protection, ProtectPageOptions } from './sdkTypes.js';

/** A page of Playwright. Only what tells it apart, so that its types do not have to be installed. */
export interface PlaywrightPageLike {
  context(): unknown;
  addInitScript: (...args: never[]) => unknown;
}

/** A page of Puppeteer. */
export interface PuppeteerPageLike {
  browser(): unknown;
  createCDPSession(): unknown;
  evaluateOnNewDocument: (...args: never[]) => unknown;
}

const protectContext = createRegistry<BrowserContext>('browser context');
const protectBrowser = createRegistry<PuppeteerBrowser>('browser');

const has = (value: unknown, ...methods: readonly string[]): boolean =>
  typeof value === 'object' && value !== null && methods.every((method) => typeof (value as Record<string, unknown>)[method] === 'function');

/**
 * Strips hidden instructions from everything the page loads and stops requests that would carry data of a signed-in
 * session, credentials or canaries somewhere else. Needs Chromium. Resolves once all of it is in place.
 *
 * With Playwright this covers the page's whole browser context, popups included. With Puppeteer it covers the whole
 * browser; await it for each new page as well to be sure that the page is covered before its first navigation.
 */
export async function protectPage(page: PlaywrightPageLike | PuppeteerPageLike, options?: ProtectPageOptions): Promise<Protection> {
  if (has(page, 'context', 'addInitScript', 'mainFrame')) {
    const target = page as unknown as Page;
    return protectContext(target.context(), options, async (watch) => (await import('./playwrightGuard.js')).guardPlaywright(target, watch));
  }
  if (has(page, 'browser', 'createCDPSession', 'evaluateOnNewDocument')) {
    const target = page as unknown as PuppeteerPage;
    const { coverPuppeteerPage, guardPuppeteer } = await import('./puppeteerGuard.js');
    const protection = await protectBrowser(target.browser(), options, (watch) => guardPuppeteer(target.browser(), watch));
    try {
      await coverPuppeteerPage(target);
    } catch (error) {
      await protection.dispose();
      throw error;
    }
    return protection;
  }
  throw new TypeError('protectPage needs a page of Playwright or Puppeteer');
}
