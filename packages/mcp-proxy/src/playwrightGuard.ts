// protectPage for Playwright: the parts of the proxy's guard, for a browser context that a script drives itself.
import { readFileSync } from 'node:fs';
import { originOf } from '@domveil/core';
import type { Browser, BrowserContext, Page } from 'playwright-core';
import { receiveReports, undo, type Stripped } from './domReport.js';
import { guardContext, guardRedirects, type Unguard } from './egressWall.js';
import type { Watch } from './protection.js';
import { sanitizeText } from './sanitize.js';
import { scrubScriptlessFrames } from './scriptlessFrames.js';
import { initScriptPath } from './scriptPaths.js';
import { guardContextUploads } from './uploadGuard.js';
import { guardPageTools } from './webmcpWall.js';

const MAX_REMEMBERED_URLS = 4096;

/** The whole context, because its pages share their cookies and a popup must not be a way out. */
export async function guardPlaywright(page: Page, watch: Watch): Promise<Unguard> {
  const context = page.context();
  const browser = context.browser();
  if (!browser) throw new Error('protectPage needs a browser that Playwright launched or connected to, because redirects are intercepted there');
  const name = browser.browserType().name();
  if (name !== 'chromium') throw new Error(`protectPage: ${name} is not supported, redirects and hidden frames can only be guarded in Chromium`);

  const undos: (() => unknown)[] = [];
  const remove: Unguard = async () => {
    // The browser may have been closed already, and everything here with it.
    const results = await Promise.allSettled(undos.splice(0).map(async (each) => each()));
    const failed = results.find((result) => result.status === 'rejected');
    if (failed && browser.isConnected() && browser.contexts().includes(context)) throw failed.reason;
  };
  try {
    await install(page, context, browser, watch, undos);
  } catch (error) {
    await remove().catch(() => {});
    throw error;
  }
  return remove;
}

async function install(page: Page, context: BrowserContext, browser: Browser, watch: Watch, undos: (() => unknown)[]): Promise<void> {
  const { wall, enforce, audit, verdict, onBlock } = watch;

  // --- Requests ---

  const started = new Set<string>();
  let hasForgotten = false;
  const onRequest = (url: string): void => {
    // Moves to the end, so that the oldest goes first.
    started.delete(url);
    started.add(url);
    const [oldest] = started;
    if (started.size <= MAX_REMEMBERED_URLS || oldest === undefined) return;
    started.delete(oldest);
    hasForgotten = true;
  };
  // Redirects are seen for the whole browser, but other contexts are none of our business.
  const isOurs = (url: string): boolean => started.has(url) || hasForgotten || browser.contexts().every((each) => each === context);
  const redirects = await guardRedirects(browser, wall, onBlock, isOurs);
  undos.push(() => redirects.detach());
  // It belongs to the browser, and would go on to judge the contexts that come after this one.
  const letGo = (): void => void redirects.detach().catch(() => {});
  context.on('close', letGo);
  undos.push(() => context.off('close', letGo));
  undos.push(await guardContext(context, wall, onBlock, { onRequest }));

  // --- What goes out by other ways ---

  undos.push(
    guardPageTools(context, wall, {
      enforce,
      onEvent: ({ action, tool, reason, origin }) => (action === 'flag' ? audit('webmcp-flagged', { tool: sanitizeText(tool).text, reason, origin }) : verdict('webmcp-blocked', { tool: sanitizeText(tool).text, reason, origin })),
    }),
  );
  undos.push(
    await guardContextUploads(page, wall, (blocked) => {
      verdict('action-blocked', { reason: 'tainted-upload', ...blocked });
      return !enforce;
    }),
  );

  // --- Hidden text. Audit mode leaves pages alone ---

  if (!enforce) return;
  const onStripped = (stripped: Stripped, url: string): void => watch.onStripped(stripped, (URL.canParse(url) ? originOf(url) : null) ?? undefined);
  undos.push(await receiveReports(context, onStripped));
  const open = context.pages();
  const script = await context.addInitScript({ path: initScriptPath });
  undos.push(() => undo(script));

  const cover = async (target: Page): Promise<void> => {
    try {
      undos.push(await scrubScriptlessFrames(target, onStripped));
    } catch (error) {
      if (!target.isClosed() && !/has been closed|Target closed/.test((error as Error).message)) throw error;
    }
  };
  const onPage = (target: Page): void => void cover(target);
  context.on('page', onPage);
  undos.push(() => context.off('page', onPage));
  await Promise.all(open.map(async (target) => Promise.all([cover(target), scrubOpenDocument(target)])));
}

/** The init script only runs in documents that load after it was added. */
async function scrubOpenDocument(page: Page): Promise<void> {
  const context = page.context();
  const source = readFileSync(initScriptPath, 'utf8');
  const run = async (target: Page | ReturnType<Page['mainFrame']>): Promise<void> => {
    const session = await context.newCDPSession(target);
    await session.send('Page.enable');
    // Reaches the frames of this process as well, which evaluating it would not.
    const { identifier } = await session.send('Page.addScriptToEvaluateOnNewDocument', { source, runImmediately: true });
    await session.send('Page.removeScriptToEvaluateOnNewDocument', { identifier });
    await session.detach();
  };
  await run(page);
  // Fails for a frame that shares the process of its parent, which is done by then, and for one that is gone.
  await Promise.all(page.frames().filter((frame) => frame !== page.mainFrame()).map((frame) => run(frame).catch(() => {})));
}
