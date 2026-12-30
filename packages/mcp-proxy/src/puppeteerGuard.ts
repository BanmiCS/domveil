// protectPage for Puppeteer: the guardian of `domveil cdp`, next to Puppeteer's own connection to the browser.
import { readFileSync } from 'node:fs';
import { createGuardian, type Guardian } from './cdpGuardian.js';
import type { Watch } from './protection.js';
import { guardPuppeteerUploads, type PuppeteerSession } from './puppeteerUploads.js';
import { frameScriptPath } from './scriptlessFrames.js';
import { initScriptPath } from './scriptPaths.js';

/** As much of Puppeteer as is used here. */
export interface PuppeteerBrowser {
  wsEndpoint(): string;
  disconnect(): unknown;
}
export interface PuppeteerPage {
  browser(): PuppeteerBrowser;
  createCDPSession(): Promise<PuppeteerSession & { send(method: 'Target.getTargetInfo'): Promise<{ targetInfo: { targetId: string } }>; detach(): Promise<void> }>;
}

const guardians = new WeakMap<PuppeteerBrowser, Guardian>();

/** The whole browser, because that is what the DevTools protocol hands out to someone who is not Puppeteer. */
export async function guardPuppeteer(page: PuppeteerPage, { wall, policy, enforce, onBlock, onStripped, verdict }: Watch): Promise<() => Promise<void>> {
  const browser = page.browser();
  const browserUrl = browser.wsEndpoint();
  if (!/^wss?:/.test(browserUrl)) throw new Error('protectPage needs the WebSocket address of the browser, and one launched with "pipe: true" has none. Launch it without');
  const read = (path: string): string => readFileSync(path, 'utf8');
  const guardian = await createGuardian({
    browserUrl,
    wall,
    rules: [policy],
    ...(enforce ? { scripts: { page: read(initScriptPath), scriptless: read(frameScriptPath) } } : {}),
    enforce,
    onBlock: (blocked) => void onBlock(blocked),
    onStripped,
    clientsHold: () => false,
  });
  guardians.set(browser, guardian);
  const session = await page.createCDPSession();
  const letFilesGo = guardPuppeteerUploads(session, {
    wall,
    onUpload: (blocked) => {
      verdict('action-blocked', { reason: 'tainted-upload', ...blocked });
      return !enforce;
    },
  });
  await session.detach();
  let isOff = false;
  void guardian.closed.then(() => {
    // Without a guardian nothing holds requests back, so nobody may go on as if there were one.
    if (!isOff) void browser.disconnect();
  });
  return async () => {
    isOff = true;
    letFilesGo();
    if (guardians.get(browser) === guardian) guardians.delete(browser);
    guardian.close();
    await guardian.closed;
  };
}

/** Resolves once this page is covered. */
export async function coverPuppeteerPage(page: PuppeteerPage): Promise<void> {
  const session = await page.createCDPSession();
  const { targetInfo } = await session.send('Target.getTargetInfo');
  await session.detach();
  await guardians.get(page.browser())!.ready(targetInfo.targetId);
}
