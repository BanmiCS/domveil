// Loaded by `@playwright/mcp --init-page`: runs in the server process for every tab, before it navigates.
import { createTaintWall } from '@veil-mcp/core';
import type { Browser, BrowserContext, Page } from 'playwright-core';
import { openAuditLog } from './audit.js';
import { guardContext, guardRedirects, type BlockedEgress } from './egressWall.js';
import { CONFIG_VARIABLE, type InitPageConfig } from './options.js';

const raw = process.env[CONFIG_VARIABLE];
if (!raw) throw new Error(`${CONFIG_VARIABLE} is not set; start the server through veil-mcp`);
const config = JSON.parse(raw) as InitPageConfig;

const audit = openAuditLog(config.auditLog, config.session);
// One wall for the whole process: the agent remembers what it read in other contexts and before a browser restart.
const wall = createTaintWall(config);
const onBlock = ({ reason, destination, method }: BlockedEgress): void => {
  audit('egress-blocked', { reason, destination, method });
};

const guarded = new WeakMap<Browser | BrowserContext, Promise<void>>();

function once<T extends Browser | BrowserContext>(target: T, guard: (target: T) => Promise<void>): Promise<void> {
  let ready = guarded.get(target);
  if (!ready) {
    ready = guard(target);
    guarded.set(target, ready);
  }
  return ready;
}

/** Rejects when the wall cannot be installed, which makes upstream refuse to use the tab. */
export default async function initPage({ page }: { page: Page }): Promise<void> {
  const context = page.context();
  const browser = context.browser();
  if (!browser) throw new Error('veil-mcp needs a browser launched by Playwright to intercept redirects');
  await once(browser, async (target) => {
    await guardRedirects(target, wall, onBlock);
  });
  await once(context, (target) => guardContext(target, wall, onBlock));
}
