// Loaded by `@playwright/mcp --init-page`: runs in the server process for every tab, before it navigates.
import { combineWalls, createTaintWall, originOf } from '@domveil/core';
import type { Browser, BrowserContext, Page } from 'playwright-core';
import { auditOnly, logEgress, openAuditLog } from './audit.js';
import { receiveReports, type Stripped } from './domReport.js';
import { guardContext, guardRedirects, type BlockedEgress } from './egressWall.js';
import { CONFIG_VARIABLE, type InitPageConfig } from './options.js';
import { sanitizeText } from './sanitize.js';
import { scrubScriptlessFrames } from './scriptlessFrames.js';
import { guardUploads } from './uploadGuard.js';
import { guardPageTools } from './webmcpWall.js';

const raw = process.env[CONFIG_VARIABLE];
if (!raw) throw new Error(`${CONFIG_VARIABLE} is not set; start the server through domveil`);
const config = JSON.parse(raw) as InitPageConfig;

const audit = openAuditLog(config.auditLog, config.session, config.walls.flatMap(({ canaries = [] }) => canaries), config.taint);
const enforce = config.mode === 'enforce';
const verdict = enforce ? audit : auditOnly(audit);

// One wall for the whole process: the agent remembers what it read in other contexts and before a browser restart.
const memory = combineWalls(config.walls.map(createTaintWall));
const wall: typeof memory = {
  ...memory,
  recordVisit(visit) {
    const tainted = memory.recordVisit(visit);
    if (tainted) audit('origin-tainted', { origin: new URL(visit.url).origin });
    return tainted;
  },
};
const onBlock = (blocked: BlockedEgress): boolean => {
  logEgress(verdict, blocked);
  return !enforce;
};

const onStripped = (stripped: Stripped, url: string): void => {
  const origin = URL.canParse(url) ? originOf(url) : null;
  audit('dom-stripped', { ...stripped, ...(origin === null ? {} : { origin }) });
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
  if (!browser) throw new Error('domveil needs a browser launched by Playwright to intercept redirects');
  await once(browser, async (target) => {
    await guardRedirects(target, wall, onBlock);
  });
  await once(context, async (target) => {
    guardPageTools(target, wall, {
      enforce,
      onEvent: ({ action, tool, reason, origin }) => {
        const fields = { tool: sanitizeText(tool).text, reason, origin };
        if (action === 'flag') audit('webmcp-flagged', fields);
        else verdict('webmcp-blocked', fields);
      },
    });
    await guardContext(target, wall, onBlock);
    // Audit mode runs without the init script, so there is nothing to report.
    if (enforce) await receiveReports(target, onStripped);
  });
  guardUploads(page, wall, (blocked) => {
    verdict('action-blocked', { reason: 'tainted-upload', ...blocked });
    return !enforce;
  });
  if (enforce) await scrubScriptlessFrames(page, onStripped);
}
