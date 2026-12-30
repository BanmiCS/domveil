// Covers frames that may not run scripts, where Playwright's init script runs once and is never called back.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { CDPSession, Frame, Page } from 'playwright-core';
import type { Unguard } from './egressWall.js';
import { parseReport, REPORT_BINDING, type Stripped } from './domReport.js';

/** Bundled browser script for the isolated world of such frames. */
export const frameScriptPath = fileURLToPath(new URL('./frame-script.js', import.meta.url));
/** Name of that world. */
export const WORLD = 'domveil';

const MAX_REPORTS_PER_PAGE = 100;
let source: string | undefined;

/**
 * Resolves once the page is covered; frames in other processes follow as they appear. Only Chromium offers a way to
 * do this, so in other browsers the text in such frames is not scrubbed.
 */
export async function scrubScriptlessFrames(page: Page, onReport: (stripped: Stripped, url: string) => void = () => {}): Promise<Unguard> {
  const context = page.context();
  if (context.browser()?.browserType().name() !== 'chromium') return async () => {};
  source ??= readFileSync(frameScriptPath, 'utf8');
  const script = source;
  const covered = new Map<Frame, CDPSession>();
  let reportsLeft = MAX_REPORTS_PER_PAGE;
  let isOff = false;

  async function cover(target: Page | Frame): Promise<CDPSession> {
    const session = await context.newCDPSession(target);
    session.on('Runtime.bindingCalled', ({ name, payload }) => {
      const stripped = name === REPORT_BINDING && reportsLeft > 0 ? parseReport(payload) : null;
      if (!stripped) return;
      reportsLeft -= 1;
      onReport(stripped, page.url());
    });
    await Promise.all([
      session.send('Page.enable'),
      session.send('Runtime.enable'),
      session.send('Runtime.addBinding', { name: REPORT_BINDING, executionContextName: WORLD }),
      session.send('Page.addScriptToEvaluateOnNewDocument', { source: script, worldName: WORLD, runImmediately: true }),
    ]);
    return session;
  }

  const onNavigated = (frame: Frame): void => {
    if (frame === page.mainFrame() || covered.has(frame)) return;
    cover(frame).then(
      (session) => {
        if (isOff) return void detach(session);
        covered.set(frame, session);
        session.on('close', () => covered.delete(frame));
      },
      // It shares the process of its parent, whose session covers it, or it is gone already.
      () => {},
    );
  };
  page.on('framenavigated', onNavigated);
  const main = await cover(page);

  return async () => {
    isOff = true;
    page.off('framenavigated', onNavigated);
    await Promise.all([main, ...covered.values()].map(detach));
  };
}

/** Fails when the page is gone, and the session with it. */
const detach = (session: CDPSession): Promise<void> => session.detach().catch(() => {});
