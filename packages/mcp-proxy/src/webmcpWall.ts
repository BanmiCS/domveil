// Applies the WebMCP access rules where the taint and the frames are known: inside the browser server.
import { originOf, webmcpAccess, webmcpGuard, type PageToolReason, type TaintWall } from '@domveil/core';
import type { BrowserContext, Frame, Page } from 'playwright-core';
import { documentUrl } from './egressWall.js';

type Webmcp = Frame['webmcp'];
type PageTool = Awaited<ReturnType<Webmcp['tools']>>[number];

export interface PageToolEvent {
  readonly action: 'flag' | 'block';
  readonly tool: string;
  readonly reason: PageToolReason | 'poisoned-schema';
  /** Unset for documents without a network origin, such as sandboxed frames. */
  readonly origin: string | undefined;
}

export interface PageToolWallOptions {
  readonly onEvent: (event: PageToolEvent) => void;
  /** False only reports. */
  readonly enforce?: boolean;
}

const MAX_REMEMBERED = 1000;

function networkOrigin(url: string): string | undefined {
  return URL.canParse(url) ? (originOf(url) ?? undefined) : undefined;
}

/** Filters what `frame.webmcp` lists and refuses the calls. Upstream uses nothing else to reach page tools. Returns what ends it. */
export function guardPageTools(context: BrowserContext, wall: TaintWall, { onEvent, enforce = true }: PageToolWallOptions): () => void {
  const reported = new Set<string>();
  let isOff = false;

  const allows = (frame: Frame, tool: PageTool): boolean => {
    if (isOff) return true;
    const origin = networkOrigin(documentUrl(frame));
    const topOrigin = networkOrigin(frame.page().url());
    const poisoned = webmcpGuard({ name: tool.name, description: tool.description, inputSchema: tool.inputSchema }).quarantined;
    const access = poisoned
      ? ({ action: 'block', reason: 'poisoned-schema' } as const)
      : webmcpAccess(
          {
            readOnly: tool.annotations?.readOnly === true,
            ...(origin === undefined ? {} : { origin }),
            ...(topOrigin === undefined ? {} : { topOrigin }),
          },
          wall,
        );
    if (access.action === 'allow') return true;
    // Upstream lists the tools with every snapshot; one entry per tool is enough.
    const key = JSON.stringify([origin, tool.name, access]);
    if (!reported.has(key)) {
      if (reported.size >= MAX_REMEMBERED) reported.clear();
      reported.add(key);
      onEvent({ action: access.action, tool: tool.name, reason: access.reason, origin });
    }
    return access.action === 'flag' || !enforce;
  };

  const guard = (frame: Frame): void => {
    // Added to Playwright in 2026; an older upstream has no page tools to guard.
    const webmcp = frame.webmcp as Webmcp | undefined;
    if (!webmcp) return;
    const tools = webmcp.tools.bind(webmcp);
    const callTool = webmcp.callTool.bind(webmcp);
    webmcp.tools = async (...args) => (await tools(...args)).filter((tool) => allows(frame, tool));
    webmcp.callTool = async (name, ...rest) => {
      const tool = (await tools()).find((candidate) => candidate.name === name);
      if (tool && !allows(frame, tool)) throw new Error(`domveil blocked the page tool "${name}"`);
      return callTool(name, ...rest);
    };
  };
  const watch = (page: Page): void => {
    page.frames().forEach(guard);
    page.on('frameattached', guard);
  };
  context.pages().forEach(watch);
  context.on('page', watch);
  return () => {
    isOff = true;
    context.off('page', watch);
  };
}
