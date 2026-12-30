// Egress rules for servers domveil cannot look inside: all it sees are the URLs in tool arguments and page listings.
import type { BlockReason, TaintWall } from '@domveil/core';

export interface UrlBlock {
  readonly reason: BlockReason | 'unsafe-argument';
  /** Origin only: the rest may contain the secret that was stopped. */
  readonly destination?: string;
  /** For "blocked-action" and "needs-approval". */
  readonly pattern?: string;
}

export interface UrlGuard {
  /** Judges the URLs in a call's arguments. */
  check(args: unknown, tool?: string): UrlBlock | null;
  /** Records the page the call opens. Only for calls that are really sent. */
  visit(args: unknown): void;
  /** Learns from a result which pages are open, for example after a click. */
  observe(text: string): void;
  /** Origin of the page the agent is on, if known. */
  currentOrigin(): string | undefined;
  /** Whether local files may go to the page the agent is on. When in doubt they may not. */
  allowsUpload(): boolean;
}

export interface UrlGuardOptions {
  readonly wall: TaintWall;
  readonly onTaint: (origin: string) => void;
  /** Refuses script URLs and `initScript`, which run code just as a blocked eval tool would. */
  readonly blockCode: boolean;
}

interface Argument {
  readonly key: string;
  readonly value: string;
}

const MAX_DEPTH = 16;
/** "http_delete" and "post_message" need no `method` argument to say what they do. */
const METHOD_NAME = /(?:^|[_-])(post|put|patch|delete)(?=[_-]|$)/i;
const URL_KEY = /ur[li]s?$|^(?:href|link|address|endpoint)$/i;
const CODE_KEY = /^init_?script$/i;
const CODE_URL = /^(?:javascript:|data:(?:text\/(?:html|xml)|application\/(?:xhtml|xml)|image\/svg))/i;
/** chrome-devtools-mcp: `1: Title (https://bank.test/) [selected]`. Playwright-style servers: `- Page URL: https://bank.test/`. */
const PAGE_LINE = /^(?:\d+: (?:.*\()?|- Page URL: )(https?:\/\/[^\s)]+)/gm;

function collect(value: unknown, key: string, depth: number, found: Argument[]): Argument[] {
  if (typeof value === 'string') found.push({ key, value });
  else if (typeof value === 'object' && value !== null && depth < MAX_DEPTH) {
    // List items inherit the name of their list.
    for (const [name, child] of Object.entries(value)) collect(child, Array.isArray(value) ? key : name, depth + 1, found);
  }
  return found;
}

/** Parses what a browser would accept as an address. */
function parseUrl({ key, value }: Argument): URL | null {
  const text = value.trim();
  if (!URL_KEY.test(key)) return /^(?:https?|wss?):\S+$/i.test(text) && URL.canParse(text) ? new URL(text) : null;
  if (URL.canParse(text) && !/^[\w.-]+:\d+(?:\/|$)/.test(text)) return new URL(text);
  // "evil.test/c?d=1" and "evil.test:8080" are addresses too.
  return /^[^\s/]+\.[^\s/]+|^localhost\b/i.test(text) && URL.canParse(`https://${text}`) ? new URL(`https://${text}`) : null;
}

/** Every network address in a call's arguments. */
export const urlsIn = (args: unknown): string[] =>
  collect(args, '', 0, []).flatMap((argument) => {
    const url = parseUrl(argument);
    return url && isNetwork(url) ? [url.href] : [];
  });

/** Where the URLs in a call's arguments lead. */
export function destinationsOf(args: unknown): string[] {
  return urlsIn(args).map((url) => new URL(url).origin);
}

const isNetwork = (url: URL): boolean => /^(?:https?|wss?):$/.test(url.protocol);

export function createUrlGuard({ wall, onTaint, blockCode }: UrlGuardOptions): UrlGuard {
  let current: string | undefined;
  /** Pages the server last said the agent is on. Page text can add to them, but not take any away. */
  let shown: readonly string[] = [];

  const isTainted = (url: string): boolean => wall.taintedOrigins().includes(new URL(url).origin);
  const visit = (url: string): void => {
    if (wall.recordVisit({ url })) onTaint(new URL(url).origin);
  };

  return {
    check(args, tool = '') {
      const found = collect(args, '', 0, []);
      const method = found.find(({ key, value }) => key.toLowerCase() === 'method' && /^[a-z]{3,7}$/i.test(value))?.value ?? METHOD_NAME.exec(tool)?.[1] ?? 'GET';
      for (const argument of found) {
        if (blockCode && CODE_KEY.test(argument.key) && argument.value !== '') return { reason: 'unsafe-argument' };
        const url = parseUrl(argument);
        if (!url) continue;
        if (blockCode && CODE_URL.test(url.href)) return { reason: 'unsafe-argument' };
        if (!isNetwork(url)) continue;
        const verdict = wall.check({ url: url.href, method, navigation: true, ...(current === undefined ? {} : { initiator: current }) });
        if (verdict.action === 'block') {
          const { reason, destination, pattern } = verdict;
          return { reason, destination, ...(pattern === undefined ? {} : { pattern }) };
        }
      }
      return null;
    },

    visit(args) {
      for (const argument of collect(args, '', 0, [])) {
        const url = URL_KEY.test(argument.key) ? parseUrl(argument) : null;
        if (!url || !isNetwork(url)) continue;
        visit(url.href);
        current = url.href;
        shown = [];
      }
    },

    observe(text) {
      const pages = Array.from(text.matchAll(PAGE_LINE), ([line, url = '']) => ({
        url,
        isOpen: line.startsWith('- ') || text.includes(`${line}) [selected]`),
      })).filter(({ url }) => URL.canParse(url));
      const open = pages.filter(({ isOpen }) => isOpen);
      if (pages.length > 0) shown = (open.length > 0 ? open : pages).map(({ url }) => new URL(url).origin);
      for (const { url } of pages) {
        visit(url);
        // Page text can forge such a line, so it may move the agent onto a tainted page but never off one.
        if (isTainted(url) && !(current !== undefined && isTainted(current))) current = url;
      }
    },

    allowsUpload() {
      if (shown.length > 0) return shown.every((origin) => wall.allowsUpload(origin));
      return wall.allowsUpload(current === undefined ? undefined : new URL(current).origin);
    },

    currentOrigin: () => (current === undefined ? undefined : new URL(current).origin),
  };
}
