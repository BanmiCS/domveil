// WebSockets never show up in the Fetch domain, so in a tainted session a content security policy stops them instead.
import type { TaintWallOptions } from '@domveil/core';

const PATTERN = /^(?:(https?|wss?):\/\/)?(\*\.)?([^/?#:]+)(?::(\d+|\*))?/i;

/** Origins that may be reached by socket from any page, as CSP sources. Empty for anything CSP cannot express. */
function trustedSources({ sensitiveOrigins = [], trustedOrigins = [], blockedOrigins = [] }: TaintWallOptions): string[] {
  const hostOf = (pattern: string): string => PATTERN.exec(pattern.trim())?.[3]?.toLowerCase() ?? '';
  const blocked = blockedOrigins.map(hostOf);
  return [...sensitiveOrigins, ...trustedOrigins].flatMap((pattern) => {
    const [, scheme, wildcard = '', , port] = PATTERN.exec(pattern.trim()) ?? [];
    const host = hostOf(pattern);
    // A policy can only allow, so whatever overlaps with a blocked host is left out.
    if (host === '' || host.startsWith('[') || blocked.some((other) => host === other || host.endsWith(`.${other}`) || other.endsWith(`.${host}`))) return [];
    const secure = /^(?:https|wss)$/i.test(scheme ?? '');
    return [`${secure ? 'wss' : 'ws'}://${wildcard}${host}${port ? `:${port}` : scheme ? '' : ':*'}`];
  });
}

export interface SocketPolicy {
  /** The policy for a document or worker on this origin. */
  header(origin: string): string;
  /** Applies the policy to whatever document it runs in. `binding` is told which origin a page tried to reach. */
  script(binding: string): string;
}

/** Every wall has to agree, as in `combineWalls`. */
export function createSocketPolicy(walls: readonly TaintWallOptions[], taintedOrigins: readonly string[]): SocketPolicy {
  const [first = [], ...others] = walls.map(trustedSources);
  const base = ['http:', 'https:', 'data:', 'blob:', ...first.filter((source) => others.every((list) => list.includes(source)))];
  const own = Object.fromEntries(taintedOrigins.map((origin) => [origin, origin.replace(/^http/, 'ws')]));
  return {
    header: (origin) => `connect-src ${[...base, ...(own[origin] ? [own[origin]] : [])].join(' ')}`,
    script: (binding) => `(${applyPolicy.toString()})(${JSON.stringify(base)}, ${JSON.stringify(own)}, ${JSON.stringify(binding)})`,
  };
}

/** Runs in an isolated world of every frame. A policy in a `<meta>` stays in force after the element is gone. */
function applyPolicy(base: readonly string[], own: Readonly<Record<string, string>>, binding: string): void {
  const sources = [...base, ...(own[location.origin] ? [own[location.origin]] : [])];
  const apply = (): boolean => {
    const root = document.documentElement;
    if (!root) return false;
    const xhtml = 'http://www.w3.org/1999/xhtml';
    const head = document.createElementNS(xhtml, 'head');
    const meta = document.createElementNS(xhtml, 'meta');
    meta.setAttribute('http-equiv', 'Content-Security-Policy');
    meta.setAttribute('content', `connect-src ${sources.join(' ')}`);
    head.append(meta);
    root.append(head);
    head.remove();
    return true;
  };
  // Observers run before the parser reaches the first script.
  const observer = new MutationObserver(() => {
    if (apply()) observer.disconnect();
  });
  if (!apply()) observer.observe(document, { childList: true });
  document.addEventListener('securitypolicyviolation', ({ isTrusted, blockedURI }) => {
    const report = (globalThis as unknown as Record<string, ((payload: string) => void) | undefined>)[binding];
    if (isTrusted && /^wss?:/.test(blockedURI)) report?.(blockedURI);
  });
}
