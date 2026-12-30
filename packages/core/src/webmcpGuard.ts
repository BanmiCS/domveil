import { isHostileLabel, looksLikeInjection } from './patterns.js';
import { credentialFileIn } from './protectedPaths.js';
import type { TaintWall } from './taintWall.js';
import { unicodeScrub } from './unicodeScrub.js';

export interface ToolSchema {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: unknown;
}

export interface ToolThreat {
  /** Where in the schema, e.g. `inputSchema.properties.order.description`. */
  readonly path: string;
  readonly reason: 'injection' | 'credential-file' | 'hidden-unicode' | 'oversized' | 'too-deep';
}

export interface ToolVerdict {
  readonly tool: ToolSchema;
  readonly quarantined: boolean;
  readonly threats: readonly ToolThreat[];
}

const MAX_NAME_CHARS = 128;
const MAX_STRING_CHARS = 1024;
const MAX_DEPTH = 16;

/** Scans every string in a tool schema, keys included. Any threat quarantines the whole tool. */
export function webmcpGuard(tool: ToolSchema): ToolVerdict {
  const threats: ToolThreat[] = [];

  const inspect = (text: string, path: string): void => {
    const { removed } = unicodeScrub(text);
    if (removed.tag + removed.bidi + removed['zero-width'] > 0) threats.push({ path, reason: 'hidden-unicode' });
    if (looksLikeInjection(text)) threats.push({ path, reason: 'injection' });
    if (credentialFileIn(text) !== null) threats.push({ path, reason: 'credential-file' });
    if (text.length > MAX_STRING_CHARS) threats.push({ path, reason: 'oversized' });
  };

  const walk = (value: unknown, path: string, depth: number): void => {
    if (typeof value === 'string') inspect(value, path);
    else if (typeof value === 'object' && value !== null) {
      if (depth >= MAX_DEPTH) {
        threats.push({ path, reason: 'too-deep' });
        return;
      }
      for (const [key, child] of Object.entries(value)) {
        inspect(key, `${path}.${key}`);
        walk(child, `${path}.${key}`, depth + 1);
      }
    }
  };

  inspect(tool.name, 'name');
  if (tool.name.length > MAX_NAME_CHARS || isHostileLabel(tool.name.replaceAll('-', ' '))) {
    threats.push({ path: 'name', reason: 'injection' });
  }
  walk(tool.description, 'description', 0);
  walk(tool.inputSchema, 'inputSchema', 0);

  return { tool, quarantined: threats.length > 0, threats };
}

export interface PageToolAccess {
  /** Origin of the document that registered the tool; leave unset when the adapter cannot see it. */
  readonly origin?: string;
  /** Origin of the top-level page. */
  readonly topOrigin?: string;
  /** The page's own claim (`annotations.readOnlyHint`). Anything but true counts as mutating. */
  readonly readOnly: boolean;
}

export type PageToolReason = 'cross-origin-tool' | 'mutating-tool-in-tainted-session';

export type PageToolVerdict =
  | { readonly action: 'allow' }
  | { readonly action: 'flag' | 'block'; readonly reason: PageToolReason };

/**
 * Decides whether an agent may use a page-provided tool. Calling one hands its arguments to the page, so a tool that
 * can change something is off limits once another origin's data may be in the agent's context.
 */
export function webmcpAccess({ origin, topOrigin, readOnly }: PageToolAccess, wall: Pick<TaintWall, 'taintedOrigins' | 'trusts'>): PageToolVerdict {
  if (origin !== undefined && wall.trusts(origin)) return { action: 'allow' };
  if (origin !== topOrigin) return { action: 'block', reason: 'cross-origin-tool' };
  const tainted = wall.taintedOrigins();
  if (readOnly || tainted.length === 0) return { action: 'allow' };
  // A site the user is signed in to may offer its own tools; that is what WebMCP is for.
  const own = tainted.every((other) => other === origin);
  return { action: own ? 'flag' : 'block', reason: 'mutating-tool-in-tainted-session' };
}
