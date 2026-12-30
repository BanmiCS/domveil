// Actions a policy names by pattern: what a request does, which tool runs, or which button gets clicked.

export interface ActionRules {
  /** Actions that never happen. "/delete|wire/i" is a regular expression; anything else is text to find, in any case. */
  readonly blockedActions?: readonly string[];
  /** Actions that a person has to do or approve. Domveil cannot ask anyone, so it refuses and says why. */
  readonly requireApprovalPatterns?: readonly string[];
}

export type ActionReason = 'blocked-action' | 'needs-approval';

export interface ActionBlock {
  readonly reason: ActionReason;
  /** The pattern as written in the policy. */
  readonly pattern: string;
}

export type ActionGuard = (...subjects: readonly string[]) => ActionBlock | null;

interface Rule extends ActionBlock {
  readonly matches: (text: string) => boolean;
}

/** Throws on a broken expression. A path such as "/admin/delete" is text, because "delete" is no set of flags. */
function compile(pattern: string): (text: string) => boolean {
  const [, source, flags = ''] = /^\/(.+)\/([dgimsuvy]*)$/s.exec(pattern) ?? [];
  if (source === undefined) {
    const wanted = pattern.toLowerCase();
    return (text) => text.toLowerCase().includes(wanted);
  }
  // "g" and "y" would make every other match fail.
  if (!/^[imsu]*$/.test(flags)) throw new Error(`unsupported flags "${flags}"; use i, m, s or u`);
  const expression = new RegExp(source, flags);
  return (text) => expression.test(text);
}

export function compileActions({ blockedActions = [], requireApprovalPatterns = [] }: ActionRules): ActionGuard {
  const rules = (patterns: readonly string[], reason: ActionReason): Rule[] => patterns.map((pattern) => ({ reason, pattern, matches: compile(pattern) }));
  const all = [...rules(blockedActions, 'blocked-action'), ...rules(requireApprovalPatterns, 'needs-approval')];
  return (...subjects) => {
    const hit = all.find(({ matches }) => subjects.some(matches));
    return hit ? { reason: hit.reason, pattern: hit.pattern } : null;
  };
}

/** Tools that hand local files to a page. */
export const UPLOAD_TOOLS: ReadonlySet<string> = new Set([
  // @playwright/mcp
  'browser_file_upload',
  'browser_drop',
  // chrome-devtools-mcp
  'upload_file',
]);
