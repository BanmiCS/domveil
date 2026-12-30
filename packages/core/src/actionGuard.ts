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

const ATOM = /\((?:\?(?:<?[=!]|<[^>]*>|[ims-]*:))?|\[(?:\\.|[^\]\\])*\]|\\(?:k<[^>]*>|[pP]\{[^}]*\}|u\{[^}]*\}|u[\da-f]{4}|x[\da-f]{2}|c[a-z]|[^])|[^]/giy;
const REPEAT = /(?:[*+?]|\{(\d+)(,(\d*))?\})\??/y;
/** Enough for "(?:\d{1,3}\.){3}". */
const MAX_NESTED_REPEATS = 3;
/** Repeats such as "\s+" stop at the next word, so several in a row are no worse than one. */
const NARROW = /^(?:\\[sd]|[^.\\[)])$/;
/** A repeat with a limit up to this is as good as a short text. */
const MAX_SHORT_REPEAT = 100;
/**
 * The longest text to try, by how many open-ended repeats such as ".*" follow each other, because each multiplies the
 * time by the length. Within these it stays well below a second.
 */
const MAX_CHARS = [Infinity, 20_000, 2000];

interface Group {
  /** How often something of variable length can repeat in here, at most. */
  repeats: number;
  /** What the alternatives start with. Null if that could be more than one character. */
  readonly starts: (string | null)[];
  isStart: boolean;
  /** Open-ended repeats in this alternative, and the most in any before it. */
  open: number;
  mostOpen: number;
}

/**
 * How long a text a valid expression can be tried on. Throws if it repeats something that can itself match in several
 * ways, as in "(a+)+" or "(a|a)*", which can take years on a text that a hostile page chose. That also refuses some
 * harmless ones, which have a simpler spelling.
 */
function longestText(source: string): number {
  const begin = (): Group => ({ repeats: 0, starts: [], isStart: true, open: 0, mostOpen: 0 });
  const groups = [begin()];
  let hasNarrow = false;
  ATOM.lastIndex = 0;
  for (let atom = ATOM.exec(source)?.[0]; atom !== undefined; atom = ATOM.exec(source)?.[0]) {
    const group = groups.at(-1)!;
    if (atom === '|') {
      if (group.isStart) group.starts.push(null);
      group.isStart = true;
      group.mostOpen = Math.max(group.mostOpen, group.open);
      group.open = 0;
      continue;
    }
    if (atom.startsWith('(')) {
      groups.push(begin());
      continue;
    }
    let inner = 0;
    let owner = group;
    if (atom === ')') {
      groups.pop();
      owner = groups.at(-1)!;
      owner.open += Math.max(group.mostOpen, group.open);
      if (group.isStart) group.starts.push(null);
      const isAmbiguous = group.starts.length > 1 && (group.starts.includes(null) || new Set(group.starts).size < group.starts.length);
      inner = Math.max(group.repeats, isAmbiguous ? 1 : 0);
    }
    REPEAT.lastIndex = ATOM.lastIndex;
    const [repeat, least = '', comma, most] = REPEAT.exec(source) ?? [];
    let isVariable = false;
    if (repeat !== undefined) {
      ATOM.lastIndex = REPEAT.lastIndex;
      const max = repeat.startsWith('?') ? 1 : !repeat.startsWith('{') || (comma !== undefined && most === '') ? Infinity : Number(most ?? least);
      isVariable = comma !== undefined ? least !== most : !repeat.startsWith('{');
      if (inner > 0 && max > 1) inner *= max;
      if (inner > MAX_NESTED_REPEATS) throw new Error('it repeats something that can match in several ways, as in "(a+)+", and could hang; repeat a single character or class instead, as in "[\\w/]+"');
      if (max > MAX_SHORT_REPEAT) {
        if (NARROW.test(atom)) hasNarrow = true;
        else owner.open++;
      }
    }
    owner.repeats = Math.max(owner.repeats, inner, isVariable ? 1 : 0);
    if (owner.isStart) owner.starts.push(/^[\w /-]$/.test(atom) && !isVariable ? atom.toLowerCase() : null);
    owner.isStart = false;
  }
  const [whole] = groups;
  const longest = MAX_CHARS[Math.max(whole!.mostOpen, whole!.open, hasNarrow ? 1 : 0)];
  if (longest === undefined) throw new Error(`it has more than ${MAX_CHARS.length - 1} open-ended repeats in a row and could hang; give some of them a limit, as in ".{0,50}"`);
  return longest;
}

/** Throws on a broken expression, or one that could hang. A path such as "/admin/delete" is text, because "delete" is no set of flags. */
function compile(pattern: string): (text: string) => boolean {
  const [, source, flags = ''] = /^\/(.+)\/([dgimsuvy]*)$/s.exec(pattern) ?? [];
  if (source === undefined) {
    const wanted = pattern.toLowerCase();
    return (text) => text.toLowerCase().includes(wanted);
  }
  // "g" and "y" would make every other match fail.
  if (!/^[imsu]*$/.test(flags)) throw new Error(`unsupported flags "${flags}"; use i, m, s or u`);
  // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- the patterns come from a policy file, and longestText() refuses nested repeats and limits what the rest is tried on
  const expression = new RegExp(source, flags);
  const longest = longestText(source);
  // Nobody can say about a longer text, and letting it pass would make padding a way around the policy.
  return (text) => text.length > longest || expression.test(text);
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
