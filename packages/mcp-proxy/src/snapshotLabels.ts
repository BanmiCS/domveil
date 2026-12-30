// What the elements of a page snapshot are called, so that a click on "e12" can be judged by what the button says.
// The agent describes its target too, but it may have been told what to write there.

export interface SnapshotLabels {
  learn(snapshot: string): void;
  /** Everything known about the element with this reference, or undefined. */
  describe(ref: string): string | undefined;
}

const MAX_REFS = 50_000;
/** Larger subtrees are containers, which would drag half the page into the name of a button. */
const MAX_CHILD_LINES = 5;
const QUOTED = /"(?:[^"\\]|\\.)*"/g;
const UID = /^\s*uid=([\w-]+)\s/;

const indentOf = (line: string): number => /^\s*/.exec(line)![0].length;

/** Only in the part of a line that the browser writes. Page text follows in quotes or after a colon, and may contain anything. */
function refOf(line: string): string | undefined {
  return UID.exec(line)?.[1] ?? /\[ref=([\w-]+)\]/.exec(line.replace(QUOTED, '').split(/:(?:\s|$)/)[0]!)?.[1];
}

export function createSnapshotLabels(): SnapshotLabels {
  const labels = new Map<string, string>();
  return {
    learn(snapshot) {
      const lines = snapshot.split('\n');
      lines.forEach((line, index) => {
        const ref = refOf(line);
        if (ref === undefined) return;
        const indent = indentOf(line);
        const below = lines.slice(index + 1, index + 2 + MAX_CHILD_LINES);
        const end = below.findIndex((next) => indentOf(next) <= indent);
        const children = end === -1 && below.length > MAX_CHILD_LINES ? [] : below.slice(0, end === -1 ? undefined : end);
        if (labels.size >= MAX_REFS) labels.clear();
        labels.set(ref, [line, ...children].map((text) => text.trim()).join('\n'));
      });
    },
    describe: (ref) => labels.get(ref),
  };
}

/** Arguments that say what an action aims at. What is typed or selected is not among them. */
const TARGET_KEY = /^(?:element|target|ref|uid|selector|(?:start|end)(?:Element|Target|Ref)|(?:from|to)_uid)$/;
const ACTING_TOOL = /(?:^|_)(?:click|tap|drag|drop|submit)(?:_|$)/;

/** Names of what a call would set off. Empty for tools that only look or type. */
export function targetsOf(tool: string, args: Readonly<Record<string, unknown>>, labels: SnapshotLabels): string[] {
  const submits = args['submit'] === true || args['submit'] === 'true';
  if (!ACTING_TOOL.test(tool) && !submits) return [];
  return Object.entries(args).flatMap(([key, value]) => (TARGET_KEY.test(key) && typeof value === 'string' ? [value, labels.describe(value) ?? ''] : []));
}
