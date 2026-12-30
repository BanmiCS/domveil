// Reads a POSIX shell command line the way a shell would, as far as that is possible without running it. Meant for
// judging commands, so it keeps going on broken input and marks what it could not work out.

export interface Word {
  /** After quotes and backslashes are resolved. An expansion that is not known stays as it was written. */
  readonly text: string;
  /** Depends on something that only the shell knows. */
  readonly dynamic: boolean;
  /** Has `*`, `?` or `[` outside quotes. */
  readonly glob: boolean;
}

export interface Redirect {
  readonly operator: string;
  readonly target: Word;
}

export interface Command {
  readonly words: readonly Word[];
  readonly redirects: readonly Redirect[];
  /** Text that is fed to the command by `<<` or `<<<`. */
  readonly input: readonly string[];
  /** Another command writes to its standard input. */
  readonly piped: boolean;
  /** Its output goes to another command. */
  readonly pipes: boolean;
  /** Inside `$(…)`, backticks or `<(…)`: its output becomes part of another command. */
  readonly substituted: boolean;
}

export interface Script {
  /** In order, with those inside substitutions before the command they belong to. */
  readonly commands: readonly Command[];
  /** Nested too deeply, or cut off in the middle of a quote. */
  readonly unclear: boolean;
}

const MAX_DEPTH = 12;
const NAME = /^[A-Za-z_]\w*/;
const OPERATOR = /^(?:&>>|&>|<<<|<<-|<<|<>|<&|>>|>&|>\||[<>])/;

interface Pending {
  readonly delimiter: string;
  readonly literal: boolean;
  readonly indented: boolean;
  readonly input: string[];
}

export function parseShell(source: string, known: ReadonlyMap<string, string> = new Map()): Script {
  const commands: Command[] = [];
  const variables = new Map([['HOME', '~'], ...known]);
  let at = 0;
  let depth = 0;
  let unclear = false;
  let heredocs: Pending[] = [];

  const rest = (): string => source.slice(at, at + 256);

  /** Reads what stands behind a "$" or a backtick, with `at` on it. */
  function expansion(): { readonly text: string; readonly dynamic: boolean } {
    const from = at;
    if (source[at] === '`') {
      at += 1;
      let inner = '';
      while (at < source.length && source[at] !== '`') {
        if (source[at] === '\\' && /[`$\\]/.test(source[at + 1] ?? '')) at += 1;
        inner += source[at++];
      }
      at += 1;
      nested(inner);
      return { text: source.slice(from, at), dynamic: true };
    }
    if (source.startsWith('$((', at)) {
      const end = source.indexOf('))', at);
      const inner = source.slice(at + 3, end === -1 ? source.length : end);
      at = end === -1 ? source.length : end + 2;
      if (/\$\(|`/.test(inner)) nested(`: "${inner}"`);
      return { text: source.slice(from, at), dynamic: true };
    }
    if (source.startsWith('$(', at)) {
      at += 2;
      inside(')', true);
      return { text: source.slice(from, at), dynamic: true };
    }
    if (source.startsWith('${', at)) {
      const start = at + 2;
      let level = 1;
      at += 2;
      while (at < source.length && level > 0) {
        if (source[at] === '\\') at += 1;
        else if (source[at] === '{') level += 1;
        else if (source[at] === '}') level -= 1;
        at += 1;
      }
      const inner = source.slice(start, at - 1);
      if (/\$\(|`/.test(inner)) nested(`: "${inner}"`);
      const value = variables.get(inner);
      return value === undefined ? { text: source.slice(from, at), dynamic: true } : { text: value, dynamic: false };
    }
    at += 1;
    const name = NAME.exec(rest())?.[0];
    if (name !== undefined) {
      at += name.length;
      const value = variables.get(name);
      return value === undefined ? { text: `$${name}`, dynamic: true } : { text: value, dynamic: false };
    }
    if (/[\d@*#?$!-]/.test(source[at] ?? '')) {
      at += 1;
      return { text: source.slice(from, at), dynamic: true };
    }
    return { text: '$', dynamic: false };
  }

  /** Commands in a piece of text that is not a direct part of the source. */
  function nested(text: string): void {
    if (depth >= MAX_DEPTH) {
      unclear = true;
      return;
    }
    const script = parseShell(text, variables);
    unclear ||= script.unclear;
    commands.push(...script.commands.map((command) => ({ ...command, substituted: true })));
  }

  function ansiQuoted(): string {
    let text = '';
    while (at < source.length && source[at] !== "'") {
      if (source[at] !== '\\') {
        text += source[at++];
        continue;
      }
      const escape = /^\\(?:x([\da-f]{1,2})|u([\da-f]{1,4})|U([\da-f]{1,8})|([0-7]{1,3})|([\s\S]))/i.exec(rest());
      if (!escape) break;
      at += escape[0].length;
      const [, x, u, long, octal, plain = ''] = escape;
      const code = x ?? u ?? long;
      if (code !== undefined) text += Number.parseInt(code, 16) <= 0x10ffff ? String.fromCodePoint(Number.parseInt(code, 16)) : '';
      else if (octal !== undefined) text += String.fromCharCode(Number.parseInt(octal, 8) & 0xff);
      else text += { n: '\n', t: '\t', r: '\r', e: '\u001b', a: '\u0007', b: '\b', f: '\f', v: '\v' }[plain] ?? plain;
    }
    if (at >= source.length) unclear = true;
    at += 1;
    return text;
  }

  /** Text of a double-quoted string or a heredoc, up to `end`. */
  function quoted(end: string | null): { readonly text: string; readonly dynamic: boolean } {
    let text = '';
    let dynamic = false;
    while (at < source.length && source[at] !== end) {
      const char = source[at]!;
      if (char === '\\') {
        const next = source[at + 1] ?? '';
        if (next === '\n') at += 2;
        else if (/[$`"\\]/.test(next)) {
          text += next;
          at += 2;
        } else {
          text += char;
          at += 1;
        }
      } else if (char === '$' || char === '`') {
        const found = expansion();
        text += found.text;
        dynamic ||= found.dynamic;
      } else {
        text += char;
        at += 1;
      }
    }
    if (end !== null) {
      if (at >= source.length) unclear = true;
      at += 1;
    }
    return { text, dynamic };
  }

  /** The word at `at`, or null if there is none. */
  function word(): Word | null {
    const from = at;
    let text = '';
    let dynamic = false;
    let glob = false;
    while (at < source.length) {
      const char = source[at]!;
      if (/[\s;&|()<>]/.test(char)) {
        // Process substitution is part of a word.
        if ((char === '<' || char === '>') && source[at + 1] === '(') {
          at += 2;
          inside(')', true);
          text += `${char}(…)`;
          dynamic = true;
          continue;
        }
        break;
      }
      at += 1;
      if (char === '\\') {
        const next = source[at] ?? '';
        at += 1;
        if (next !== '\n') text += next;
      } else if (char === "'") {
        const end = source.indexOf("'", at);
        if (end === -1) unclear = true;
        text += source.slice(at, end === -1 ? undefined : end);
        at = end === -1 ? source.length : end + 1;
      } else if (char === '"') {
        const found = quoted('"');
        text += found.text;
        dynamic ||= found.dynamic;
      } else if (char === '$' && source[at] === "'") {
        at += 1;
        text += ansiQuoted();
      } else if (char === '$' && source[at] === '"') {
        at += 1;
        const found = quoted('"');
        text += found.text;
        dynamic ||= found.dynamic;
      } else if (char === '$' || char === '`') {
        at -= 1;
        const found = expansion();
        text += found.text;
        dynamic ||= found.dynamic;
      } else {
        if (char === '*' || char === '?' || char === '[') glob = true;
        text += char;
      }
    }
    return at === from ? null : { text, dynamic, glob };
  }

  function readHeredocs(): void {
    for (const { delimiter, literal, indented, input } of heredocs) {
      const lines: string[] = [];
      while (at < source.length) {
        const end = source.indexOf('\n', at);
        const line = source.slice(at, end === -1 ? undefined : end);
        at = end === -1 ? source.length : end + 1;
        const plain = indented ? line.replace(/^\t+/, '') : line;
        // Inside a substitution the closing bracket may follow the delimiter directly.
        if (plain === delimiter || (depth > 0 && plain.replace(/\)+$/, '') === delimiter)) {
          if (plain !== delimiter) at -= plain.length - delimiter.length + (end === -1 ? 0 : 1);
          break;
        }
        lines.push(plain);
      }
      const body = lines.join('\n');
      input.push(body);
      if (!literal && /\$\(|`/.test(body)) nested(`: "${body.replaceAll('"', '\\"')}"`);
    }
    heredocs = [];
  }

  /** Commands up to `end`, which is consumed. */
  function inside(end: ')' | null, substituted: boolean): void {
    if (depth >= MAX_DEPTH) {
      unclear = true;
      at = source.length;
      return;
    }
    depth += 1;
    const outer = heredocs;
    heredocs = [];
    let words: Word[] = [];
    let redirects: Redirect[] = [];
    let input: string[] = [];
    let piped = false;

    const finish = (pipes: boolean): void => {
      if (words.length > 0 || redirects.length > 0) commands.push({ words, redirects, input, piped, pipes, substituted });
      for (const { text, dynamic } of assignmentsOf(words)) {
        const name = NAME.exec(text)![0];
        if (dynamic) variables.delete(name);
        else variables.set(name, text.slice(name.length + 1));
      }
      words = [];
      redirects = [];
      input = [];
      piped = pipes;
    };

    for (;;) {
      while (/[ \t\r]/.test(source[at] ?? '') || source.startsWith('\\\n', at)) at += source[at] === '\\' ? 2 : 1;
      const char = source[at];
      if (char === undefined) {
        if (end !== null) unclear = true;
        break;
      }
      if (char === end) {
        at += 1;
        break;
      }
      if (char === '#') {
        const line = source.indexOf('\n', at);
        at = line === -1 ? source.length : line;
      } else if (char === '\n') {
        at += 1;
        // A pipeline goes on after a line break.
        if (words.length > 0 || redirects.length > 0) finish(false);
        readHeredocs();
      } else if (source.startsWith('||', at) || source.startsWith('&&', at)) {
        at += 2;
        finish(false);
      } else if (char === '|') {
        at += source[at + 1] === '&' ? 2 : 1;
        finish(true);
      } else if (char === ';' || (char === '&' && source[at + 1] !== '>')) {
        at += 1;
        finish(false);
      } else if (char === '(') {
        // A subshell. "name()" starts a function, whose body is read like any other command.
        at += 1;
        const feeds = piped;
        finish(false);
        const first = commands.length;
        inside(')', substituted);
        if (feeds && commands[first]) commands[first] = { ...commands[first], piped: true };
        // Whatever comes out of it may go on to the next command.
        while (/[ \t]/.test(source[at] ?? '')) at += 1;
        if (source[at] === '|' && source[at + 1] !== '|') for (let index = first; index < commands.length; index += 1) commands[index] = { ...commands[index]!, pipes: true };
      } else if (char === ')') {
        at += 1;
        finish(false);
      } else {
        const operator = (char === '<' || char === '>') && source[at + 1] === '(' ? undefined : OPERATOR.exec(rest())?.[0];
        if (operator === undefined) {
          const next = word();
          if (next) words.push(next);
          else at += 1;
          continue;
        }
        // The file descriptor in "2>" is no argument.
        const last = words.at(-1);
        if (last && /^\d$/.test(last.text) && source[at - 1] === last.text) words.pop();
        at += operator.length;
        while (/[ \t]/.test(source[at] ?? '')) at += 1;
        const isQuoted = /^[^\s;&|<>]*['"\\]/.test(rest());
        const target = word();
        if (!target) continue;
        if (operator === '<<' || operator === '<<-') heredocs.push({ delimiter: target.text, literal: isQuoted, indented: operator === '<<-', input });
        else if (operator === '<<<') input.push(target.text);
        else redirects.push({ operator, target });
      }
    }
    finish(false);
    heredocs = outer;
    depth -= 1;
  }

  inside(null, false);
  return { commands, unclear };
}

const ASSIGNMENT = /^[A-Za-z_]\w*=/;

/** `A=1 B=2` in front of a command, or after "export" and its relatives. */
function assignmentsOf(words: readonly Word[]): readonly Word[] {
  if (words.length > 0 && /^(?:export|declare|typeset|local|readonly)$/.test(words[0]!.text)) return words.slice(1).filter(({ text }) => ASSIGNMENT.test(text));
  const end = words.findIndex(({ text }) => !ASSIGNMENT.test(text));
  return end === -1 ? words : words.slice(0, end);
}

export const isAssignment = ({ text }: Word): boolean => ASSIGNMENT.test(text);

/** `{a,b}` spelled out. Leaves large ones alone. */
export function expandBraces(text: string, limit = 64): string[] {
  let all = [text];
  for (;;) {
    const index = all.findIndex((item) => /\{[^{}]*,[^{}]*\}/.test(item));
    if (index === -1 || all.length > limit) return all;
    const [whole, inner] = /\{([^{}]*,[^{}]*)\}/.exec(all[index]!)!;
    const [before, after] = [all[index]!.slice(0, all[index]!.indexOf(whole)), all[index]!.slice(all[index]!.indexOf(whole) + whole.length)];
    all = [...all.slice(0, index), ...inner!.split(',').map((part) => `${before}${part}${after}`), ...all.slice(index + 1)];
  }
}
