// Which program a command line really starts, behind everything that only starts another one.
import { isAssignment, type Word } from './shell.js';

export const SHELL = /^(?:ba|z|da|k|a|fi|c|tc)?sh$/;
export const INTERPRETER = /^(?:python[\d.]*|pypy[\d.]*|node|nodejs|ruby[\d.]*|perl[\d.]*|php[\d.]*|deno|bun|lua[\d.]*|luajit|osascript|rscript|tsx|ts-node|groovy|scala|julia|elixir|swift)$/;

/** Programs that run the command behind them, with those of their options that take a value. */
const WRAPPERS: Readonly<Record<string, RegExp>> = {
  sudo: /^(?:-[ughpCTDRrt]|--(?:user|group|host|prompt|chdir|chroot|role|type))$/,
  doas: /^-[uC]$/,
  env: /^(?:-u|-C|--unset|--chdir)$/,
  command: /^$/,
  builtin: /^$/,
  exec: /^-a$/,
  nohup: /^$/,
  setsid: /^$/,
  time: /^(?:-f|-o)$/,
  nice: /^-n$/,
  ionice: /^-[cnp]$/,
  stdbuf: /^-[ioe]$/,
  timeout: /^(?:-s|-k|--signal|--kill-after)$/,
  gtimeout: /^(?:-s|-k|--signal|--kill-after)$/,
  caffeinate: /^-[tw]$/,
  watch: /^(?:-n|--interval)$/,
  xargs: /^(?:-[IJLnPsRSdEa]|--(?:max-args|max-procs|max-lines|replace|delimiter|arg-file))$/,
  parallel: /^(?:-j|--jobs|-a|--arg-file)$/,
  busybox: /^$/,
  noglob: /^$/,
  nocorrect: /^$/,
  script: /^$/,
  unbuffer: /^$/,
  proxychains4: /^-f$/,
  torsocks: /^$/,
};
/** Tools that start another program, with what comes in between, and those of their options that take a value. */
const LAUNCHERS: readonly { readonly names: RegExp; readonly verbs?: RegExp; readonly takesValue: RegExp }[] = [
  { names: /^(?:npx|pnpx|bunx|uvx)$/, takesValue: /^(?:-p|-w|--(?:package|python|with|from|registry|cache|workspace))$/ },
  { names: /^(?:npm|pnpm|yarn|bun)$/, verbs: /^(?:exec|dlx|x)$/, takesValue: /^(?:-C|-F|-w|-p|--(?:package|dir|filter|workspace|prefix|cwd))$/ },
  { names: /^(?:uv|poetry|pipenv|pipx|rye|hatch|pdm|conda|bundle|mise|dotenv)$/, verbs: /^(?:run|exec)$/, takesValue: /^(?:-n|-e|-f|-p|--(?:python|with|env|env-file|directory|project|package|group|extra))$/ },
  { names: /^(?:docker|podman|nerdctl)$/, verbs: /^exec$/, takesValue: /^(?:-e|-u|-w|--(?:env|env-file|user|workdir|detach-keys))$/ },
];
const KEYWORDS = /^(?:\{|\}|!|if|then|else|elif|fi|do|done|while|until|coproc)$/;

/** Without the directory and, on Windows, the extension. */
export const programName = (word: Word | undefined): string => (word?.text ?? '').replaceAll('\\', '/').split('/').at(-1)!.toLowerCase().replace(/\.(?:exe|cmd)$/, '');

interface Unwrapped {
  readonly words: readonly Word[];
  /** Arguments come from standard input, which cannot be seen here. */
  readonly fed: boolean;
  /** Something looked up the program that would also take a file. */
  readonly launched: boolean;
  /** Programs such as npx on the way there, each with everything behind it. */
  readonly launchers: readonly (readonly Word[])[];
}

export const plain = (text: string): Word => ({ text, dynamic: false, glob: false });

/** What such a tool starts. null if it does something else. */
function launchedBy(words: readonly Word[]): readonly Word[] | null {
  const name = programName(words[0]);
  const launcher = LAUNCHERS.find(({ names }) => names.test(name));
  if (!launcher) return null;
  const { verbs, takesValue } = launcher;
  let needsVerb = verbs !== undefined;
  // Behind "docker exec" comes the container.
  let skips = /^(?:docker|podman|nerdctl)$/.test(name) ? 1 : 0;
  for (let index = 1; index < words.length; index += 1) {
    const { text } = words[index]!;
    if (!needsVerb && /^(?:-c|--call)$/.test(text) && words[index + 1]) return [plain('eval'), words[index + 1]!];
    if (!needsVerb && text.startsWith('--call=')) return [plain('eval'), { ...words[index]!, text: text.slice('--call='.length) }];
    if (takesValue.test(text)) index += 1;
    else if (text.startsWith('-')) continue;
    else if (needsVerb && verbs!.test(text)) needsVerb = false;
    // "pnpm tsx x.ts" and "yarn node x.js" do without a verb.
    else if (needsVerb) return /^(?:pnpm|yarn)$/.test(name) && (INTERPRETER.test(text) || SHELL.test(text)) ? words.slice(index) : null;
    else if (skips > 0) skips -= 1;
    else return words.slice(index);
  }
  return null;
}

/** Leaves out keywords, assignments and programs that only run another one. */
export function unwrap(all: readonly Word[]): Unwrapped {
  let words = all;
  let fed = false;
  const launchers: (readonly Word[])[] = [];
  for (let round = 0; round < 32; round += 1) {
    const [first] = words;
    if (!first) break;
    if (KEYWORDS.test(first.text) || isAssignment(first)) {
      words = words.slice(1);
      continue;
    }
    const name = programName(first);
    const inner = launchedBy(words);
    if (inner) {
      launchers.push(words);
      words = inner;
      continue;
    }
    const takesValue = Object.hasOwn(WRAPPERS, name) ? WRAPPERS[name]! : null;
    if (!takesValue) break;
    let index = 1;
    while (index < words.length) {
      const { text } = words[index]!;
      // "env -S" holds a whole command line.
      const split = name === 'env' ? /^(?:-S|--split-string=?)([\s\S]*)$/.exec(text) : null;
      if (split) return { words: [plain('eval'), ...(split[1] ? [{ ...words[index]!, text: split[1] }] : []), ...words.slice(index + 1)], fed, launched: launchers.length > 0, launchers };
      if (takesValue.test(text)) index += 2;
      else if (text.startsWith('-') || (name === 'env' && isAssignment(words[index]!))) index += 1;
      else if (/^g?timeout$/.test(name) && /^[\d.]+[smhd]?$/.test(text)) index += 1;
      else break;
    }
    if (index >= words.length) break;
    fed ||= name === 'xargs' || name === 'parallel';
    words = words.slice(index);
  }
  return { words, fed, launched: launchers.length > 0, launchers };
}
