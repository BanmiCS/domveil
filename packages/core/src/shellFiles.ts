// Which files a command writes, which ones it runs, and what it searches through.
import { INTERPRETER, SHELL } from './programs.js';
import type { Command, Word } from './shell.js';

const isOption = ({ text }: Word): boolean => /^-./.test(text);

/** Arguments without options, and without the values of those options that `takesValue` names. */
function operands(args: readonly Word[], takesValue?: RegExp): readonly Word[] {
  return args.filter((word, index) => !isOption(word) && !(index > 0 && takesValue?.test(args[index - 1]!.text)));
}

// --- Written ---

const COPIES = /^(?:cp|mv|ln|install|ditto|rsync|gcp|gmv|gln|ginstall)$/;
const EDITS = /^(?:sed|gsed|perl|ruby)$/;
const OUTPUT = /^(?:-o|-O|-out|--out|--outfile|--output|--output-file|--output-document|--dump-header|-D|--cookie-jar|--trace|--trace-ascii|--stderr)$/;
const WRITES_FILES = /\bopen\w*\s*\(|write|\bcopy|rename|symlink|file_put_contents|\bfs\b|\bpathlib\b/i;
const QUOTED = /(['"`])((?:(?!\1)[^\\\n]){1,512})\1/g;

/** Where a file goes whose name only the shell knows: right into the directory in front of the unknown part. */
function placeOf({ text, dynamic }: Word): string {
  if (!dynamic) return text;
  const known = text.slice(0, Math.max(0, text.search(/[$`]|[<>]\(/)));
  return `${known.slice(0, known.lastIndexOf('/') + 1)}*`;
}

const baseName = (path: string): string => path.replace(/\/+$/, '').split('/').at(-1)!;

const valueAfter = (texts: readonly string[], flag: RegExp): string | undefined => {
  const at = texts.findIndex((text) => flag.test(text));
  return at === -1 ? undefined : texts[at + 1];
};

/** The directory that "git clone" and "gh repo clone" make. */
function clonedInto(name: string, args: readonly Word[]): string | null {
  const texts = args.map(({ text }) => text);
  const at = texts.indexOf('clone');
  if (at === -1 || !(name === 'git' || ((name === 'gh' || name === 'glab') && texts[0] === 'repo'))) return null;
  const [from, into] = operands(args.slice(at + 1), /^(?:-b|-c|-j|-o|-u|--(?:branch|depth|config|jobs|origin|reference|separate-git-dir|shallow-since|filter|template|upstream-remote-name))$/);
  if (into) return placeOf(into);
  if (!from) return null;
  return from.dynamic ? '.' : baseName(from.text).replace(/^.*:/, '').replace(/\.git$/, '');
}

/** Paths as they stand in the command. `code` is what it runs in another language. */
export function filesWritten(name: string, args: readonly Word[], { redirects, input, piped }: Command, code: readonly string[]): string[] {
  const texts = args.map(({ text }) => text);
  const written = redirects.filter(({ operator, target }) => operator !== '<' && operator !== '<&' && !/^(?:\d|-|\/dev\/.*)$/.test(target.text)).map(({ target }) => placeOf(target));
  args.forEach((word, index) => {
    if (OUTPUT.test(texts[index - 1] ?? '') && !isOption(word)) written.push(placeOf(word));
    const inline = /^(?:--(?:out|outfile|output|output-file|output-document|target-directory)|of)=(.+)$/s.exec(word.text);
    if (inline) written.push(placeOf({ ...word, text: inline[1]! }));
  });
  if (name === 'tee' || name === 'sponge') written.push(...operands(args).map(placeOf));
  if (COPIES.test(name)) {
    const files = operands(args, /^(?:-t|--target-directory|-m|-g|-S|-e)$/);
    const at = texts.findIndex((text) => text === '-t');
    const into = at === -1 ? files.at(-1) : args[at + 1];
    // "ln x" and a lone "-t" leave it in the current directory.
    const isAlone = at === -1 && files.length === 1;
    const target = into === undefined || isAlone ? '.' : placeOf(into);
    const directory = texts.map((text) => /^--target-directory=(.+)$/s.exec(text)?.[1]).find((found) => found !== undefined) ?? target;
    written.push(...(target === '.' ? [] : [target]), ...files.filter((word) => isAlone || word !== into).map(({ text }) => `${directory}/${baseName(text)}`));
  }
  if (EDITS.test(name) && texts.some((text) => /^(?:-[a-zA-Z]*i|--in-place)/.test(text))) written.push(...operands(args).map(placeOf));
  // The address says what the file will be called.
  if (name === 'curl' && texts.some((text) => /^-[a-zA-Z]*[OJ]|^--remote-/.test(text))) written.push('*');
  if (/^wget2?$/.test(name) && !texts.some((text) => /^-[a-zA-Z]*O|^--output-document/.test(text))) written.push('*');
  if (name === 'patch' || (name === 'git' && texts[0] === 'apply')) {
    const files = input.flatMap((text) => Array.from(text.matchAll(/^\+\+\+ (?:b\/)?(\S+)/gm), ([, path]) => path!));
    written.push(...(files.length > 0 && !piped ? files : ['.']));
  }
  // Archives and repositories keep what is in them to themselves.
  if (/^(?:bsd|g)?tar$/.test(name) && (/^-?[a-zA-Z]*x/.test(texts.find((text) => !text.startsWith('--')) ?? '') || texts.some((text) => /^--(?:extract|get)$/.test(text)))) written.push(`${valueAfter(texts, /^(?:-C|--directory)$/) ?? '.'}/**`);
  if (/^(?:unzip|7za?|7zz|unar)$/.test(name)) written.push(`${valueAfter(texts, /^-[do]$/) ?? /^-o(.+)$/.exec(texts.find((text) => /^-o./.test(text)) ?? '')?.[1] ?? '.'}/**`);
  const cloned = clonedInto(name, args);
  if (cloned !== null) written.push(`${cloned}/**`);
  // A whole directory comes with whatever is in it.
  if (/^(?:g?cp|rsync|ditto)$/.test(name) && (name === 'ditto' || texts.some((text) => /^-[a-zA-Z]*[rRa]|^--(?:recursive|archive)$/.test(text)))) {
    const into = operands(args).at(-1);
    if (into) written.push(`${placeOf(into).replace(/\/$/, '')}/**`);
  }
  for (const text of code) {
    if (WRITES_FILES.test(text)) written.push(...Array.from(text.matchAll(QUOTED), ([, , path]) => path!).filter((path) => /[./]/.test(path) && !/[\s;(){}]|:\/\//.test(path)));
  }
  return written.filter((path) => path !== '');
}

// --- Run ---

/** Take the file to run from an option or an operand, or from a file with a fixed name. */
const BUILDS: readonly { readonly names: RegExp; readonly verbs?: RegExp; readonly from?: RegExp; readonly implied: readonly string[] }[] = [
  { names: /^(?:g?make|remake)$/, from: /^(?:-f|--file|--makefile)$/, implied: ['Makefile', 'makefile', 'GNUmakefile'] },
  { names: /^just$/, from: /^(?:-f|--justfile)$/, implied: ['justfile', 'Justfile', '.justfile'] },
  { names: /^(?:docker|podman|nerdctl)$/, verbs: /^compose$/, from: /^(?:-f|--file)$/, implied: ['compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml'] },
  { names: /^(?:docker|podman)-compose$/, from: /^(?:-f|--file)$/, implied: ['compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml'] },
  { names: /^(?:docker|podman|nerdctl)$/, verbs: /^(?:build|buildx)$/, from: /^(?:-f|--file)$/, implied: ['Dockerfile', 'Containerfile'] },
  // Scripts of a package run on "npm install" as well.
  { names: /^(?:npm|pnpm|yarn|bun)$/, implied: ['package.json', '.pnpmfile.cjs', '.yarnrc.yml', '.npmrc', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'pnpm-workspace.yaml'] },
  { names: /^g?awk$|^mawk$/, from: /^(?:-f|--file)$/, implied: [] },
];
const RUNS_OPERANDS = /^(?:java|expect|open|xdg-open|wine|gdb|lldb)$/;
const MODULE_ENDINGS = ['', '.js', '.mjs', '.cjs', '.ts', '.py', '.sh', '/index.js', '/index.mjs', '/index.ts', '/package.json', '/__main__.py'];

const isExecutable = (mode: string): boolean => /^[ugoa]*[+=][rwstX]*x|^[ugoa]*[+=].*,.*x|^0?\d*[1357]\d*$/.test(mode);

/**
 * Files that a command runs, or makes runnable. `needsPath` says that a plain name of a program would be looked up
 * elsewhere, not in the current directory.
 */
export function scriptsOf(name: string, [first, ...args]: readonly Word[], needsPath: boolean, redirects: Command['redirects']): readonly Word[] {
  const found: Word[] = [];
  if (first && (!needsPath || first.text.includes('/'))) found.push(first);
  if (SHELL.test(name) || INTERPRETER.test(name)) {
    const isRunner = /^(?:deno|bun)$/.test(name);
    let isModule = false;
    // Up to the script itself: whatever an option in front of it names may be loaded too.
    for (const [index, word] of args.entries()) {
      const value = isOption(word) ? /^--?[\w-]+=(.+)$/s.exec(word.text)?.[1] : word.text;
      if (isOption(word)) isModule = word.text === '-m';
      if (value === undefined) continue;
      const file = isModule ? value.replaceAll('.', '/') : value;
      found.push(...MODULE_ENDINGS.map((ending) => ({ ...word, text: `${file}${ending}` })));
      // Behind an option it may only be its value, and "node --test" takes many.
      if (!isOption(word) && !(isRunner && /^(?:run|test|x)$/.test(value)) && !isOption(args[index - 1] ?? word) && !args.some(({ text }) => text === '--test')) break;
    }
    found.push(...redirects.filter(({ operator }) => operator === '<').map(({ target }) => target));
  }
  if ((name === 'source' || name === '.') && args[0]) found.push(args[0]);
  if (name === 'chmod' && args.some(({ text }) => isExecutable(text))) found.push(...args.slice(1));
  if (RUNS_OPERANDS.test(name)) found.push(...operands(args));
  if (name === 'go' && args[0]?.text === 'run') found.push(...args.slice(1));
  for (const { names, verbs, from, implied } of BUILDS) {
    if (!names.test(name) || (verbs && !args.some(({ text }) => verbs.test(text)))) continue;
    const named = args.filter((_, index) => from?.test(args[index - 1]?.text ?? ''));
    const inline = args.flatMap((word) => /^--(?:file|makefile|justfile)=(.+)$/s.exec(word.text)?.[1] ?? []).map((text) => ({ text, dynamic: false, glob: false }));
    const directory = args[args.findIndex(({ text }) => /^(?:-C|--dir|--directory|--prefix|--cwd)$/.test(text)) + 1];
    const base = directory && args.some(({ text }) => /^(?:-C|--dir|--directory|--prefix|--cwd)$/.test(text)) ? `${directory.text}/` : '';
    found.push(...(named.length + inline.length > 0 ? [...named, ...inline] : implied.map((file) => ({ text: `${base}${file}`, dynamic: false, glob: false }))));
  }
  return found;
}

// --- Searched ---

const SEARCHES = /^(?:rg|ag|ack|ugrep|fd|fdfind|find|gfind|bfs|tree)$/;
const GREP = /^(?:[efz]?grep|gz?grep|bzgrep)$/;
const COLLECTS = /^(?:(?:bsd|g)?tar|zip|7za?|7zz|ditto|rsync|rclone|restic|borg)$/;
const VALUES = /^(?:-[ABCmgtTjMdE]|--(?:glob|iglob|type|type-not|max-count|context|after-context|before-context|max-depth|max-columns|exclude|exclude-dir|include|extension|threads|sort|color|colors))$/;

/** Directories that a command goes through with everything in them. */
export function searchRoots(name: string, args: readonly Word[], piped: boolean): readonly string[] {
  const has = (pattern: RegExp): boolean => args.some(({ text }) => pattern.test(text));
  if (/^g?find$|^bfs$/.test(name)) {
    const end = args.findIndex(({ text }) => /^(?:-[a-z]{2,}|[(!)])/.test(text));
    const roots = (end === -1 ? args : args.slice(0, end)).filter((word) => !isOption(word)).map(({ text }) => text);
    return roots.length > 0 ? roots : ['.'];
  }
  if (name === 'tree') return operands(args, /^-[LIPo]$/).map(({ text }) => text).concat(operands(args, /^-[LIPo]$/).length === 0 ? ['.'] : []);
  const isRecursiveGrep = GREP.test(name) && has(/^-[a-zA-Z]*[rR]|^--(?:dereference-)?recursive$|^--directories=recurse$|^recurse$/);
  if (isRecursiveGrep || SEARCHES.test(name)) {
    const given = operands(args, VALUES);
    const isPatternGiven = has(/^(?:-[a-zA-Z]*[ef]|--regexp|--file|--files)(?:=|$)/);
    const roots = (isPatternGiven ? given : given.slice(1)).map(({ text }) => text);
    return roots.length > 0 ? roots : piped ? [] : ['.'];
  }
  if (COLLECTS.test(name) || (/^(?:g?cp|scp)$/.test(name) && has(/^-[a-zA-Z]*[rRa]|^--(?:recursive|archive)$/)) || (/^(?:g?ls|eza|exa)$/.test(name) && has(/^-[a-zA-Z]*R|^--(?:recursive|tree)$/))) {
    const given = args.filter((word) => !isOption(word)).map(({ text }) => text);
    // "ls -R" without anything looks where it is.
    return given.length === 0 && /ls$|^e[xz]a$/.test(name) ? ['.'] : given;
  }
  // A link to a home directory is a harmless name for all of it.
  if (/^g?ln$/.test(name)) return args.filter((word) => !isOption(word)).map(({ text }) => text);
  return [];
}
