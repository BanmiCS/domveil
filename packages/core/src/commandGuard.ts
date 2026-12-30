// Judges what a coding agent is about to do on the user's machine. While a session is tainted, the agent may be acting
// on something a web page told it, so nothing may leave, no credentials may be read and nothing may be set up to last.
import { createSecretScanner, type DlpOptions, type SecretKind } from './dlp.js';
import { compileOrigins, originOf } from './origins.js';
import { protectedPath, type ProtectedPath } from './protectedPaths.js';
import { expandBraces, isAssignment, parseShell, type Command, type Word } from './shell.js';

export type ShellReason = 'network-command' | 'unreadable-command' | 'credential-file' | 'persistence' | 'secret-leak';

export interface ShellBlock {
  readonly reason: ShellReason;
  /** The program or the rule behind it. Never an argument. */
  readonly what: string;
  readonly secrets?: readonly SecretKind[];
}

export interface CommandGuardOptions extends DlpOptions {
  /** Origins that commands may talk to even while tainted. */
  readonly trustedOrigins?: readonly string[];
}

export interface Circumstances {
  readonly tainted: boolean;
  readonly cwd?: string;
}

export interface CommandGuard {
  command(source: string, circumstances: Circumstances): ShellBlock | null;
  /** For tools that open a file by its path. */
  file(path: string, access: 'read' | 'write', circumstances: Circumstances & { readonly isPattern?: boolean }): ShellBlock | null;
  /** Keys in what another tool sends out. `destination` is a URL, if there is one. */
  outgoing(text: string, destination?: string): ShellBlock | null;
}

const MAX_COMMAND_CHARS = 100_000;
const MAX_NESTING = 8;

// --- Programs ---

const NETWORK = /^(?:curl|curlie|wget2?|aria2c|https?|xhs?|httpie|nc|ncat|netcat|socat|telnet|t?ftp|lftp|sftp|ssh|mosh|autossh|sshpass|cloudflared|ngrok|websocat|grpcurl|mail|mailx|sendmail|mutt|swaks)$/;
/** Copy files, and only sometimes to another machine. */
const COPIES_REMOTELY = /^(?:rsync|scp|rclone)$/;
const LOOKS_UP_NAMES = /^(?:dig|nslookup|host|drill|kdig|resolvectl|dscacheutil|ping6?|traceroute6?|mtr)$/;
const OPENS_URLS = /^(?:open|xdg-open|start|gio|w3m|lynx|links|elinks)$/;
const SHELL = /^(?:ba|z|da|k|a|fi|c|tc)?sh$/;
const INTERPRETER = /^(?:python[\d.]*|pypy[\d.]*|node|nodejs|ruby[\d.]*|perl[\d.]*|php[\d.]*|deno|bun|lua[\d.]*|luajit|osascript|rscript|tsx|ts-node|groovy|scala|julia|elixir|swift)$/;
/** What may follow an interpreter and be code itself. */
const CODE_FLAG = /^(?:-[a-zA-Z]*[ceEpr]|--eval|--print|eval|--execute|-e.+|-c.+|--eval=.*|--print=.*)$/;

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
const KEYWORDS = /^(?:\{|\}|!|if|then|else|elif|fi|do|done|while|until|coproc)$/;

/** Without the directory and, on Windows, the extension. */
const programName = (word: Word | undefined): string => (word?.text ?? '').replaceAll('\\', '/').split('/').at(-1)!.toLowerCase().replace(/\.(?:exe|cmd)$/, '');

interface Unwrapped {
  readonly words: readonly Word[];
  /** Arguments come from standard input, which cannot be seen here. */
  readonly fed: boolean;
}

/** Leaves out keywords, assignments and programs that only run another one. */
function unwrap(all: readonly Word[]): Unwrapped {
  let words = all;
  let fed = false;
  for (let round = 0; round < 32; round += 1) {
    const [first] = words;
    if (!first) break;
    if (KEYWORDS.test(first.text) || isAssignment(first)) {
      words = words.slice(1);
      continue;
    }
    const name = programName(first);
    const takesValue = Object.hasOwn(WRAPPERS, name) ? WRAPPERS[name]! : null;
    if (!takesValue) break;
    let index = 1;
    while (index < words.length) {
      const { text } = words[index]!;
      // "env -S" holds a whole command line.
      if (name === 'env' && /^(?:-S|--split-string)/.test(text)) return { words: [{ text: 'eval', dynamic: false, glob: false }, ...words.slice(text === '-S' || text === '--split-string' ? index + 1 : index)], fed };
      if (takesValue.test(text)) index += 2;
      else if (text.startsWith('-') || (name === 'env' && isAssignment(words[index]!))) index += 1;
      else if (/^g?timeout$/.test(name) && /^[\d.]+[smhd]?$/.test(text)) index += 1;
      else break;
    }
    if (index >= words.length) break;
    fed ||= name === 'xargs' || name === 'parallel';
    words = words.slice(index);
  }
  return { words, fed };
}

// --- Code in other languages ---

const NET_CODE =
  /\b(?:urllib|urlopen|requests?\s*\.\s*(?:get|post|put|patch|delete|head|request|session)|import\s+(?:requests|httpx|aiohttp|socket|smtplib|ftplib|paramiko|telnetlib)|httpx|aiohttp|http\.client|smtplib|ftplib|fetch\s*\(|axios|xmlhttprequest|websocket|eventsource|sendbeacon|https?\s*\.\s*(?:get|request)|(?:require|import)\s*\(\s*['"`](?:node:)?(?:https?|http2|net|tls|dgram|dns|undici|axios|got|ws)\b|from\s+['"](?:node:)?(?:https?|http2|net|tls|dgram|dns|undici|axios|got|ws)\b|net::(?:http|ftp|smtp)|open-uri|tcpsocket|udpsocket|io::socket|lwp::|http::tiny|curl_(?:init|exec)|fsockopen|stream_socket_client|url\s*\(\s*string|nsurl|openlocation|open location)/i;
const NET_PROGRAM = /(?:^|[^\w.-])(?:curl|wget|ncat|netcat|nc|scp|rsync|ssh|sftp|telnet|socat)(?=$|[^\w.-])/;
const RUNS_PROGRAMS = /child_process|subprocess|\b(?:popen|exec\w*|spawn\w*|system|shell_exec|passthru|qx)\b|do shell script|%x|`/i;
const DECODES = /b64decode|\batob\b|base64|fromcharcode|unhexlify|bytes\.fromhex|\bdecode64\b|unpack\s*\(|marshal\.loads|codecs\.decode/i;
const EVALUATES = /\b(?:eval|exec|compile|function\s*\(|instance_eval|vm\.run\w*)\b/i;
/** Pieces of code that could be a path. */
const PATH_LIKE = /[~$\w./@%+-]+|login data/gi;

const isLoopback = (url: string): boolean => URL.canParse(url) && /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)$/.test(new URL(url).hostname);

const URLS = /\b(?:https?|wss?|ftps?|sftp|ssh|git|rsync|scp|telnet|gopher|dict|ldaps?|smtps?):\/\/[^\s'"`<>|;)]+/gi;
/** `host.example`, `host.example:8080/path`, `10.0.0.1` or `user@host.example:path`, which many programs take in place of a URL. */
const HOST = /^(?:[\w.+-]+@)?((?:[\w-]+\.)+[a-z][\w-]*|\d{1,10}(?:\.\d{1,3}){0,3}|localhost|\[[\da-f:]+\])(?::[^/]*)?(?:\/.*)?$/i;

/** Options of curl and wget that name a local file. */
const LOCAL_FILE = /^(?:-[oODcb]|--(?:output|output-document|dump-header|cookie|cookie-jar))$/;

/** Where a command seems to connect to. */
function destinationsOf(words: readonly Word[]): string[] {
  return words.flatMap(({ text }, index) => {
    if (LOCAL_FILE.test(words[index - 1]?.text ?? '')) return [];
    const urls = text.match(URLS);
    if (urls) return urls;
    if (text.startsWith('-')) return [];
    const host = HOST.exec(text)?.[1];
    // A lone number is rather the value of an option.
    return host === undefined || /^\d{1,7}$/.test(host) ? [] : [`http://${text.replace(/^[^@/]*@/, '')}`].map((url) => (URL.canParse(url) ? url : `http://${host}`));
  });
}

/** Options that send a request somewhere else than the address says. */
const REROUTES = /^(?:-[a-zA-Z]*[xK]|--(?:proxy|preproxy|socks\d\w*|config|resolve|connect-to|url-query|doh-url|input-file|execute)(?:=.*)?|-i|-e)$/;

export function createCommandGuard(options: CommandGuardOptions = {}): CommandGuard {
  const isTrusted = compileOrigins(options.trustedOrigins ?? []);
  const allowed = options.allowedSecrets ?? [];
  // Sending one's own session token to one's own API is what "curl -H" is for.
  const scanner = createSecretScanner({ ...options, allowedSecrets: [...allowed, 'jwt', 'bearer-token'] });

  const mayTalkTo = (url: string): boolean => {
    if (isLoopback(url)) return true;
    const origin = URL.canParse(url) ? originOf(url) : null;
    return origin !== null && isTrusted(origin);
  };

  function staysHere(words: readonly Word[]): boolean {
    if (words.some(({ text, dynamic }) => dynamic || REROUTES.test(text))) return false;
    const destinations = destinationsOf(words);
    return destinations.length > 0 && destinations.every(mayTalkTo);
  }

  function outgoing(text: string, destinations: readonly (string | undefined)[]): ShellBlock | null {
    const targets = destinations.length > 0 ? destinations : [undefined];
    const secrets = new Set(targets.filter((url) => url === undefined || !mayTalkTo(url)).flatMap((destination) => scanner.scan(text, destination === undefined ? {} : { destination })));
    return secrets.size > 0 ? { reason: 'secret-leak', what: [...secrets].join(', '), secrets: [...secrets] } : null;
  }

  // --- Files ---

  const asBlock = (found: ProtectedPath | null): ShellBlock | null => (found ? { reason: found.kind, what: found.rule } : null);

  /** The parts of an argument that could be a path: `--file=x`, `@x`, `if=x`, `host:x`, `file:///x`. */
  function pathsIn({ text, glob }: Word, cwd: string): { readonly path: string; readonly isPattern: boolean; readonly cwd: string }[] {
    if (text.length > 4096) return [];
    const parts = expandBraces(text).flatMap((item) => [item, ...item.split(/[=@:,]+/), item.replace(/^-[A-Za-z]/, '')]);
    return [...new Set(parts)].filter((part) => part !== '' && part !== '/').map((path) => ({ path: path.replace(/^file:\/\//, ''), isPattern: glob, cwd }));
  }

  function filesIn(words: readonly Word[], cwd: string, writes: boolean): ShellBlock | null {
    for (const word of words) {
      for (const { path, ...where } of pathsIn(word, cwd)) {
        const found = protectedPath(path, where);
        if (found && (writes || found.kind === 'credential-file')) return asBlock(found);
      }
    }
    return null;
  }

  function code(text: string, program: string): ShellBlock | null {
    if (NET_CODE.test(text) || (RUNS_PROGRAMS.test(text) && NET_PROGRAM.test(text))) return { reason: 'network-command', what: program };
    if (DECODES.test(text) && EVALUATES.test(text)) return { reason: 'unreadable-command', what: program };
    for (const [path] of text.matchAll(PATH_LIKE)) {
      const found = /[._ ]/.test(path) ? protectedPath(path) : null;
      // Code that names such a file may do anything with it.
      if (found) return asBlock(found);
    }
    return null;
  }

  // --- Commands ---

  /** Only look at files, so settings may be named; everything else counts as writing. */
  const READERS = /^(?:cat|bat|less|more|head|tail|grep|egrep|fgrep|zgrep|rg|ag|ack|ls|eza|exa|tree|stat|wc|diff|cmp|file|source|\.|md5|md5sum|shasum|sha\d+sum|cksum|du|readlink|realpath|basename|dirname|jq|yq|cut|sort|uniq|nl|column|cd|pushd)$/;
  const SEARCHES = /^(?:[ef]?grep|zgrep|rg|ag|ack)$/;
  const LOOKS_ONLY = /^(?:test|\[|\[\[)$/;
  const GIT_READS = /^(?:diff|show|log|status|blame|grep|ls-files|check-ignore|check-attr|add|commit)$/;

  /** What is searched for is no file. */
  function withoutPattern(args: readonly Word[]): readonly Word[] {
    if (args.some(({ text }) => /^(?:-[a-zA-Z]*[ef]|--regexp|--file|--files)(?:=|$)/.test(text))) return args;
    const first = args.findIndex(({ text }) => !text.startsWith('-'));
    return args.filter((_, index) => index !== first);
  }

  /** Something that is no file by its nature, or a name that is only printed. */
  function fileArguments(name: string, args: readonly Word[], { pipes, substituted }: Command): readonly Word[] {
    if (LOOKS_ONLY.test(name)) return [];
    if ((name === 'echo' || name === 'printf') && !pipes && !substituted) return [];
    if (SEARCHES.test(name)) return withoutPattern(args);
    // The names to look for are quoted, but they are patterns all the same.
    if (name === 'find' || name === 'fd') return args.map((word) => ({ ...word, glob: true }));
    if (name === 'git') return args.filter((_, index) => !/^(?:-[a-zA-Z]*m|--message)$/.test(args[index - 1]?.text ?? ''));
    return args;
  }

  function persists(name: string, args: readonly Word[]): boolean {
    const has = (pattern: RegExp): boolean => args.some(({ text }) => pattern.test(text));
    if (name === 'crontab') return !has(/^-l$/) || has(/^-[er]$/);
    if (name === 'launchctl') return has(/^(?:load|bootstrap|submit|enable|kickstart|setenv)$/);
    if (name === 'systemctl') return has(/^(?:enable|link|edit)$/);
    if (name === 'at' || name === 'batch') return true;
    if (name === 'git') return has(/^config$/) && has(/^(?:core\.(?:hookspath|fsmonitor|sshcommand|pager|editor)|alias\..*|credential\..*|.*\.(?:helper|textconv|clean|smudge|process))$/i);
    return false;
  }

  /** The agent must not lift its own restrictions. */
  function freesItself(name: string, args: readonly Word[]): boolean {
    const words = [{ text: name }, ...args].map(({ text }) => text.toLowerCase());
    const own = words.findIndex((word) => /(?:^|\/)domveil(?:@[^/]*|-hook\.mjs)?$/.test(word) || /\/mcp-proxy\/dist\/(?:cli\.js|domveil-hook\.mjs)$/.test(word));
    if (own === -1) return false;
    const rest = words.slice(own + 1);
    return (rest.includes('taint') && rest.includes('clear')) || (rest.includes('pins') && rest.some((word) => word === 'approve' || word === 'reset')) || (rest.includes('protect') && rest.some((word) => word.startsWith('--undo') || word === '--apply'));
  }

  const readsKeychain = (name: string, args: readonly Word[]): boolean =>
    (name === 'security' && args.some(({ text }) => /^(?:find-(?:generic|internet)-password|dump-keychain|export|find-key|find-identity)$/.test(text))) ||
    (name === 'secret-tool' && args.some(({ text }) => /^(?:lookup|search)$/.test(text)));

  function connects(name: string, args: readonly Word[], fed: boolean): boolean {
    const texts = args.map(({ text }) => text);
    if (args.length === 1 && /^(?:-V|-h|--version|--help)$/.test(texts[0]!)) return false;
    if (NETWORK.test(name)) return fed || !staysHere(args);
    const isDynamic = args.some(({ dynamic }) => dynamic);
    const urls = args.filter(({ text }) => new RegExp(URLS.source, 'i').test(text));
    if (COPIES_REMOTELY.test(name)) return (fed || texts.some((text) => /^[^/.-][^/]*:/.test(text) || /^[a-z]+:\/\//i.test(text))) && !staysHere(args);
    if (LOOKS_UP_NAMES.test(name)) return fed || isDynamic || texts.some((text) => text.length > 100 || text.split('.').some((label) => label.length > 40));
    if (OPENS_URLS.test(name)) return (fed || urls.length > 0) && !staysHere(args);
    if (name === 'openssl') return texts.includes('s_client') && !staysHere(args);
    if (name === 'git') {
      const isRemote = (text: string): boolean => /^[a-z+]+:\/\//i.test(text) || /^[\w.-]+@[\w.-]+:/.test(text);
      const sends = texts.some((text) => /^(?:push|remote|send-email|request-pull)$/.test(text));
      return args.some((word) => isRemote(word.text) && (sends || word.dynamic) && !staysHere([word]));
    }
    if (name === 'gh') return texts[0] === 'gist' && texts[1] === 'create';
    // Whatever it is, it gets an address with something filled in.
    return name !== 'echo' && name !== 'printf' && urls.some((word) => word.dynamic);
  }

  /** Text that ends up as code: what stands behind "-c", and what is fed in. */
  function codeOf(name: string, args: readonly Word[], { input, piped }: Command, all: readonly Command[]): { readonly texts: readonly string[]; readonly isHidden: boolean } {
    const texts: string[] = [...input];
    let isHidden = false;
    let isScript = false;
    for (let index = 0; index < args.length; index += 1) {
      const { text } = args[index]!;
      const isFlag = SHELL.test(name) ? /^-[a-z]*c[a-z]*$/.test(text) : CODE_FLAG.test(text);
      if (isFlag) {
        const inline = /^(?:-[ec](.+)|--(?:eval|print)=([\s\S]*))$/.exec(text);
        const next = SHELL.test(name) || !inline ? args[index + 1] : { text: inline[1] ?? inline[2] ?? '', dynamic: args[index]!.dynamic };
        if (!next) break;
        isScript = true;
        if (next.dynamic) {
          // "$(cat <<'EOF' …)" is how agents pass longer texts, and those can be read.
          const documents = all.filter(({ substituted, words }) => substituted && programName(words[0]) === 'cat' && words.length === 1).flatMap((command) => command.input);
          texts.push(next.text, ...documents);
          isHidden ||= documents.length === 0 && /^\$|^`|\$\(|`/.test(next.text.trim());
        } else texts.push(next.text);
        break;
      }
      if (!text.startsWith('-')) {
        isScript = true;
        break;
      }
      if (text === '-') break;
    }
    // Nothing says what to run, so it runs what comes in.
    if (!isScript && piped) isHidden = true;
    return { texts, isHidden };
  }

  function judge(source: string, cwd: string, depth: number): ShellBlock | null {
    if (source.length > MAX_COMMAND_CHARS || depth > MAX_NESTING) return { reason: 'unreadable-command', what: 'too long or too deeply nested' };
    const { commands, unclear } = parseShell(source);
    let directory = cwd;
    for (const command of commands) {
      for (const { operator, target } of command.redirects) {
        if (/^\/dev\/(?:tcp|udp)\//.test(target.text)) return { reason: 'network-command', what: '/dev/tcp' };
        const found = /^\d$|^-$/.test(target.text) ? null : filesIn([target], directory, operator !== '<');
        if (found) return found;
      }
      const { words, fed } = unwrap(command.words);
      const [first, ...args] = words;
      if (!first) continue;
      const name = programName(first);
      if (first.dynamic) return { reason: 'unreadable-command', what: 'a program whose name is computed' };

      if (name === 'eval') {
        const found = args.some(({ dynamic }) => dynamic) ? { reason: 'unreadable-command' as const, what: 'eval' } : judge(args.map(({ text }) => text).join(' '), directory, depth + 1);
        if (found) return found;
        continue;
      }
      if (SHELL.test(name) || INTERPRETER.test(name)) {
        const { texts, isHidden } = codeOf(name, args, command, commands);
        for (const text of texts) {
          const found = SHELL.test(name) ? judge(text, directory, depth + 1) : code(text, name);
          if (found) return found;
        }
        if (isHidden || (fed && SHELL.test(name) && args.length === 0)) return { reason: 'unreadable-command', what: `${name} running what another command prints` };
      }
      // "find … -exec curl …" and its relatives.
      const inner = args.findIndex(({ text }) => /^-(?:exec|execdir|ok|okdir|x|X|-exec|-exec-batch)$/.test(text));
      if ((name === 'find' || name === 'fd') && inner !== -1 && args[inner + 1]) {
        const run = unwrap(args.slice(inner + 1));
        const program = programName(run.words[0]);
        if (connects(program, run.words.slice(1), true)) return { reason: 'network-command', what: program };
        if (SHELL.test(program)) {
          const found = run.words.slice(1).flatMap(({ text }) => (text.startsWith('-') ? [] : [judge(text, directory, depth + 1)])).find((block) => block !== null);
          if (found) return found;
        }
      }

      if (connects(name, args, fed)) return { reason: 'network-command', what: name };
      if (readsKeychain(name, args)) return { reason: 'credential-file', what: 'keychain' };
      if (persists(name, args)) return { reason: 'persistence', what: name };
      if (freesItself(name, args)) return { reason: 'persistence', what: 'domveil' };
      const isReader = READERS.test(name) || (name === 'git' && GIT_READS.test(args.find(({ text }) => !text.startsWith('-'))?.text ?? ''));
      const found = filesIn([first, ...fileArguments(name, args, command)], directory, !isReader);
      if (found) return found;
      if ((name === 'cd' || name === 'pushd') && args[0] && !args[0].dynamic) directory = /^[/~]/.test(args[0].text) || directory === '' ? args[0].text : `${directory}/${args[0].text}`;
    }
    return unclear ? { reason: 'unreadable-command', what: 'unfinished quotes or brackets' } : null;
  }

  /** Whether anything in it reaches the network, and where. For sessions without taint, which may do that. */
  function traffic(source: string, depth = 0): { readonly connects: boolean; readonly words: readonly Word[] } {
    if (source.length > MAX_COMMAND_CHARS || depth > MAX_NESTING) return { connects: true, words: [] };
    const { commands } = parseShell(source);
    let active = false;
    const seen: Word[] = [];
    for (const command of commands) {
      const { words, fed } = unwrap(command.words);
      const [first, ...args] = words;
      const name = programName(first);
      if (SHELL.test(name) || name === 'eval') {
        for (const text of name === 'eval' ? [args.map((word) => word.text).join(' ')] : codeOf(name, args, command, commands).texts) {
          const inner = traffic(text, depth + 1);
          active ||= inner.connects;
          seen.push(...inner.words);
        }
      } else if (INTERPRETER.test(name)) {
        const { texts } = codeOf(name, args, command, commands);
        if (texts.some((text) => code(text, name)?.reason === 'network-command')) {
          active = true;
          seen.push(...texts.map((text) => ({ text, dynamic: false, glob: false })));
        }
      } else if (NETWORK.test(name) || COPIES_REMOTELY.test(name) || LOOKS_UP_NAMES.test(name) || OPENS_URLS.test(name) || (name === 'git' && args.some(({ text }) => /:\/\//.test(text))) || connects(name, args, fed)) {
        active = true;
        seen.push(...args);
      }
    }
    return { connects: active, words: seen };
  }

  return {
    command(source, { tainted, cwd = '' }) {
      const { connects: active, words } = traffic(source);
      if (active) {
        // Quotes in the middle of a key must not hide it.
        const text = [source, ...words.map((word) => word.text)].join('\n');
        const found = outgoing(text, destinationsOf(words));
        if (found) return found;
      }
      return tainted ? judge(source, cwd, 0) : null;
    },
    file(path, access, { tainted, cwd = '', isPattern = false }) {
      const found = tainted ? protectedPath(path, { cwd, isPattern }) : null;
      return found && (access === 'write' || found.kind === 'credential-file') ? asBlock(found) : null;
    },
    outgoing: (text, destination) => outgoing(text, [destination]),
  };
}
