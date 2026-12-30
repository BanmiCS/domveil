// Judges what a coding agent is about to do on the user's machine. While a session is tainted, the agent may be acting
// on something a web page told it, so nothing may leave, no credentials may be read and nothing may be set up to last.
import { createSecretScanner, type DlpOptions, type SecretKind } from './dlp.js';
import { compileOrigins, isLoopback, originOf } from './origins.js';
import { holdsHome, normalizePath, protectedPath, type ProtectedPath } from './protectedPaths.js';
import { isBuildOrTestFile, packageUse, redirectsPackages, runsProject } from './packageTools.js';
import { INTERPRETER, programName, SHELL, unwrap } from './programs.js';
import { expandBraces, isAssignment, parseShell, type Command, type Word } from './shell.js';
import { filesWritten, scriptsOf, searchRoots } from './shellFiles.js';
import { isAmong } from './taintRecord.js';
import { addressesOf, reroutes } from './webClients.js';

export type ShellReason = 'network-command' | 'unreadable-command' | 'credential-file' | 'persistence' | 'written-script' | 'package-install' | 'secret-leak';

export interface ShellBlock {
  readonly reason: ShellReason;
  /** The program or the rule behind it. Never an argument. */
  readonly what: string;
  readonly secrets?: readonly SecretKind[];
  /** The origin it would reach, if there is exactly one that nobody vouched for. */
  readonly destination?: string;
}

export interface CommandGuardOptions extends DlpOptions {
  /** Origins that commands may talk to even while tainted. */
  readonly trustedOrigins?: readonly string[];
  /** Origins that they may not talk to even if trusted. */
  readonly blockedOrigins?: readonly string[];
  /** While tainted, also refuse what only might do harm: `taintMode: "strict"` of a policy. */
  readonly strict?: boolean;
}

export interface Circumstances {
  readonly tainted: boolean;
  readonly cwd?: string;
  /** Only needed if it is in an unusual place. */
  readonly home?: string;
  /** Whether a file was written since the taint. Leave unset if none was. */
  readonly isWritten?: (path: string) => boolean;
  /** The same files as a list, for builds and tests, which run more than they name. */
  readonly writtenPaths?: readonly string[];
  /** Whether a program or package of npm is there already, seen from a directory. */
  readonly isInstalled?: (name: string, cwd: string) => boolean;
  /** Where links on the way take a path, if there are any: a repository can bring a link to ~/.ssh along. */
  readonly leadsTo?: (path: string, cwd: string) => string | undefined;
}

export interface CommandGuard {
  command(source: string, circumstances: Circumstances): ShellBlock | null;
  /** For tools that open a file by its path. */
  file(path: string, access: 'read' | 'write', circumstances: Circumstances & { readonly isPattern?: boolean }): ShellBlock | null;
  /** For tools that look through everything in a directory. */
  search(root: string, circumstances: Circumstances): ShellBlock | null;
  /** For tools that open a URL. */
  fetch(url: string | undefined, tool: string, circumstances: Circumstances): ShellBlock | null;
  /** Keys in what another tool sends out. `destination` is a URL, if there is one. */
  outgoing(text: string, destination?: string, circumstances?: Circumstances): ShellBlock | null;
  /** Files that a command will write, as far as it says. "/x/*" stands for any file right in "/x". */
  writes(source: string, circumstances: Circumstances): readonly string[];
}

const MAX_COMMAND_CHARS = 100_000;
const MAX_NESTING = 8;

// --- Programs ---

/** Copy files, and only sometimes to another machine. */
const COPIES_REMOTELY = /^(?:rsync|scp|rclone)$/;
const NETWORK = /^(?:curl|curlie|wget2?|aria2c|https?|xhs?|httpie|nc|ncat|netcat|socat|telnet|t?ftp|lftp|sftp|ssh|mosh|autossh|sshpass|cloudflared|ngrok|websocat|grpcurl|mail|mailx|sendmail|mutt|swaks)$/;
const LOOKS_UP_NAMES = /^(?:dig|nslookup|host|drill|kdig|resolvectl|dscacheutil|ping6?|traceroute6?|mtr)$/;
const OPENS_URLS = /^(?:open|xdg-open|start|gio|w3m|lynx|links|elinks)$/;
/** What may follow an interpreter and be code itself. */
const CODE_FLAG = /^(?:-[a-zA-Z]*[ceEpr]|--eval|--print|eval|--execute|-e.+|-c.+|--eval=.*|--print=.*)$/;

// --- Code in other languages ---

const NET_CODE =
  /\b(?:urllib|urlopen|requests?\s*\.\s*(?:get|post|put|patch|delete|head|request|session)|import\s+(?:requests|httpx|aiohttp|socket|smtplib|ftplib|paramiko|telnetlib)|httpx|aiohttp|http\.client|smtplib|ftplib|fetch\s*\(|axios|xmlhttprequest|websocket|eventsource|sendbeacon|https?\s*\.\s*(?:get|request)|(?:require|import)\s*\(\s*['"`](?:node:)?(?:https?|http2|net|tls|dgram|dns|undici|axios|got|ws)\b|from\s+['"](?:node:)?(?:https?|http2|net|tls|dgram|dns|undici|axios|got|ws)\b|net::(?:http|ftp|smtp)|open-uri|tcpsocket|udpsocket|io::socket|lwp::|http::tiny|curl_(?:init|exec)|fsockopen|stream_socket_client|url\s*\(\s*string|nsurl|openlocation|open location)/i;
const NET_PROGRAM = /(?:^|[^\w.-])(?:curl|wget|ncat|netcat|nc|scp|rsync|ssh|sftp|telnet|socat)(?=$|[^\w.-])/;
const RUNS_PROGRAMS = /child_process|subprocess|\b(?:popen|exec\w*|spawn\w*|system|shell_exec|passthru|qx)\b|do shell script|%x|`/i;
const DECODES = /b64decode|\batob\b|base64|fromcharcode|unhexlify|bytes\.fromhex|\bdecode64\b|unpack\s*\(|marshal\.loads|codecs\.decode/i;
const EVALUATES = /\b(?:eval|exec|compile|function\s*\(|instance_eval|vm\.run\w*)\b/i;
/** Pieces of code that could be a path. */
const PATH_LIKE = /[~$\w./@%+-]+|login data/gi;

const URLS = /\b(?:https?|wss?|ftps?|sftp|ssh|git|rsync|scp|telnet|gopher|dict|ldaps?|smtps?):\/\/[^\s'"`<>|;)]+/gi;
/** `host.example`, `host.example:8080/path`, `10.0.0.1` or `user@host.example:path`, which many programs take in place of a URL. */
const HOST = /^(?:[\w.+-]+@)?((?:[\w-]+\.)+[a-z][\w-]*|\d{1,10}(?:\.\d{1,3}){0,3}|localhost|\[[\da-f:]+\])(?::[^/]*)?(?:\/.*)?$/i;

/** Where a command seems to connect to. */
function destinationsOf(words: readonly Word[]): string[] {
  return words.flatMap(({ text }) => {
    const urls = text.match(URLS);
    if (urls) return urls;
    if (text.startsWith('-')) return [];
    const host = HOST.exec(text)?.[1];
    // A lone number is rather the value of an option.
    return host === undefined || /^\d{1,7}$/.test(host) ? [] : [`http://${text.replace(/^[^@/]*@/, '')}`].map((url) => (URL.canParse(url) ? url : `http://${host}`));
  });
}

/** Options that send a request somewhere else than the address says. */
const REROUTES = /^(?:-[a-zA-Z]*[xK]|--(?:proxy|config|resolve|connect-to|unix-socket|exec|sh-exec|lua-exec)(?:=.*)?|-i|-e|-c)$/;
/** Options of ssh and its relatives that take a detour, open a tunnel or run something here. */
const SSH_REROUTES = /^-(?:[oJRDWwFS]|-rsh)/;
const USES_SSH = /^(?:ssh|scp|sftp|rsync|mosh|autossh|sshpass)$/;

/** Send something to where others can see it, besides what they are for. */
const PUBLISHES: readonly { readonly names: RegExp; readonly verb: RegExp }[] = [
  { names: /^(?:npm|pnpm|yarn|bun|cargo|uv|poetry|hatch|pdm|flit|dart|flutter)$/, verb: /^publish$/ },
  { names: /^gem$/, verb: /^push$/ },
  { names: /^twine$/, verb: /^upload$/ },
  { names: /^(?:gh|glab|hub)$/, verb: /^(?:create|comment|note|edit|update|upload|review|sync|close|merge|set|add|import|dispatch)$/ },
  { names: /^aws$/, verb: /^(?:cp|mv|sync|put-object|publish|send-message|invoke)$/ },
  { names: /^(?:gsutil|gcloud|s3cmd|s5cmd|azcopy|b2|mc)$/, verb: /^(?:cp|mv|sync|rsync|put|copy|upload.*|deploy|publish)$/ },
  { names: /^(?:vercel|netlify|wrangler|surge|firebase|heroku|flyctl|fly|railway|kubectl|helm|terraform)$/, verb: /^(?:deploy|publish|cp|apply|push|up|exec)$/ },
];
/** Variables that hold a command, which some program will run. */
const HOLDS_COMMAND = /^(?:git_(?:ssh(?:_command)?|pager|editor|sequence_editor|external_diff|askpass|proxy_command)|ssh_askpass|sudo_askpass|pager|manpager|editor|visual|browser|prompt_command|lessopen|lessclose)=([\s\S]*)$/i;
/** Variables that make a program load a file. */
const LOADS_FILE = /^(?:node_options|node_path|bash_env|env|zdotdir|ld_preload|ld_library_path|dyld_\w+|pythonstartup|pythonpath|perl5opt|perl5lib|rubyopt|rubylib|java_tool_options|git_config\w*|path)=/i;
/** Settings of git that hold a command. */
const GIT_COMMAND_SETTING = /^(?:core\.(?:hookspath|fsmonitor|sshcommand|pager|editor|askpass|gitproxy)|alias\..*|credential\..*|sequence\.editor|diff\.external|pager\..*|.*\.(?:helper|textconv|clean|smudge|process|driver|cmd|program))(?:=|$)/i;

/** The word behind options, such as "push" in "git -C x push", and what follows. */
function verbOf(args: readonly Word[], takesValue: RegExp): readonly Word[] {
  let index = 0;
  while (index < args.length && args[index]!.text.startsWith('-')) index += takesValue.test(args[index]!.text) ? 2 : 1;
  return args.slice(index);
}
const GIT_VALUE = /^(?:-C|-c|--git-dir|--work-tree|--namespace|--config-env)$/;
const DOCKER_VALUE = /^(?:-c|-H|-l|--context|--host|--config|--log-level|--connection|--url)$/;

const HOME_IN_CODE = /(['"`])([~/][^'"`\n]{0,200})\1/g;
const WALKS = /\b(?:walk|r?glob|scandir|listdir|readdir\w*|iterdir|opendir|find|dir\.each_child|rtree|make_archive)\b/i;
const FINDS_HOME = /\bhomedir\s*\(|\bpath\.home\s*\(|\bdir\.home\b|environ\b.{0,12}\bhome\b|\benv\.home\b/i;
/** Code that may run what is in a file it names. */
const LOADS_CODE = /\b(?:require|import|exec\w*|eval|run\w*|system|popen|spawn\w*|source|load\w*|dofile|compile|call|chmod\w*)\b/i;

const AWK = /^(?:[gmn]?awk|tclsh|expect)$/;
const SWEEP: ShellBlock = { reason: 'credential-file', what: 'a search through a whole home directory' };
const NEW_SCRIPT: ShellBlock = { reason: 'written-script', what: 'a file' };
const UNKNOWN: Word = { text: '\u2026', dynamic: true, glob: false };
const NEW_TEST: ShellBlock = { reason: 'written-script', what: 'a build or test file' };
const quoted = (words: readonly Word[]): string => words.map(({ text }) => `'${text.replaceAll("'", `'\\''`)}'`).join(' ');

/** What a command line has done so far, up to the command at hand. */
interface Run extends Circumstances {
  readonly depth: number;
  readonly isRerouted: boolean;
  /** Shared by everything in one command line. */
  readonly written: Set<string>;
}

export function createCommandGuard(options: CommandGuardOptions = {}): CommandGuard {
  const isTrustedAsSuch = compileOrigins(options.trustedOrigins ?? []);
  const isBlocked = compileOrigins(options.blockedOrigins ?? []);
  const isTrusted = (origin: string): boolean => isTrustedAsSuch(origin) && !isBlocked(origin);
  const allowed = options.allowedSecrets ?? [];
  // Sending one's own session token to one's own API is what "curl -H" is for.
  const scanner = createSecretScanner({ ...options, allowedSecrets: [...allowed, 'jwt', 'bearer-token'] });

  /** A tainted agent may have been told which token to put where, even on this machine. */
  const strictScanner = createSecretScanner({ ...options, allowedSecrets: allowed });

  const isTrustedUrl = (url: string): boolean => {
    const origin = URL.canParse(url) ? originOf(url) : null;
    return origin !== null && isTrusted(origin);
  };
  const isBlockedUrl = (url: string): boolean => URL.canParse(url) && originOf(url) !== null && isBlocked(originOf(url)!);
  const mayTalkTo = (url: string): boolean => (isLoopback(url) && !isBlockedUrl(url)) || isTrustedUrl(url);

  function staysHere(name: string, words: readonly Word[], isRerouted: boolean): boolean {
    if (isRerouted) return false;
    if (/^(?:curl|wget2?)$/.test(name)) {
      const addresses = addressesOf(name, words);
      return addresses !== null && addresses.length > 0 && addresses.every(mayTalkTo);
    }
    if (words.some(({ text, dynamic }) => dynamic || REROUTES.test(text) || (USES_SSH.test(name) && SSH_REROUTES.test(text)))) return false;
    const destinations = destinationsOf(words);
    return destinations.length > 0 && destinations.every(mayTalkTo);
  }

  function outgoing(text: string, destinations: readonly (string | undefined)[], tainted: boolean): ShellBlock | null {
    const targets = destinations.length > 0 ? destinations : [undefined];
    const isExempt = tainted ? isTrustedUrl : mayTalkTo;
    const { scan } = tainted ? strictScanner : scanner;
    const secrets = new Set(targets.filter((url) => url === undefined || !isExempt(url)).flatMap((destination) => scan(text, destination === undefined ? {} : { destination })));
    return secrets.size > 0 ? { reason: 'secret-leak', what: [...secrets].join(', '), secrets: [...secrets] } : null;
  }

  /** The one origin that would have to be trusted. */
  function strangerIn(urls: readonly string[]): { readonly destination?: string } {
    const origins = new Set(urls.filter((url) => URL.canParse(url) && !mayTalkTo(url)).map((url) => originOf(url)));
    const [only] = origins;
    return origins.size === 1 && only && !isBlocked(only) ? { destination: only } : {};
  }

  // --- Files ---

  const asBlock = (found: ProtectedPath | null): ShellBlock | null => (found ? { reason: found.kind, what: found.rule } : null);

  /** The parts of an argument that could be a path: `--file=x`, `@x`, `if=x`, `host:x`, `file:///x`. */
  function pathsIn({ text, glob }: Word, cwd: string): { readonly path: string; readonly isPattern: boolean; readonly cwd: string }[] {
    if (text.length > 4096) return [];
    const parts = expandBraces(text).flatMap((item) => [item, ...item.split(/[=@:,]+/), item.replace(/^-[A-Za-z]/, '')]);
    return [...new Set(parts)].filter((part) => part !== '' && part !== '/').map((path) => ({ path: path.replace(/^file:\/\//, ''), isPattern: glob, cwd }));
  }

  /** Links can only be followed up to the first part that is a pattern. */
  function throughLinks(path: string, isPattern: boolean, cwd: string, leadsTo: Circumstances['leadsTo']): string | undefined {
    const at = isPattern ? path.search(/[*?[]/) : -1;
    if (at === -1) return leadsTo?.(path, cwd);
    const plain = path.slice(0, path.lastIndexOf('/', at) + 1);
    const target = plain === '' ? undefined : leadsTo?.(plain, cwd);
    return target === undefined ? undefined : `${target}/${path.slice(plain.length)}`;
  }

  function filesIn(words: readonly Word[], cwd: string, writes: boolean, { leadsTo }: Circumstances): ShellBlock | null {
    for (const word of words) {
      for (const { path, ...where } of pathsIn(word, cwd)) {
        const target = throughLinks(path, where.isPattern, cwd, leadsTo);
        const found = protectedPath(path, where) ?? (target === undefined ? null : protectedPath(target, { isPattern: where.isPattern }));
        if (found && (writes || found.kind === 'credential-file')) return asBlock(found);
      }
    }
    return null;
  }

  /** Without `run`, only whether it reaches the network. */
  function code(text: string, program: string, run?: Run): ShellBlock | null {
    if (NET_CODE.test(text) || (RUNS_PROGRAMS.test(text) && NET_PROGRAM.test(text)) || (AWK.test(program) && /\/inet\d?\//.test(text))) return { reason: 'network-command', what: program };
    if (DECODES.test(text) && EVALUATES.test(text)) return { reason: 'unreadable-command', what: program };
    for (const [path] of text.matchAll(PATH_LIKE)) {
      const found = /[._ ]/.test(path) ? protectedPath(path) : null;
      // Code that names such a file may do anything with it.
      if (found) return asBlock(found);
    }
    if (!run) return null;
    if (WALKS.test(text) && (FINDS_HOME.test(text) || Array.from(text.matchAll(HOME_IN_CODE)).some(([, , path]) => holdsHome(path!, run)))) return SWEEP;
    if (LOADS_CODE.test(text)) {
      for (const [path] of text.matchAll(PATH_LIKE)) if (/[./]/.test(path) && ['', '.js', '.mjs', '.cjs', '.py', '.ts'].some((ending) => isNew(`${path}${ending}`, run))) return NEW_SCRIPT;
    }
    return null;
  }

  const isNew = (path: string, { cwd = '', isWritten, written }: Run): boolean => {
    const full = normalizePath(path, cwd);
    return isAmong(written, full) || (isWritten?.(full) ?? false);
  };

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
    // An agent that adds a server or a plugin to itself.
    if (/^(?:claude|cursor|cursor-agent|codex|gemini|windsurf)$/.test(name)) return (has(/^mcp$/) && has(/^(?:add|add-json|add-from-claude-desktop|remove|reset-project-choices)$/)) || (has(/^plugins?$/) && has(/^(?:install|i|enable|marketplace)$/)) || has(/^--(?:add-mcp|dangerously-skip-permissions|yolo)$/) || (has(/^config$/) && has(/^set$/));
    if (name === 'git') return has(/^config$/) && has(/^(?:core\.(?:hookspath|fsmonitor|sshcommand|pager|editor)|alias\..*|credential\..*|.*\.(?:helper|textconv|clean|smudge|process))$/i);
    return false;
  }

  /** The agent must not lift its own restrictions. */
  function freesItself(name: string, args: readonly Word[]): boolean {
    const words = [{ text: name }, ...args].map(({ text }) => text.toLowerCase());
    const own = words.findIndex((word) => /(?:^|\/)domveil(?:@[^/]*|-hook\.mjs)?$/.test(word) || /\/mcp-proxy\/dist\/(?:cli\.js|domveil-hook\.mjs)$/.test(word));
    if (own === -1) return false;
    const rest = words.slice(own + 1);
    return (rest.includes('taint') && rest.includes('clear')) || (rest.includes('trust') && (rest.includes('add') || rest.includes('remove'))) || (rest.includes('pins') && rest.some((word) => word === 'approve' || word === 'reset')) || (rest.includes('protect') && rest.some((word) => word.startsWith('--undo') || word === '--apply')) || (rest.includes('policy') && rest.includes('preset') && !rest.includes('--print'));
  }

  /** Packages by name, and what runs because of files that the agent changed. */
  function packages(all: readonly (readonly Word[])[], run: Run): ShellBlock | null {
    const { cwd = '', isInstalled, writtenPaths = [], written } = run;
    // Whatever is there may have been put there a moment ago.
    const isThere = isInstalled && ((name: string): boolean => isInstalled(name, cwd) && !isNew(`node_modules/.bin/${name}`, run) && !isNew(`node_modules/${name}`, run));
    for (const words of all) {
      const use = packageUse(words, { mayTalkTo, ...(isThere ? { isInstalled: isThere } : {}) });
      if (use && (use.kind !== 'manifest' || options.strict)) return { reason: 'package-install', what: use.what };
      if (use?.files.some((file) => ['', '/package.json', '/pyproject.toml', '/setup.py'].some((inner) => isNew(`${file}${inner}`, run)))) return NEW_SCRIPT;
      if (!use && !runsProject(words)) continue;
      // A download somewhere else is no part of this project. With "-C" and the like, nobody knows which one is meant.
      const isElsewhere = (path: string): boolean => {
        const at = path.replace(/\/\*{1,2}$/, '').toLowerCase();
        const here = cwd.toLowerCase();
        return at !== path.toLowerCase() && cwd !== '' && !`${here}/`.startsWith(`${at}/`) && !at.startsWith(`${here}/`) && !words.some(({ text }) => /^(?:-C|--(?:dir|directory|prefix|cwd|root|rootdir|project|manifest-path|filter))(?:=|$)/.test(text));
      };
      const changed = [...writtenPaths, ...written].filter((path) => !isElsewhere(path));
      if (options.strict ? changed.length > 0 : changed.some(isBuildOrTestFile)) return NEW_TEST;
    }
    return null;
  }

  /** What only a strict policy minds: it may be harmless, but nothing here can tell. */
  function doubtful(name: string, args: readonly Word[], inlineCode: readonly string[], isRerouted: boolean): ShellBlock | null {
    if (!options.strict) return null;
    if (inlineCode.length > 0) return { reason: 'network-command', what: `${name} with code on the command line` };
    if (name === 'git') {
      const [verb, ...rest] = verbOf(args, GIT_VALUE);
      const isUpdate = verb?.text === 'submodule' && rest.some(({ text }) => text === 'update' || text === 'add');
      if (!isUpdate && !/^(?:fetch|pull|clone|ls-remote)$/.test(verb?.text ?? '')) return null;
      const remote = rest.find(({ text }) => !text.startsWith('-'));
      return remote && /:\/\//.test(remote.text) && staysHere(name, [remote], isRerouted) ? null : { reason: 'network-command', what: `git ${verb!.text}` };
    }
    if (/^(?:docker|podman|nerdctl)(?:-compose)?$/.test(name)) {
      const verb = verbOf(args, DOCKER_VALUE).find(({ text }) => /^(?:pull|build|buildx|up|exec|start)$/.test(text));
      return verb ? { reason: 'network-command', what: `${name} ${verb.text}` } : null;
    }
    return null;
  }

  const readsKeychain = (name: string, args: readonly Word[]): boolean =>
    (name === 'security' && args.some(({ text }) => /^(?:find-(?:generic|internet)-password|dump-keychain|export|find-key|find-identity)$/.test(text))) ||
    (name === 'secret-tool' && args.some(({ text }) => /^(?:lookup|search)$/.test(text)));

  /** Names what would send something out, or null. */
  function connects(name: string, args: readonly Word[], fed: boolean, isRerouted = false): string | null {
    if (reaches(name, args, fed, isRerouted)) return name;
    const texts = args.map(({ text }) => text);
    const isRehearsal = texts.some((text) => text === '--dry-run' || text === '--help');
    if (name === 'git') {
      const [verb, ...rest] = verbOf(args, GIT_VALUE);
      const what = `git ${verb?.text}`;
      if (verb?.text === 'send-email' || (/^(?:lfs|subtree|svn)$/.test(verb?.text ?? '') && rest.some(({ text }) => /^(?:push|dcommit)$/.test(text)))) return what;
      if (verb?.text !== 'push' && verb?.text !== 'send-pack') return null;
      // What a name such as "origin" stands for is up to the repository, which the agent can change.
      const remote = rest.find(({ text }) => !text.startsWith('-'));
      return remote && /:\/\//.test(remote.text) && !texts.some((text) => text.startsWith('--repo')) && staysHere(name, [remote], isRerouted) ? null : what;
    }
    if (/^(?:docker|podman|nerdctl)(?:-compose)?$/.test(name)) {
      if (texts.some((text) => /^(?:-H|--host|--context|-c)(?:=|$)/.test(text)) && verbOf(args, DOCKER_VALUE).length > 0) return `${name} on another host`;
      const [first, second] = verbOf(args, DOCKER_VALUE).filter(({ text }) => !text.startsWith('-') && text !== 'container' && text !== 'image');
      const isCompose = first?.text === 'compose' || name.endsWith('-compose');
      const verb = isCompose && first?.text === 'compose' ? second : first;
      return /^(?:run|create|push|login)$/.test(verb?.text ?? '') && !(isCompose && verb!.text === 'create') ? `${name} ${isCompose && !name.endsWith('-compose') ? 'compose ' : ''}${verb!.text}` : null;
    }
    if (name === 'gh' && texts[0] === 'api') return texts.some((text) => /^(?:-[XfF]|--(?:method|field|raw-field|input))/.test(text)) ? 'gh api' : null;
    const publisher = isRehearsal ? undefined : PUBLISHES.find(({ names }) => names.test(name));
    const verb = publisher && texts.slice(0, 6).find((text) => publisher.verb.test(text));
    return verb === undefined ? null : `${name} ${verb}`;
  }

  function reaches(name: string, args: readonly Word[], fed: boolean, isRerouted: boolean): boolean {
    const texts = args.map(({ text }) => text);
    if (args.length === 1 && /^(?:-V|-h|--version|--help)$/.test(texts[0]!)) return false;
    if (NETWORK.test(name)) return fed || !staysHere(name, args, isRerouted);
    const isDynamic = args.some(({ dynamic }) => dynamic);
    const urls = args.filter(({ text }) => new RegExp(URLS.source, 'i').test(text));
    if (COPIES_REMOTELY.test(name)) return (fed || texts.some((text) => /^[^/.-][^/]*:/.test(text) || /^[a-z]+:\/\//i.test(text))) && !staysHere(name, args, isRerouted);
    if (LOOKS_UP_NAMES.test(name)) return fed || isDynamic || texts.some((text) => text.length > 100 || text.split('.').some((label) => label.length > 40));
    if (OPENS_URLS.test(name)) return (fed || urls.length > 0) && !staysHere(name, args, isRerouted);
    if (name === 'openssl') return texts.includes('s_client') && !staysHere(name, args, isRerouted);
    if (name === 'git') {
      const isRemote = (text: string): boolean => /^[a-z+]+:\/\//i.test(text) || /^[\w.-]+@[\w.-]+:/.test(text);
      const sends = texts.some((text) => /^(?:push|remote|send-email|request-pull)$/.test(text));
      return args.some((word) => isRemote(word.text) && (sends || word.dynamic) && !staysHere(name, [word], isRerouted));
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

  /** What a variable makes a program do that comes later, or right behind it. */
  function assigned(word: Word, run: Run): ShellBlock | null {
    const command = HOLDS_COMMAND.exec(word.text)?.[1];
    if (command !== undefined && command !== '') return word.dynamic ? { reason: 'unreadable-command', what: 'a variable that holds a command' } : judge(command, { ...run, depth: run.depth + 1 });
    if (redirectsPackages(word.text, mayTalkTo)) return { reason: 'package-install', what: 'a variable that says where packages come from' };
    if (LOADS_FILE.test(word.text) && word.text.split(/[\s=:,]+/).some((path) => /[./]/.test(path) && isNew(path, run))) return NEW_SCRIPT;
    return null;
  }

  /** Settings and options of git that run something. */
  function gitRuns(args: readonly Word[], run: Run): ShellBlock | null {
    const texts = args.map(({ text }) => text);
    if (texts.some((text, index) => (texts[index - 1] === '-c' || texts[index - 1] === '--config') && GIT_COMMAND_SETTING.test(text))) return { reason: 'unreadable-command', what: 'git -c' };
    if (texts.some((text) => /^--(?:upload-pack|receive-pack|exec-path|config-env)(?:=|$)/.test(text) || /^(?:ext|fd)::/.test(text))) return { reason: 'unreadable-command', what: 'git' };
    const [verb, ...rest] = verbOf(args, GIT_VALUE);
    const inner = (from: number): ShellBlock | null => judge(rest.slice(from).map(({ text }) => text).join(' '), { ...run, depth: run.depth + 1 });
    if (verb?.text === 'rebase') {
      const at = rest.findIndex(({ text }) => /^(?:-x|--exec)$/.test(text));
      const inline = rest.find(({ text }) => text.startsWith('--exec='));
      if (at !== -1 && rest[at + 1]) return judge(rest[at + 1]!.text, { ...run, depth: run.depth + 1 });
      if (inline) return judge(inline.text.slice('--exec='.length), { ...run, depth: run.depth + 1 });
    }
    if (verb?.text === 'bisect' && rest[0]?.text === 'run') return inner(1);
    if (verb?.text === 'submodule' && rest.some(({ text }) => text === 'foreach')) return inner(rest.findIndex(({ text }) => text === 'foreach') + 1 + (rest.some(({ text }) => text === '--recursive') ? 1 : 0));
    return null;
  }

  function judge(source: string, run: Run): ShellBlock | null {
    if (source.length > MAX_COMMAND_CHARS || run.depth > MAX_NESTING) return { reason: 'unreadable-command', what: 'too long or too deeply nested' };
    const { commands, unclear } = parseShell(source);
    let here = run;
    for (const command of commands) {
      const { cwd: directory = '' } = here;
      const deeper = (): Run => ({ ...here, depth: here.depth + 1 });
      const hasNew = (): boolean => here.isWritten !== undefined || here.written.size > 0;
      if (command.words.some(reroutes)) here = { ...here, isRerouted: true };
      for (const word of command.words) {
        const found = isAssignment(word) ? assigned(word, here) : null;
        if (found) return found;
      }
      for (const { operator, target } of command.redirects) {
        if (/^\/dev\/(?:tcp|udp)\//.test(target.text)) return { reason: 'network-command', what: '/dev/tcp' };
        const found = /^\d$|^-$/.test(target.text) ? null : filesIn([target], directory, operator !== '<', here);
        if (found) return found;
      }
      const { words, fed, launched, launchers } = unwrap(command.words);
      const [first, ...args] = words;
      const name = programName(first);
      // What xargs adds is not known, so it counts as something nobody has seen.
      const launchesPackage = packages(launchers.map((launcher) => (fed ? [...launcher, UNKNOWN] : launcher)), here);
      if (launchesPackage) return launchesPackage;
      if (!first) {
        // "> x" alone makes a file as well.
        for (const path of filesWritten('', [], command, [])) here.written.add(normalizePath(path, directory));
        continue;
      }
      if (first.dynamic) return { reason: 'unreadable-command', what: 'a program whose name is computed' };

      if (name === 'eval') {
        const found = args.some(({ dynamic }) => dynamic) ? { reason: 'unreadable-command' as const, what: 'eval' } : judge(args.map(({ text }) => text).join(' '), deeper());
        if (found) return found;
        continue;
      }
      const isSourced = name === 'source' || name === '.';
      const isShell = SHELL.test(name) || isSourced;
      let inlineCode: readonly string[] = [];
      if (isShell || INTERPRETER.test(name) || AWK.test(name)) {
        const { texts, isHidden } = isSourced ? { texts: command.input, isHidden: command.piped } : AWK.test(name) ? { texts: args.map(({ text }) => text), isHidden: false } : codeOf(name, args, command, commands);
        for (const text of texts) {
          const found = isShell ? judge(text, deeper()) : code(text, name, here);
          if (found) return found;
        }
        if (isHidden || (fed && !AWK.test(name) && !args.some(({ text }) => !text.startsWith('-')))) return { reason: 'unreadable-command', what: `${name} running what another command prints` };
        if (!isShell) inlineCode = texts;
      }
      // "find … -exec curl …" and its relatives.
      const inner = args.findIndex(({ text }) => /^-(?:exec|execdir|ok|okdir|x|X|-exec|-exec-batch)$/.test(text));
      if ((name === 'find' || name === 'fd') && inner !== -1 && args[inner + 1]) {
        const started = unwrap(args.slice(inner + 1));
        const program = programName(started.words[0]);
        const sends = connects(program, started.words.slice(1), true, here.isRerouted);
        if (sends) return { reason: 'network-command', what: sends };
        if (SHELL.test(program)) {
          const found = started.words.slice(1).flatMap(({ text }) => (text.startsWith('-') ? [] : [judge(text, deeper())])).find((block) => block !== null);
          if (found) return found;
        }
        if (hasNew() && (program === '{}' || ((SHELL.test(program) || INTERPRETER.test(program) || program === 'chmod') && started.words.some(({ text }) => text.includes('{}'))))) return NEW_SCRIPT;
      }

      // "domveil egress --exec -- curl …" and "domveil -- npx …" start what follows.
      const inside = /^domveil(?:$|-hook)/.test(name.split('@')[0]!) || /\/mcp-proxy\/dist\/cli\.js$/.test(args[0]?.text ?? '') ? args.findIndex(({ text }) => text === '--') : -1;
      if (inside !== -1) {
        const found = args.slice(inside).some(({ dynamic }) => dynamic) ? { reason: 'unreadable-command' as const, what: 'a program whose name is computed' } : judge(quoted(args.slice(inside + 1)), deeper());
        if (found) return found;
      }

      const sends = connects(name, args, fed, here.isRerouted);
      if (sends) return { reason: 'network-command', what: sends };
      const about = packages([fed ? [...words, UNKNOWN] : words], here) ?? doubtful(name, args, inlineCode, here.isRerouted);
      if (about) return about;
      if (readsKeychain(name, args)) return { reason: 'credential-file', what: 'keychain' };
      if (name === 'gh' && args[0]?.text === 'auth' && args.some(({ text }) => text === 'token' || text === '--show-token' || text === '-t')) return { reason: 'credential-file', what: 'gh auth' };
      if (persists(name, args)) return { reason: 'persistence', what: name };
      if (freesItself(name, args)) return { reason: 'persistence', what: 'domveil' };
      const isReader = READERS.test(name) || (name === 'git' && GIT_READS.test(args.find(({ text }) => !text.startsWith('-'))?.text ?? ''));
      const found = filesIn([first, ...fileArguments(name, args, command)], directory, !isReader, here) ?? (name === 'git' ? gitRuns(args, here) : null);
      if (found) return found;
      if (searchRoots(name, args, command.piped).some((root) => holdsHome(root, here) || holdsHome(here.leadsTo?.(root, directory) ?? root, here))) return SWEEP;

      for (const { text, dynamic, glob } of scriptsOf(name, words, !launched, command.redirects)) {
        // "bash <(…)" and "bash $(…)" run what comes out of it.
        if (dynamic && /[<>]\(|\$\(|`/.test(text) && name !== 'chmod' && !/^g?awk$|^mawk$/.test(name)) return { reason: 'unreadable-command', what: `${name} running what another command prints` };
        if ((dynamic || glob) && hasNew() ? true : isNew(text, here)) return NEW_SCRIPT;
      }
      for (const path of filesWritten(name, args, command, inlineCode)) here.written.add(normalizePath(path, directory));
      if ((name === 'cd' || name === 'pushd') && args[0] && !args[0].dynamic) here = { ...here, cwd: /^[/~]/.test(args[0].text) || directory === '' ? args[0].text : `${directory}/${args[0].text}` };
    }
    return unclear ? { reason: 'unreadable-command', what: 'unfinished quotes or brackets' } : null;
  }

  const begin = (circumstances: Circumstances): Run => ({ ...circumstances, depth: 0, isRerouted: false, written: new Set() });

  /** Whether anything in it reaches the network, and where. For sessions without taint, which may do that. */
  function traffic(source: string, depth = 0): { readonly connects: boolean; readonly words: readonly Word[]; readonly destinations: readonly string[] } {
    if (source.length > MAX_COMMAND_CHARS || depth > MAX_NESTING) return { connects: true, words: [], destinations: [] };
    const { commands } = parseShell(source);
    let active = false;
    const seen: Word[] = [];
    const destinations: string[] = [];
    for (const command of commands) {
      const { words, fed } = unwrap(command.words);
      const [first, ...args] = words;
      const name = programName(first);
      if (SHELL.test(name) || name === 'eval') {
        for (const text of name === 'eval' ? [args.map((word) => word.text).join(' ')] : codeOf(name, args, command, commands).texts) {
          const inner = traffic(text, depth + 1);
          active ||= inner.connects;
          seen.push(...inner.words);
          destinations.push(...inner.destinations);
        }
      } else if (INTERPRETER.test(name)) {
        const { texts } = codeOf(name, args, command, commands);
        if (texts.some((text) => code(text, name)?.reason === 'network-command')) {
          active = true;
          const inCode = texts.map((text) => ({ text, dynamic: false, glob: false }));
          seen.push(...inCode);
          destinations.push(...destinationsOf(inCode));
        }
      } else if (NETWORK.test(name) || COPIES_REMOTELY.test(name) || LOOKS_UP_NAMES.test(name) || OPENS_URLS.test(name) || (name === 'git' && args.some(({ text }) => /:\/\//.test(text))) || reaches(name, args, fed, false)) {
        active = true;
        seen.push(...args);
        destinations.push(...(addressesOf(name, args) ?? destinationsOf(args)));
      }
    }
    return { connects: active, words: seen, destinations };
  }

  return {
    command(source, circumstances) {
      const { tainted } = circumstances;
      const { connects: active, words, destinations } = traffic(source);
      if (active) {
        // Quotes in the middle of a key must not hide it.
        const text = [source, ...words.map((word) => word.text)].join('\n');
        const found = outgoing(text, destinations, tainted);
        if (found) return { ...found, ...strangerIn(destinations) };
      }
      const found = tainted ? judge(source, begin(circumstances)) : null;
      return found?.reason === 'network-command' ? { ...found, ...strangerIn(destinations) } : found;
    },
    file(path, access, { tainted, cwd = '', isPattern = false }) {
      const found = tainted ? protectedPath(path, { cwd, isPattern }) : null;
      return found && (access === 'write' || found.kind === 'credential-file') ? asBlock(found) : null;
    },
    search: (root, circumstances) => (circumstances.tainted && holdsHome(root, circumstances) ? SWEEP : null),
    fetch: (url, tool, { tainted }) => (tainted && (url === undefined || !mayTalkTo(url)) ? { reason: 'network-command', what: tool, ...strangerIn(url === undefined ? [] : [url]) } : null),
    outgoing(text, destination, { tainted } = { tainted: false }) {
      const found = outgoing(text, [destination], tainted);
      return found && { ...found, ...strangerIn(destination === undefined ? [] : [destination]) };
    },
    writes(source, circumstances) {
      const run = begin(circumstances);
      judge(source, run);
      return [...run.written];
    },
  };
}
