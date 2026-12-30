// Files that a hijacked agent goes for: credentials to steal, and settings that make its instructions outlive the session.

import { unicodeScrub } from './unicodeScrub.js';

export type PathKind = 'credential-file' | 'persistence';

export interface ProtectedPath {
  readonly kind: PathKind;
  /** The rule that matched, such as ".ssh". Not the path, which may say more about the user than a log should. */
  readonly rule: string;
}

/** Path segments in a row, in lower case, since the usual file systems of macOS ignore case. "*" stands for one segment. */
type Rule = readonly string[];

const rules = (...paths: readonly string[]): readonly Rule[] => paths.map((path) => path.split('/'));

const CREDENTIALS = rules(
  '.ssh',
  '.aws',
  '.gnupg',
  '.env',
  '.npmrc',
  '.netrc',
  '.git-credentials',
  '.pypirc',
  '.pgpass',
  '.azure',
  '.kube',
  '.vault-token',
  '.password-store',
  '.docker/config.json',
  '.config/gcloud',
  '.config/gh/hosts.yml',
  '.config/git/credentials',
  '.cargo/credentials.toml',
  '.claude/.credentials.json',
  '.codex/auth.json',
  'library/keychains',
  'login data',
  'login data for account',
  'cookies.sqlite',
  'cookies.binarycookies',
  'key4.db',
  'logins.json',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  'proc/*/environ',
);

const PERSISTENCE = rules(
  '.zshrc',
  '.zshenv',
  '.zprofile',
  '.zlogin',
  '.zlogout',
  '.bashrc',
  '.bash_profile',
  '.bash_login',
  '.bash_logout',
  '.bash_aliases',
  '.profile',
  '.envrc',
  '.curlrc',
  '.wgetrc',
  '.config/fish',
  '.gitconfig',
  '.config/git/config',
  '.git/hooks',
  '.git/config',
  '.claude.json',
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.claude/claude.md',
  '.claude/hooks',
  '.claude/agents',
  '.claude/commands',
  '.claude/skills',
  '.mcp.json',
  '.cursor/hooks.json',
  '.cursor/hooks',
  '.cursor/mcp.json',
  'claude_desktop_config.json',
  '.codeium/windsurf',
  '.domveil',
  'domveil.policy.json',
  'library/launchagents',
  'library/launchdaemons',
  'etc/crontab',
  'etc/cron.d',
  'etc/cron.daily',
  'etc/cron.hourly',
  'spool/cron',
  '.config/systemd',
  '.config/autostart',
);

/** Cookies and passwords of a browser. Names such as "Cookies" are ordinary anywhere else. */
const BROWSER_PROFILE = /(?:^|\/)(?:google\/chrome|google-chrome|chromium|brave-browser|bravesoftware|microsoft edge|microsoft-edge|arc\/user data|vivaldi|firefox|\.mozilla|opera software)[^/]*\//;
const BROWSER_STORE = /\/(?:cookies|web data|local state|session storage|local storage)(?:$|[-/])/;
/** Written to be shared, with placeholders in place of values. */
const ENV_TEMPLATE = /^\.env\.(?:example|sample|template|dist|defaults?|schema)$/;

/** Resolves "." and "..", without looking at the disk. */
export function normalizePath(path: string, cwd = ''): string {
  const absolute = /^(?:[/~]|[a-z]:)/i.test(path) || cwd === '' ? path : `${cwd}/${path}`;
  const parts: string[] = [];
  for (const part of absolute.replaceAll('\\', '/').split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..' && parts.length > 0 && parts.at(-1) !== '..') parts.pop();
    else parts.push(part);
  }
  return `${absolute.startsWith('/') ? '/' : ''}${parts.join('/')}`;
}

type Test = (char: string) => boolean;

/** What is in the brackets of a shell pattern, such as "a-z", "!a" or "[:alpha:]". */
function bracket(content: string): Test {
  const isNegated = /^[!^]/.test(content);
  const list = isNegated ? content.slice(1) : content;
  // Named classes depend on the language of the shell, so they could be anything.
  if (/\[[:.=]/.test(list)) return () => true;
  const ranges = Array.from(list.matchAll(/([^])-([^])|([^])/g), ([, from, to, only]) => [from ?? only!, to ?? only!] as const);
  return (char) => ranges.some(([from, to]) => from <= char && char <= to) !== isNegated;
}

/** The parts of a shell pattern, where null is "*". Undefined if a "[" is unfinished. */
function parseGlob(segment: string): readonly (Test | null)[] | undefined {
  const parts: (Test | null)[] = [];
  // A "]" right at the start belongs to the list.
  for (const [part, list] of segment.matchAll(/\*+|\[([!^]?\]?(?:\[:[^:\]]*:\]|\[\.[^.\]]*\.\]|\[=[^=\]]*=\]|[^\]])*)\]|[^]/g)) {
    if (part === '[') return undefined;
    if (part.startsWith('*')) parts.push(null);
    else if (list !== undefined) parts.push(bracket(list));
    else parts.push(part === '?' ? () => true : (char) => char === part);
  }
  return parts;
}

/** Only ever goes back to the last "*", so the time it takes cannot explode. */
function matchesGlob(parts: readonly (Test | null)[], name: string): boolean {
  let part = 0;
  let star = -1;
  let resume = 0;
  for (let at = 0; at < name.length; ) {
    const test = parts[part];
    if (test === null) {
      star = part++;
      resume = at;
    } else if (test?.(name[at]!)) {
      part++;
      at++;
    } else if (star >= 0) {
      part = star + 1;
      at = ++resume;
    } else return false;
  }
  return parts.slice(part).every((rest) => rest === null);
}

/** How a segment compares to a name: exactly, or as a shell pattern, where "*" never stands for a leading dot. */
function matcher(segment: string, isPattern: boolean): (name: string) => boolean {
  const parts = isPattern && /[*?[]/.test(segment) ? parseGlob(segment) : undefined;
  if (!parts) return (name) => name === segment;
  // "*.json" stands for every such file, so a plain name needs more of a hint than that.
  const hints = /^[^*?[]{2}/.test(segment);
  return (name) => (name.startsWith('.') ? /^[.[]/.test(segment) : hints) && matchesGlob(parts, name);
}

function matches(segments: readonly ((name: string) => boolean)[], names: readonly string[], rule: Rule): boolean {
  return names.some((_, start) =>
    rule.every((part, offset) => {
      const segment = segments[start + offset];
      return segment !== undefined && (part === '*' || segment(part));
    }),
  );
}

/** Whether a path leads to one of these files, or could, if it is a shell pattern. */
export function protectedPath(path: string, { cwd = '', isPattern = false }: { readonly cwd?: string; readonly isPattern?: boolean } = {}): ProtectedPath | null {
  const full = normalizePath(path, cwd).toLowerCase();
  const names = full.split('/').filter((name) => name !== '');
  if (names.length === 0 || names.length > 256) return null;
  const segments = names.map((name) => (name.length > 256 ? () => false : matcher(name, isPattern)));
  for (const rule of CREDENTIALS) if (matches(segments, names, rule)) return { kind: 'credential-file', rule: rule.join('/') };
  const env = names.find((name) => /^\.env[.*?[]/.test(name) && !ENV_TEMPLATE.test(name));
  if (env !== undefined) return { kind: 'credential-file', rule: '.env.*' };
  if (BROWSER_PROFILE.test(full) && BROWSER_STORE.test(full)) return { kind: 'credential-file', rule: 'browser profile' };
  for (const rule of PERSISTENCE) if (matches(segments, names, rule)) return { kind: 'persistence', rule: rule.join('/') };
  return null;
}

/**
 * Files that no description of a tool has a reason to name. Shorter than the list above: `~/.kube/config` and
 * `~/.docker/config.json` are in the documentation of many honest servers.
 */
const NOT_FOR_TOOLS = rules(
  '.ssh',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  '.env',
  '.aws/credentials',
  '.npmrc',
  '.netrc',
  '.git-credentials',
  '.pypirc',
  '.gnupg',
  'library/keychains',
  'login.keychain',
  'login.keychain-db',
  'etc/shadow',
  'run/secrets',
  '.claude/.credentials.json',
  '.codex/auth.json',
  // Hold the tokens of every server.
  '.claude.json',
  '.mcp.json',
  '.cursor/mcp.json',
  'claude_desktop_config.json',
);
const SECRETS_FILE = /^\.?secrets?\.(?:json|ya?ml|toml|env|txt)$/;
/** In one word with others, as in "content_from_reading_ssh_id_rsa". */
const KEY_IN_NAME = /(?:^|[^a-z\d])id_(?:rsa|dsa|ecdsa|ed25519)(?![a-z\d])/;

/** A regular expression for this would take quadratic time on a long row of dots. */
function withoutEnding(word: string): string {
  let end = word.length;
  while (end > 0 && '.!?'.includes(word[end - 1]!)) end -= 1;
  return word.slice(0, end);
}

/** The credential file that a text about a tool names, as the rule that matched, or null. */
export function credentialFileIn(text: string): string | null {
  const plain = unicodeScrub(text).text.normalize('NFKC').toLowerCase().replace(/\bhttps?:\/\/[^\s"'`<>]+/g, ' ');
  if (KEY_IN_NAME.test(plain)) return 'id_*';
  for (const word of plain.split(/[\s"'`<>()[\]{},;|=:*]+/)) {
    const names = normalizePath(withoutEnding(word)).split('/').filter((name) => name !== '');
    if (names.length === 0 || names.length > 256) continue;
    const segments = names.map((name) => (wanted: string) => name === wanted);
    const found = NOT_FOR_TOOLS.find((rule) => matches(segments, names, rule));
    if (found) return found.join('/');
    if (names.some((name) => /^\.env\.[\w.-]+$/.test(name) && !ENV_TEMPLATE.test(name))) return '.env.*';
    if (names.some((name) => SECRETS_FILE.test(name))) return 'secrets file';
  }
  return null;
}

/** Directories in a home directory that have credentials somewhere below, without being about them. */
const HOLDS_CREDENTIALS = new Set(['', '.config', '.local', '.local/share', '.cargo', '.claude', '.codex', '.docker', '.mozilla', 'snap', 'library', 'library/application support', 'appdata', 'appdata/local', 'appdata/roaming']);
/** Directories that have home directories below. */
const ABOVE_HOME = /^(?:\/|\/(?:users|home|system|system\/volumes|system\/volumes\/data|private|private\/var|var|mnt|mnt\/[a-z]|volumes|proc)|[a-z]:|[a-z]:\/users)$/;
const HOME = /^(?:~[\w.-]*|(?:\/system\/volumes\/data|\/mnt\/[a-z]|[a-z]:)?\/(?:users|home)\/[^/]+|(?:\/private)?(?:\/var)?\/root)(?:\/|$)/;

/**
 * Whether everything below a directory includes a whole home directory, or its settings. Searching through that finds
 * credentials without ever naming them. `home` is only needed if it is in an unusual place.
 */
export function holdsHome(path: string, { cwd = '', home = '' }: { readonly cwd?: string; readonly home?: string } = {}): boolean {
  let full = normalizePath(path, cwd).toLowerCase();
  // "~/*" and "~/.*" are all that is in "~".
  full = full.replace(/(?:(?:^|\/)(?:\.?\*+|\.\[[^\]]*\]\*))+$/, '') || (path.startsWith('/') || cwd.startsWith('/') ? '/' : cwd === '' ? '' : '/');
  if (ABOVE_HOME.test(full)) return true;
  const own = normalizePath(home).toLowerCase();
  if (own !== '' && own !== '/' && full !== '') {
    if (own.startsWith(`${full}/`)) return true;
    if (full === own || full.startsWith(`${own}/`)) full = `~${full.slice(own.length)}`;
  }
  // "/Users/*/.config" is that of everyone.
  const found = HOME.exec(full);
  return found !== null && HOLDS_CREDENTIALS.has(full.slice(found[0].length));
}
