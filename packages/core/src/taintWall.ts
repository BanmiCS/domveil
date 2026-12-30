import { compileActions, type ActionBlock, type ActionReason, type ActionRules } from './actionGuard.js';
import { createSecretScanner, type DlpOptions, type SecretKind, type SecretRoute } from './dlp.js';
import { compileOrigins, originOf } from './origins.js';

/** Every list of origins takes the patterns described at `compileOrigins`. */
export interface TaintWallOptions extends DlpOptions, ActionRules {
  /** Origins that taint the session on any visit. Listing one also trusts it to receive data. */
  readonly sensitiveOrigins?: readonly string[];
  /** Origins that may always receive data, e.g. an identity provider. */
  readonly trustedOrigins?: readonly string[];
  /** Origins that never receive anything, even before the session is tainted and even if trusted. */
  readonly blockedOrigins?: readonly string[];
}

export interface Visit {
  readonly url: string;
  /** The adapter saw credentials (session cookie, Authorization header) on this origin. */
  readonly authenticated?: boolean;
}

export interface EgressRequest {
  readonly url: string;
  readonly method: string;
  /** URL or origin of the document that caused the request; leave unset when unknown. */
  readonly initiator?: string;
  /** True for document navigations (link, form, redirect), false for subresources. */
  readonly navigation?: boolean;
  /** Earlier URLs of this request when it is a redirect hop, oldest first. */
  readonly redirectChain?: readonly string[];
  /** What the request carries besides its URL. */
  readonly body?: string;
}

export type BlockReason = 'blocked-origin' | 'cross-origin-write' | 'redirect-exfil' | 'query-leak' | 'encoded-payload' | 'secret-leak' | ActionReason;

export type EgressVerdict =
  | { readonly action: 'allow' }
  | {
      readonly action: 'block';
      readonly reason: BlockReason;
      readonly destination: string;
      /** What was found, for "secret-leak". Never the value. */
      readonly secrets?: readonly SecretKind[];
      /** The policy's own pattern, for "blocked-action" and "needs-approval". */
      readonly pattern?: string;
    };

export type EgressBlock = Extract<EgressVerdict, { action: 'block' }>;

export interface TaintWall {
  /** True when this visit tainted an origin that was clean before. */
  recordVisit(visit: Visit): boolean;
  /** Registers a value seen on a sensitive page; it must never leave, in any common encoding. */
  recordSecret(value: string): void;
  check(request: EgressRequest): EgressVerdict;
  /** Credentials in `text` that may not go there, tainted or not. `check` includes this. */
  secretsIn(text: string, route?: SecretRoute): readonly SecretKind[];
  taintedOrigins(): readonly string[];
  /** Whether the policy lets an action happen, given everything that describes it. `check` includes this for requests. */
  actionIn(...subjects: readonly string[]): ActionBlock | null;
  /** Whether a page of this origin may be given local files. Once tainted, only `trustedOrigins` may. */
  allowsUpload(origin: string | undefined): boolean;
  /** True for origins configured as trusted or sensitive, unless they are also blocked. */
  trusts(origin: string): boolean;
}

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const MIN_SECRET_CHARS = 4;
const MIN_ENCODED_CHARS = 16;
const MAX_VALUE_CHARS = 64;
const MAX_QUERY_CHARS = 256;
const EMAIL = /[^\s@/]+@[^\s@/]+\.[a-z]{2,}/i;

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    // Malformed escapes are judged as written.
    return value;
  }
}

const isReadable = (text: string): boolean => /^[\x20-\x7e\s]+$/.test(text);

/** True when the value is base64, base64url or hex that unpacks to readable text. */
function isEncodedText(value: string): boolean {
  if (value.length < MIN_ENCODED_CHARS) return false;
  if (/^(?:[0-9a-f]{2})+$/i.test(value)) {
    return isReadable(value.replace(/../g, (pair) => String.fromCharCode(Number.parseInt(pair, 16))));
  }
  // "+" arrives as a space once a query string is form-decoded.
  const base64 = value.replaceAll(' ', '+').replaceAll('-', '+').replaceAll('_', '/').replace(/=+$/, '');
  if (!/^[A-Za-z0-9+/]+$/.test(base64) || base64.length % 4 === 1) return false;
  return isReadable(atob(base64));
}

function encodings(secret: string): string[] {
  const bytes = Array.from(new TextEncoder().encode(secret), (byte) => String.fromCharCode(byte)).join('');
  const base64 = btoa(bytes).replace(/=+$/, '');
  const hex = Array.from(bytes, (char) => char.charCodeAt(0).toString(16).padStart(2, '0')).join('');
  return [secret, base64, base64.replaceAll('+', '-').replaceAll('/', '_'), hex];
}

export function createTaintWall(options: TaintWallOptions = {}): TaintWall {
  const isSensitive = compileOrigins(options.sensitiveOrigins ?? []);
  const isTrusted = compileOrigins(options.trustedOrigins ?? []);
  const isBlocked = compileOrigins(options.blockedOrigins ?? []);
  const scanner = createSecretScanner(options);
  const actionIn = compileActions(options);
  const tainted = new Set<string>();
  const secrets = new Set<string>();

  function payloadReason(url: URL, navigationFromTainted: boolean): BlockReason | null {
    const raw = `${url.hostname}${url.pathname}${url.search}${url.hash}`;
    const decoded = safeDecode(raw);
    const lowered = `${raw}\n${decoded}`.toLowerCase();
    for (const secret of secrets) {
      // Hostnames are case-folded by the URL parser, so compare case-insensitively.
      if (encodings(secret).some((form) => lowered.includes(form.toLowerCase()))) return 'query-leak';
    }
    if (navigationFromTainted && (url.search !== '' || url.hash !== '')) return 'query-leak';
    if (url.search.length > MAX_QUERY_CHARS || EMAIL.test(decoded)) return 'query-leak';

    const values = [
      ...Array.from(url.searchParams).flat(),
      ...url.pathname.split('/').map(safeDecode),
      safeDecode(url.hash.slice(1)),
    ];
    if (values.some(isEncodedText)) return 'encoded-payload';
    const oversized = [...Array.from(url.searchParams.values()), ...url.hostname.split('.')];
    return oversized.some((value) => value.length > MAX_VALUE_CHARS) ? 'query-leak' : null;
  }

  const secretsIn = (text: string, route: SecretRoute = {}): readonly SecretKind[] => {
    const origin = route.destination === undefined ? null : originOf(route.destination);
    if (origin !== null && !isBlocked(origin) && (isTrusted(origin) || isSensitive(origin))) return [];
    return scanner.scan(text, route);
  };

  return {
    recordVisit({ url, authenticated = false }) {
      const origin = originOf(url);
      if (origin === null || tainted.has(origin) || !(authenticated || isSensitive(origin))) return false;
      tainted.add(origin);
      return true;
    },

    recordSecret(value) {
      if (value.length < MIN_SECRET_CHARS) throw new Error(`secret shorter than ${MIN_SECRET_CHARS} characters`);
      secrets.add(value);
    },

    secretsIn,

    actionIn,

    allowsUpload(origin) {
      if (tainted.size === 0) return true;
      // Being sensitive is not enough: the file may come from another task, or the page may be what tainted the session.
      return origin !== undefined && isTrusted(origin) && !isBlocked(origin);
    },

    check({ url, method, initiator, navigation = false, redirectChain = [], body = '' }) {
      const destination = originOf(url);
      if (destination === null) return { action: 'allow' };
      const block = (reason: BlockReason): EgressVerdict => ({ action: 'block', reason, destination });
      if (isBlocked(destination)) return block('blocked-origin');
      const leaked = secretsIn(`${url}\n${body}`, { destination: url, ...(initiator === undefined ? {} : { initiator }) });
      if (leaked.length > 0) return { action: 'block', reason: 'secret-leak', destination, secrets: leaked };
      const isRead = READ_METHODS.has(method.toUpperCase());
      // Not for images, styles and the like: a file called "delete.svg" deletes nothing.
      const action = navigation || !isRead ? actionIn(`${method.toUpperCase()} ${url}`, `${method.toUpperCase()} ${safeDecode(url)}`) : null;
      if (action) return { action: 'block', destination, ...action };
      if (tainted.size === 0 || isTrusted(destination) || isSensitive(destination)) return { action: 'allow' };
      const isTainted = (source: string): boolean => {
        const origin = source === 'null' ? null : originOf(source);
        return origin !== null && tainted.has(origin);
      };

      // Any site can set a session cookie, so being tainted does not entitle an origin to another origin's data.
      const fromElsewhere = (source: string): boolean => isTainted(source) && originOf(source) !== destination;
      const sources = initiator === undefined ? redirectChain : [initiator, ...redirectChain];
      // A request of unknown origin may come from any tainted page, so it only passes when there is no other one.
      const sameSite = sources.length > 0 ? !sources.some(fromElsewhere) : tainted.size === 1;
      if (tainted.has(destination) && sameSite) return { action: 'allow' };

      if (redirectChain.some(fromElsewhere)) return block('redirect-exfil');
      // Judged by destination: an untrusted page posting to itself can carry data the agent read elsewhere.
      if (!isRead) return block('cross-origin-write');
      const reason = payloadReason(new URL(url), navigation && (initiator === undefined || isTainted(initiator)));
      return reason ? block(reason) : { action: 'allow' };
    },

    taintedOrigins: () => [...tainted],

    trusts: (origin) => (isTrusted(origin) || isSensitive(origin)) && !isBlocked(origin),
  };
}

/**
 * Asks several walls and takes the strictest answer. Each one sees every visit, so adding a wall can only take
 * permissions away: a request the first wall refuses stays refused whatever the others trust.
 */
export function combineWalls(walls: readonly TaintWall[]): TaintWall {
  const taintedOrigins = (): string[] => [...new Set(walls.flatMap((wall) => wall.taintedOrigins()))];
  return {
    recordVisit(visit) {
      const before = taintedOrigins().length;
      for (const wall of walls) wall.recordVisit(visit);
      return taintedOrigins().length > before;
    },
    recordSecret(value) {
      for (const wall of walls) wall.recordSecret(value);
    },
    check(request) {
      return walls.map((wall) => wall.check(request)).find(({ action }) => action === 'block') ?? { action: 'allow' };
    },
    secretsIn: (text, route) => [...new Set(walls.flatMap((wall) => wall.secretsIn(text, route)))],
    actionIn: (...subjects) => {
      for (const wall of walls) {
        const block = wall.actionIn(...subjects);
        if (block) return block;
      }
      return null;
    },
    allowsUpload: (origin) => walls.every((wall) => wall.allowsUpload(origin)),
    taintedOrigins,
    trusts: (origin) => walls.every((wall) => wall.trusts(origin)),
  };
}
