// Finds credentials in outbound text. Deterministic patterns only: whoever controls a page's scripts can encode a
// secret in a way no pattern knows, so this backs up the taint wall and does not replace it.
import { originOf } from './origins.js';

export type SecretKind =
  | 'anthropic-key'
  | 'openai-key'
  | 'github-token'
  | 'aws-access-key'
  | 'stripe-key'
  | 'jwt'
  | 'bearer-token'
  | 'private-key'
  | 'canary';

interface Detector {
  readonly pattern: RegExp;
  /** Sites that issued the secret and may get it back. */
  readonly issuers?: readonly string[];
  /** A web app sends its own session tokens to itself all the time. */
  readonly staysOnSite?: true;
  readonly accepts?: (match: string) => boolean;
}

const hasDigit = (text: string): boolean => /\d/.test(text);

/** Whitespace may arrive as "+" in form bodies. An underscore may come before, as in "token_" plus the token. */
const DETECTORS: Readonly<Record<Exclude<SecretKind, 'canary'>, Detector>> = {
  'anthropic-key': { pattern: /(?<![A-Za-z0-9])sk-ant-[\w-]{20,}/g, issuers: ['anthropic.com', 'claude.ai', 'claude.com'] },
  // A plain "sk-" also starts CSS classes and Slovak locale slugs, so those need an unbroken run with a digit in it.
  'openai-key': {
    pattern: /(?<![A-Za-z0-9])sk-(?:(?:proj|svcacct|admin|None)-[\w-]{20,}|[A-Za-z0-9]{20,})/g,
    issuers: ['openai.com', 'chatgpt.com'],
    accepts: hasDigit,
  },
  'github-token': { pattern: /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/g, issuers: ['github.com', 'githubusercontent.com'] },
  // Presigned S3 links carry the key id. AWS documentation uses ids that end in EXAMPLE.
  'aws-access-key': {
    pattern: /(?<![A-Za-z0-9])AKIA[A-Z2-7]{16}(?![A-Za-z0-9])/g,
    issuers: ['amazonaws.com', 'aws.amazon.com', 'amazonaws.com.cn'],
    accepts: (match) => !match.endsWith('EXAMPLE'),
  },
  'stripe-key': { pattern: /(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{16,}/g, issuers: ['stripe.com'] },
  jwt: { pattern: /(?<![A-Za-z0-9])eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*/g, staysOnSite: true },
  'bearer-token': { pattern: /(?<![A-Za-z0-9])bearer[\s+]+[\w.~+/-]{16,}=*/gi, staysOnSite: true, accepts: hasDigit },
  'private-key': { pattern: /-----BEGIN[\s+](?:[A-Z0-9]+[\s+])*PRIVATE[\s+]KEY(?:[\s+]BLOCK)?-----/g },
};

export const SECRET_KINDS: readonly SecretKind[] = [...(Object.keys(DETECTORS) as (keyof typeof DETECTORS)[]), 'canary'];

export interface DlpOptions {
  /** Kinds that may leave anyway. */
  readonly allowedSecrets?: readonly SecretKind[];
  /** Strings planted on sensitive pages, found in plain or encoded form. */
  readonly canaries?: readonly string[];
}

export const MIN_CANARY_CHARS = 8;

const MIN_ENCODED = 24;
const MAX_ENCODED = 64 * 1024;
const MAX_CANDIDATES = 256;
/** Percent-encoding or base64 inside base64 is a known trick; a third layer is not worth the time. */
const MAX_LAYERS = 2;
const ENCODED = /[A-Za-z0-9+/_-]{24,}={0,2}/g;

/** Suffixes under which strangers are neighbours. */
const SHARED_HOSTS = /(?:^|\.)(?:github\.io|gitlab\.io|vercel\.app|netlify\.app|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev|cloudfront\.net|amazonaws\.com|azurewebsites\.net|blogspot\.com|ngrok(?:-free)?\.app)$/;

const underDomain = (host: string, domain: string): boolean => host === domain || host.endsWith(`.${domain}`);

/** An approximation without the public suffix list: `bank.co.uk` keeps three labels, `bank.com` two. */
function siteOf(host: string): string {
  if (/^[\d.]+$|^\[/.test(host) || SHARED_HOSTS.test(host)) return host;
  const labels = host.split('.');
  const second = labels.at(-2) ?? '';
  return labels.slice(second.length <= 3 && labels.length > 2 ? -3 : -2).join('.');
}

function hostOf(url: string | undefined): string | null {
  if (url === undefined || !URL.canParse(url) || originOf(url) === null) return null;
  return new URL(url).hostname.replace(/\.$/, '');
}

function decodeText(value: string): string | null {
  const isHex = /^(?:[0-9a-f]{2})+$/i.test(value);
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/').replace(/=+$/, '');
  if (!isHex && base64.length % 4 === 1) return null;
  const bytes = isHex ? value.replace(/../g, (pair) => String.fromCharCode(Number.parseInt(pair, 16))) : atob(base64);
  return /^[\x20-\x7e\s]+$/.test(bytes) ? bytes : null;
}

function percentDecode(text: string): string {
  // Byte by byte: one malformed escape must not hide the rest.
  return text.replace(/%([0-9a-f]{2})/gi, (_match, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
}

/** The text itself and everything readable that is encoded in it. */
function views(text: string): string[] {
  const found = [text];
  let layer = [text];
  for (let depth = 0; depth < MAX_LAYERS; depth += 1) {
    layer = layer.flatMap((view) => {
      const decoded = view.includes('%') ? percentDecode(view) : view;
      const candidates = Array.from(decoded.matchAll(ENCODED), ([match]) => match)
        .filter((match) => match.length >= MIN_ENCODED && match.length <= MAX_ENCODED)
        .slice(0, MAX_CANDIDATES);
      return [...(decoded === view ? [] : [decoded]), ...candidates.flatMap((match) => decodeText(match) ?? [])];
    });
    if (layer.length === 0) break;
    found.push(...layer);
  }
  return found;
}

/** Hosts a token names as its issuer or audience. */
function claimedHosts(jwt: string): string[] {
  const payload = decodeText(jwt.split('.')[1] ?? '');
  let claims: unknown;
  try {
    claims = JSON.parse(payload ?? 'null');
  } catch {
    return [];
  }
  if (typeof claims !== 'object' || claims === null) return [];
  const { iss, aud } = claims as { iss?: unknown; aud?: unknown };
  return [iss, aud].flat().flatMap((claim) => (typeof claim === 'string' ? (hostOf(claim) ?? []) : []));
}

export interface SecretRoute {
  /** URL or origin that would receive the text; leave unset when unknown. */
  readonly destination?: string;
  /** URL or origin of the page that sends it. */
  readonly initiator?: string;
}

export interface SecretScanner {
  /** Kinds of secrets in `text` that may not go to the destination. Without a destination nothing may. */
  scan(text: string, route?: SecretRoute): readonly SecretKind[];
}

export function createSecretScanner({ allowedSecrets = [], canaries = [] }: DlpOptions = {}): SecretScanner {
  if (canaries.some((canary) => canary.length < MIN_CANARY_CHARS)) throw new Error(`a canary needs at least ${MIN_CANARY_CHARS} characters`);
  const needles = canaries.map((canary) => canary.toLowerCase());
  const detectors = (Object.entries(DETECTORS) as [SecretKind, Detector][]).filter(([kind]) => !allowedSecrets.includes(kind));

  return {
    scan(text, { destination, initiator } = {}) {
      const to = hostOf(destination);
      const from = hostOf(initiator);
      const sameSite = to !== null && from !== null && siteOf(to) === siteOf(from);
      const mayReceive = (kind: SecretKind, { issuers = [], staysOnSite }: Detector, match: string): boolean => {
        if (to === null) return false;
        if (issuers.some((domain) => underDomain(to, domain))) return true;
        if (staysOnSite && sameSite) return true;
        return kind === 'jwt' && claimedHosts(match).some((host) => siteOf(host) === siteOf(to));
      };

      const all = views(text);
      const found = new Set<SecretKind>();
      for (const [kind, detector] of detectors) {
        const { pattern, accepts } = detector;
        const leaks = all.some((view) =>
          Array.from(view.matchAll(pattern)).some(([match]) => (accepts?.(match) ?? true) && !mayReceive(kind, detector, match)),
        );
        if (leaks) found.add(kind);
      }
      // Hostnames are case-folded by the URL parser, so canaries are compared without case.
      if (needles.length > 0 && !allowedSecrets.includes('canary')) {
        const folded = all.map((view) => view.toLowerCase());
        if (needles.some((needle) => folded.some((view) => view.includes(needle)))) found.add('canary');
      }
      return [...found];
    },
  };
}

/** Replaces credentials by their kind, for anything that is written down. */
export function redactSecrets(text: string, canaries: readonly string[] = []): string {
  let clean = text;
  for (const canary of canaries) clean = clean.replaceAll(canary, '[redacted:canary]');
  for (const [kind, { pattern }] of Object.entries(DETECTORS)) clean = clean.replace(pattern, `[redacted:${kind}]`);
  return clean;
}
