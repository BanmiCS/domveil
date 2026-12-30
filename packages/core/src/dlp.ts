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
  | 'slack-token'
  | 'google-api-key'
  | 'gitlab-token'
  | 'npm-token'
  | 'saudi-national-id'
  | 'iban'
  | 'canary';

/** Looked for only if a policy asks: web pages carry some of these in the open, and people type others into forms. */
export type ExtraSecretKind = Extract<SecretKind, 'slack-token' | 'google-api-key' | 'gitlab-token' | 'npm-token' | 'saudi-national-id' | 'iban'>;

interface Detector {
  readonly pattern: RegExp;
  /** Sites that issued the secret and may get it back. */
  readonly issuers?: readonly string[];
  /** A web app sends its own session tokens to itself all the time. */
  readonly staysOnSite?: true;
  readonly accepts?: (match: string) => boolean;
}

const hasDigit = (text: string): boolean => /\d/.test(text);

/** The check digit of credit cards, which identity numbers of Saudi Arabia use as well. */
function hasLuhnDigit(digits: string): boolean {
  let sum = 0;
  for (let index = 0; index < digits.length; index += 1) {
    const digit = Number(digits.at(-1 - index)) * (index % 2 === 0 ? 1 : 2);
    sum += digit > 9 ? digit - 9 : digit;
  }
  return sum % 10 === 0;
}

/** How long an IBAN is in each country of the SWIFT registry. */
const IBAN_LENGTHS: ReadonlyMap<string, number> = new Map(
  `AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18 DO28 EE20 EG29 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SC31 SD18 SE24 SI19 SK24 SM27 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20`
    .split(' ')
    .map((entry) => [entry.slice(0, 2), Number(entry.slice(2))]),
);

function isIban(match: string): boolean {
  const length = IBAN_LENGTHS.get(match.slice(0, 2).toUpperCase());
  if (length === undefined) return false;
  let compact = '';
  let index = 0;
  for (; index < match.length && compact.length < length; index += 1) if (/[a-z\d]/i.test(match[index]!)) compact += match[index]!.toUpperCase();
  // Goes on without a gap, so it is a hash or something else that only starts like one.
  if (compact.length < length || /[a-z\d]/i.test(match[index] ?? '')) return false;
  let remainder = 0;
  for (const letter of `${compact.slice(4)}${compact.slice(0, 4)}`) {
    const value = Number.parseInt(letter, 36);
    remainder = (remainder * (value > 9 ? 100 : 10) + value) % 97;
  }
  return remainder === 1;
}

const ID_LABEL = String.raw`(?:national[\s_+-]*(?:id|identity)|\bnid\b|iqama|saudi[\s_+-]*id|\bid[\s_+-]*(?:number|no\b|num\b)|identity[\s_+-]*(?:number|no\b|card)|هوي[ةه]|[إا]قام[ةه])`;

/** Whitespace may arrive as "+" in form bodies. An underscore may come before, as in "token_" plus the token. */
const DETECTORS: Readonly<Record<Exclude<SecretKind, 'canary' | ExtraSecretKind>, Detector>> = {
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

const EXTRA_DETECTORS: Readonly<Record<ExtraSecretKind, Detector>> = {
  'slack-token': { pattern: /(?<![A-Za-z0-9])xox[abcdeprs]-[A-Za-z0-9-]{10,}/g, issuers: ['slack.com'], accepts: hasDigit },
  'google-api-key': { pattern: /(?<![A-Za-z0-9])AIza[\w-]{35}(?![\w-])/g, issuers: ['googleapis.com', 'google.com', 'gstatic.com'] },
  'gitlab-token': { pattern: /(?<![A-Za-z0-9])gl(?:pat|ptt|dt|rt|cbt|ft|soat)-[\w-]{20,}/g, issuers: ['gitlab.com'] },
  'npm-token': { pattern: /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g, issuers: ['npmjs.org', 'npmjs.com'] },
  // Every tenth number passes the check digit, and so do times in seconds. It takes a word next to it to tell.
  'saudi-national-id': {
    pattern: new RegExp(String.raw`${ID_LABEL}\D{0,24}[12]\d{9}(?!\d)|(?<!\d)[12]\d{9}(?!\d)\D{0,24}${ID_LABEL}`, 'gi'),
    staysOnSite: true,
    accepts: (match) => hasLuhnDigit(/[12]\d{9}/.exec(match)?.[0] ?? '1'),
  },
  iban: { pattern: /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ +]?[A-Z0-9]){11,30}/gi, staysOnSite: true, accepts: isIban },
};

export const EXTRA_SECRET_KINDS = Object.keys(EXTRA_DETECTORS) as readonly ExtraSecretKind[];
export const SECRET_KINDS: readonly SecretKind[] = [...(Object.keys(DETECTORS) as (keyof typeof DETECTORS)[]), ...EXTRA_SECRET_KINDS, 'canary'];

export interface DlpOptions {
  /** Kinds that may leave anyway. */
  readonly allowedSecrets?: readonly SecretKind[];
  /** Strings planted on sensitive pages, found in plain or encoded form. */
  readonly canaries?: readonly string[];
  /** Kinds that are only looked for on request. */
  readonly extraSecrets?: readonly ExtraSecretKind[];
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

/** Text that arrived as single bytes, such as an Arabic word in a form, and digits of other scripts as 0 to 9. */
function readable(view: string): string {
  const isBytes = /[\x80-\xff]/.test(view) && !/[^\x00-\xff]/.test(view);
  const text = isBytes ? new TextDecoder().decode(Uint8Array.from(view, (letter) => letter.charCodeAt(0))) : view;
  return text.replace(/[\u0660-\u0669\u06f0-\u06f9]/g, (digit) => String(digit.charCodeAt(0) & 0xf));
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

export function createSecretScanner({ allowedSecrets = [], canaries = [], extraSecrets = [] }: DlpOptions = {}): SecretScanner {
  if (canaries.some((canary) => canary.length < MIN_CANARY_CHARS)) throw new Error(`a canary needs at least ${MIN_CANARY_CHARS} characters`);
  const needles = canaries.map((canary) => canary.toLowerCase());
  const extras = extraSecrets.map((kind): [SecretKind, Detector] => [kind, EXTRA_DETECTORS[kind]]);
  const detectors = [...(Object.entries(DETECTORS) as [SecretKind, Detector][]), ...extras].filter(([kind]) => !allowedSecrets.includes(kind));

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

      const all = extras.length > 0 ? views(text).map(readable) : views(text);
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
  // Without their check, these would take ordinary text along.
  for (const [kind, { pattern, accepts }] of Object.entries(EXTRA_DETECTORS)) clean = clean.replace(pattern, (match) => ((accepts?.(match) ?? true) ? `[redacted:${kind}]` : match));
  return clean;
}
