import { compileActions } from './actionGuard.js';
import { EXTRA_SECRET_KINDS, MIN_CANARY_CHARS, SECRET_KINDS, type ExtraSecretKind, type SecretKind } from './dlp.js';
import { compileOrigins } from './origins.js';

export type Severity = 'info' | 'warn' | 'block';
export const SEVERITIES: readonly Severity[] = ['info', 'warn', 'block'];

export type TaintMode = 'balanced' | 'strict';
export type ScanRisk = 'high' | 'medium';

export interface WebhookPolicy {
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  /** Defaults to "warn": "info" also ships every ordinary tool call. */
  readonly minSeverity?: Severity;
}

export interface Policy {
  /** "audit" logs what "enforce" would do, and changes nothing. */
  readonly mode: 'enforce' | 'audit';
  readonly sensitiveOrigins: readonly string[];
  readonly trustedOrigins: readonly string[];
  readonly blockedOrigins: readonly string[];
  readonly blockedTools: readonly string[];
  readonly allowedUnsafeTools: readonly string[];
  /** Credentials that may leave although nobody vouched for the destination. */
  readonly allowedSecrets: readonly SecretKind[];
  /** Strings planted on sensitive pages that must never leave. */
  readonly canaries: readonly string[];
  /** DevTools methods `domveil cdp` refuses, such as "Runtime.evaluate" or "Debugger.*". */
  readonly blockedCdpMethods: readonly string[];
  /** Patterns such as "/delete|wire/i" or "export-keys" for requests, tools and buttons that are refused, tainted session or not. */
  readonly blockedActions: readonly string[];
  /** The same for actions the user has to take or approve. */
  readonly requireApprovalPatterns: readonly string[];
  /** UTF-8 bytes of text one tool result may hold. */
  readonly maxToolOutputBytes: number;
  /** How long after the last sign of trouble `domveil hook` stays strict. */
  readonly taintTtlMinutes: number;
  /**
   * What a coding agent may still do while tainted. "balanced" keeps local builds and tests going. "strict" also stops
   * installs, inline code, web searches, and builds and tests once any file was changed.
   */
  readonly taintMode: TaintMode;
  /** More kinds of data that may not leave, such as "iban", which are not looked for otherwise. */
  readonly extraSecrets: readonly ExtraSecretKind[];
  /** Refuse to start without tool pins. */
  readonly requirePins: boolean;
  /** Refuse to start, or to let a tool call pass, if the audit log cannot be linked or its chain is broken. */
  readonly requireAuditIntegrity: boolean;
  /** Refuse webhooks, collectors and upstream servers that are neither on this machine nor in `trustedOrigins`. */
  readonly localOnly: boolean;
  /** Lowest risk that makes `domveil scan --ci` fail, unless --fail-on says otherwise. */
  readonly scanFailOn: ScanRisk;
  readonly webhook?: WebhookPolicy;
  /** OpenTelemetry collector that gets the audit events as logs over OTLP/HTTP. */
  readonly otlpEndpoint?: string;
  /** Sent along, e.g. for authentication. */
  readonly otlpHeaders?: Readonly<Record<string, string>>;
}

export const DEFAULT_POLICY: Policy = {
  mode: 'enforce',
  sensitiveOrigins: [],
  trustedOrigins: [],
  blockedOrigins: [],
  blockedTools: [],
  allowedUnsafeTools: [],
  allowedSecrets: [],
  canaries: [],
  blockedCdpMethods: [],
  blockedActions: [],
  requireApprovalPatterns: [],
  maxToolOutputBytes: 262_144,
  taintTtlMinutes: 15,
  taintMode: 'balanced',
  extraSecrets: [],
  requirePins: false,
  requireAuditIntegrity: false,
  localOnly: false,
  scanFailOn: 'high',
};

/** Tools that run arbitrary code, or change the network, around the firewall. */
export const UNSAFE_TOOLS: ReadonlySet<string> = new Set([
  // @playwright/mcp
  'browser_run_code_unsafe',
  'browser_run_code',
  'browser_route',
  // chrome-devtools-mcp; a logpoint is an expression that runs in the page
  'evaluate_script',
  'evaluate',
  'set_logpoints',
  'mock_network',
  'install_extension',
  // @modelcontextprotocol/server-puppeteer
  'puppeteer_evaluate',
]);

const MIN_OUTPUT_BYTES = 1024;
const MAX_TTL_MINUTES = 7 * 24 * 60;

type Json = Readonly<Record<string, unknown>>;

const fail = (key: string, expected: string): never => {
  throw new Error(`policy: "${key}" must be ${expected}`);
};

function object(value: unknown, key: string, allowed: readonly string[]): Json {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return fail(key, 'an object');
  const unknown = Object.keys(value).find((name) => !allowed.includes(name));
  if (unknown !== undefined) throw new Error(`policy: unknown key "${unknown}" in ${key}; expected ${allowed.join(', ')}`);
  return value as Json;
}

function strings(value: unknown, key: string): readonly string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((item) => typeof item === 'string' && item !== '')) {
    return fail(key, 'an array of non-empty strings');
  }
  return value as string[];
}

function origins(value: unknown, key: string): readonly string[] {
  const patterns = strings(value, key);
  try {
    compileOrigins(patterns);
  } catch (cause) {
    throw new Error(`policy: "${key}": ${(cause as Error).message}`, { cause });
  }
  return patterns;
}

function oneOf<T extends string>(value: unknown, key: string, choices: readonly T[]): T {
  return choices.find((choice) => choice === value) ?? fail(key, choices.map((choice) => `"${choice}"`).join(' or '));
}

function kinds<T extends string>(value: unknown, key: string, choices: readonly T[]): readonly T[] {
  return strings(value, key).map((kind) => {
    const known = choices.find((candidate) => candidate === kind);
    if (known === undefined) throw new Error(`policy: unknown kind "${kind}" in ${key}; expected ${choices.join(', ')}`);
    return known;
  });
}

function flag(raw: Json, key: 'requirePins' | 'requireAuditIntegrity' | 'localOnly'): boolean {
  const value = raw[key] ?? DEFAULT_POLICY[key];
  return typeof value === 'boolean' ? value : fail(key, 'true or false');
}

function canaryList(value: unknown): readonly string[] {
  const canaries = strings(value, 'canaries');
  // The message must not quote one.
  if (canaries.some((canary) => canary.length < MIN_CANARY_CHARS)) fail('canaries', `strings of at least ${MIN_CANARY_CHARS} characters`);
  return canaries;
}

function cdpMethods(value: unknown): readonly string[] {
  const methods = strings(value, 'blockedCdpMethods');
  const malformed = methods.find((method) => !/^[A-Z][A-Za-z]*\.(?:[a-z][A-Za-z]*|\*)$/.test(method));
  if (malformed !== undefined) throw new Error(`policy: "${malformed}" in blockedCdpMethods is not a DevTools method such as "Runtime.evaluate" or "Debugger.*"`);
  return methods;
}

function actionPatterns(value: unknown, key: 'blockedActions' | 'requireApprovalPatterns'): readonly string[] {
  const patterns = strings(value, key);
  for (const pattern of patterns) {
    try {
      compileActions({ [key]: [pattern] });
    } catch (cause) {
      throw new Error(`policy: "${pattern}" in ${key} is not a valid pattern: ${(cause as Error).message}`, { cause });
    }
  }
  return patterns;
}

function collectorUrl(value: unknown, key: string, headersKey: string): URL {
  const parsed = typeof value === 'string' && URL.canParse(value) ? new URL(value) : null;
  if (!parsed || !['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
    return fail(key, `an http(s) URL without credentials; put those in "${headersKey}"`);
  }
  return parsed;
}

function headerMap(value: unknown, key: string): Readonly<Record<string, string>> {
  const headers = object(value, key, Object.keys(value ?? {}));
  if (!Object.values(headers).every((entry) => typeof entry === 'string')) fail(key, 'an object of strings');
  try {
    new Headers(headers as Record<string, string>);
  } catch {
    // The cause would quote the value, which is usually a token.
    fail(key, 'valid HTTP headers');
  }
  return headers as Record<string, string>;
}

/** Collectors are named by their base address, or in full if they do not use the standard path. */
export function parseOtlpEndpoint(value: unknown): string {
  const url = collectorUrl(value, 'otlpEndpoint', 'otlpHeaders');
  if (url.pathname === '/') url.pathname = '/v1/logs';
  return url.href;
}

export function parseWebhook(value: unknown): WebhookPolicy {
  const { url, headers, minSeverity } = object(value, 'webhook', ['url', 'headers', 'minSeverity']);
  return {
    url: collectorUrl(url, 'webhook.url', 'headers').href,
    ...(headers === undefined ? {} : { headers: headerMap(headers, 'webhook.headers') }),
    ...(minSeverity === undefined ? {} : { minSeverity: oneOf(minSeverity, 'webhook.minSeverity', SEVERITIES) }),
  };
}

/** Validates a parsed policy file and fills in defaults. Throws on unknown keys, wrong types and contradictions. */
export function parsePolicy(value: unknown): Policy {
  const raw = object(value, 'the policy', [...Object.keys(DEFAULT_POLICY), 'webhook', 'otlpEndpoint', 'otlpHeaders']);
  const max = raw['maxToolOutputBytes'] ?? DEFAULT_POLICY.maxToolOutputBytes;
  if (!Number.isSafeInteger(max) || (max as number) < MIN_OUTPUT_BYTES) fail('maxToolOutputBytes', `an integer of at least ${MIN_OUTPUT_BYTES}`);
  const ttl = raw['taintTtlMinutes'] ?? DEFAULT_POLICY.taintTtlMinutes;
  if (!Number.isSafeInteger(ttl) || (ttl as number) < 1 || (ttl as number) > MAX_TTL_MINUTES) fail('taintTtlMinutes', `an integer from 1 to ${MAX_TTL_MINUTES}`);
  if (raw['otlpHeaders'] !== undefined && raw['otlpEndpoint'] === undefined) fail('otlpHeaders', 'used together with "otlpEndpoint"');
  const blockedTools = strings(raw['blockedTools'], 'blockedTools');
  const allowedUnsafeTools = strings(raw['allowedUnsafeTools'], 'allowedUnsafeTools');
  const both = blockedTools.find((tool) => allowedUnsafeTools.includes(tool));
  if (both !== undefined) throw new Error(`policy: "${both}" is in both blockedTools and allowedUnsafeTools`);
  const pointless = allowedUnsafeTools.find((tool) => !UNSAFE_TOOLS.has(tool));
  if (pointless !== undefined) {
    throw new Error(`policy: "${pointless}" in allowedUnsafeTools is not blocked by default; expected ${[...UNSAFE_TOOLS].join(', ')}`);
  }
  return {
    mode: oneOf(raw['mode'] ?? DEFAULT_POLICY.mode, 'mode', ['enforce', 'audit']),
    sensitiveOrigins: origins(raw['sensitiveOrigins'], 'sensitiveOrigins'),
    trustedOrigins: origins(raw['trustedOrigins'], 'trustedOrigins'),
    blockedOrigins: origins(raw['blockedOrigins'], 'blockedOrigins'),
    blockedTools,
    allowedUnsafeTools,
    allowedSecrets: kinds(raw['allowedSecrets'], 'allowedSecrets', SECRET_KINDS),
    canaries: canaryList(raw['canaries']),
    blockedCdpMethods: cdpMethods(raw['blockedCdpMethods']),
    blockedActions: actionPatterns(raw['blockedActions'], 'blockedActions'),
    requireApprovalPatterns: actionPatterns(raw['requireApprovalPatterns'], 'requireApprovalPatterns'),
    maxToolOutputBytes: max as number,
    taintTtlMinutes: ttl as number,
    taintMode: oneOf(raw['taintMode'] ?? DEFAULT_POLICY.taintMode, 'taintMode', ['balanced', 'strict']),
    extraSecrets: kinds(raw['extraSecrets'], 'extraSecrets', EXTRA_SECRET_KINDS),
    requirePins: flag(raw, 'requirePins'),
    requireAuditIntegrity: flag(raw, 'requireAuditIntegrity'),
    localOnly: flag(raw, 'localOnly'),
    scanFailOn: oneOf(raw['scanFailOn'] ?? DEFAULT_POLICY.scanFailOn, 'scanFailOn', ['high', 'medium']),
    ...(raw['webhook'] === undefined ? {} : { webhook: parseWebhook(raw['webhook']) }),
    ...(raw['otlpEndpoint'] === undefined ? {} : { otlpEndpoint: parseOtlpEndpoint(raw['otlpEndpoint']) }),
    ...(raw['otlpHeaders'] === undefined ? {} : { otlpHeaders: headerMap(raw['otlpHeaders'], 'otlpHeaders') }),
  };
}

/** An explicit block always wins over an exception. */
export function isToolBlocked({ blockedTools, allowedUnsafeTools }: Policy, tool: string): boolean {
  return blockedTools.includes(tool) || (UNSAFE_TOOLS.has(tool) && !allowedUnsafeTools.includes(tool));
}

export function isCdpMethodBlocked({ blockedCdpMethods }: Policy, method: string): boolean {
  return blockedCdpMethods.includes(method) || blockedCdpMethods.includes(`${method.split('.')[0]}.*`);
}

export interface TightenedPolicy {
  readonly policy: Policy;
  /** Fields of `file` that would have weakened protection and were left out. */
  readonly ignored: readonly (keyof Policy)[];
}

/**
 * Applies a policy nobody vouched for, such as one that came with a cloned repository. It can add restrictions only.
 * Its `sensitiveOrigins` also count as trusted, so judge egress by `base` as well (see `combineWalls`).
 */
export function tightenPolicy(base: Policy, file: Policy): TightenedPolicy {
  const union = <T extends string>(first: readonly T[], second: readonly T[]): T[] => [...new Set([...first, ...second])];
  const loosens: Readonly<Partial<Record<keyof Policy, boolean>>> = {
    mode: file.mode === 'audit' && base.mode === 'enforce',
    trustedOrigins: file.trustedOrigins.some((origin) => !base.trustedOrigins.includes(origin)),
    allowedUnsafeTools: file.allowedUnsafeTools.some((tool) => !base.allowedUnsafeTools.includes(tool)),
    allowedSecrets: file.allowedSecrets.some((kind) => !base.allowedSecrets.includes(kind)),
    maxToolOutputBytes: file.maxToolOutputBytes > base.maxToolOutputBytes,
    taintTtlMinutes: file.taintTtlMinutes < Math.min(base.taintTtlMinutes, DEFAULT_POLICY.taintTtlMinutes),
    // It would keep the user's own webhook from starting.
    localOnly: file.localOnly && !base.localOnly,
    // These would send audit events to an address the user never chose.
    webhook: file.webhook !== undefined,
    otlpEndpoint: file.otlpEndpoint !== undefined,
    otlpHeaders: file.otlpHeaders !== undefined,
  };
  return {
    policy: {
      ...base,
      sensitiveOrigins: union(base.sensitiveOrigins, file.sensitiveOrigins),
      blockedOrigins: union(base.blockedOrigins, file.blockedOrigins),
      blockedTools: union(base.blockedTools, file.blockedTools),
      canaries: union(base.canaries, file.canaries),
      blockedCdpMethods: union(base.blockedCdpMethods, file.blockedCdpMethods),
      blockedActions: union(base.blockedActions, file.blockedActions),
      requireApprovalPatterns: union(base.requireApprovalPatterns, file.requireApprovalPatterns),
      maxToolOutputBytes: Math.min(base.maxToolOutputBytes, file.maxToolOutputBytes),
      taintTtlMinutes: Math.max(base.taintTtlMinutes, file.taintTtlMinutes),
      taintMode: file.taintMode === 'strict' ? 'strict' : base.taintMode,
      extraSecrets: union(base.extraSecrets, file.extraSecrets),
      requirePins: base.requirePins || file.requirePins,
      requireAuditIntegrity: base.requireAuditIntegrity || file.requireAuditIntegrity,
      scanFailOn: file.scanFailOn === 'medium' ? 'medium' : base.scanFailOn,
    },
    ignored: (Object.keys(loosens) as (keyof Policy)[]).filter((field) => loosens[field]),
  };
}
