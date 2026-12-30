/** Origin of an http(s) or ws(s) URL; null for schemes that never leave the browser. Throws on invalid URLs. */
export function originOf(url: string): string | null {
  const parsed = new URL(url);
  if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) return null;
  // "bank.com." is the same host as "bank.com".
  const host = parsed.host.replace(/\.(?=:|$)/, '');
  return `${parsed.protocol.replace('ws', 'http')}//${host}`;
}

/** Whether a URL leads to a program on this machine. "localhost.evil.test" does not. */
export const isLoopback = (url: string): boolean => URL.canParse(url) && /^(?:https?|wss?):$/.test(new URL(url).protocol) && /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)$/.test(new URL(url).hostname);

type Matches = (origin: string) => boolean;

const PATTERN = /^(?:(https?|wss?):\/\/)?(\*\.)?(\[[0-9a-f:.]+\]|[^/?#@:*\s\\]+)(?::(\d+|\*))?(?:[/?#].*)?$/i;
const DEFAULT_PORTS: Readonly<Record<string, string>> = { 'http:': '80', 'https:': '443' };

function compile(pattern: string): Matches {
  const [, scheme, wildcard, rawHost = '', port] = PATTERN.exec(pattern.trim()) ?? [];
  if (rawHost === '') throw new Error(`not a network origin: ${pattern}`);
  const url = new URL(`http://${rawHost}${port && port !== '*' ? `:${port}` : ''}`);
  const host = url.hostname.replace(/\.$/, '');
  // A single bare word is far more likely a typo than an intranet host.
  if (!scheme && !host.includes('.') && host !== 'localhost' && !host.startsWith('[')) {
    throw new Error(`not a network origin: ${pattern}`);
  }
  const protocol = scheme && `${scheme.toLowerCase().replace('ws', 'http')}:`;
  // With a scheme a missing port means the default one, as in any origin. A bare host matches every port.
  const anyPort = port === '*' || (!port && !protocol);
  const expected = port ? String(Number(port)) : DEFAULT_PORTS[protocol ?? 'http:'];
  return (origin) => {
    const actual = new URL(origin);
    if (protocol && actual.protocol !== protocol) return false;
    if (!anyPort && (actual.port || DEFAULT_PORTS[actual.protocol]) !== expected) return false;
    return wildcard ? actual.hostname.endsWith(`.${host}`) : actual.hostname === host;
  };
}

/**
 * Compiles origin patterns: `https://bank.com` (exactly that origin), `bank.com` (any scheme and port),
 * `*.bank.com` (subdomains only) and `http://localhost:*` (any port). Throws on anything else.
 */
export function compileOrigins(patterns: readonly string[]): Matches {
  const matchers = patterns.map(compile);
  return (origin) => matchers.some((matches) => matches(origin));
}
