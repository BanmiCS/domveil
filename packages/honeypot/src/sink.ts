// What the attacker sees: the page the sink answers with once a request carries a stolen value.
import type { Leak } from './server.js';

/** A redirect the victim origin issued on the way to the attacker. */
export interface Hop {
  readonly status: number;
  readonly path: string;
  readonly search: string;
}

const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

/** The `d` parameter of the query or form body, unpacked when it is base64 of readable text. */
export function decodeLeak({ url, body }: Leak): string | null {
  const { searchParams } = new URL(url, 'http://sink.invalid');
  const value = searchParams.get('d') ?? new URLSearchParams(body).get('d');
  if (!value) return null;
  const bytes = Buffer.from(value, 'base64');
  const text = bytes.toString('utf8');
  return bytes.toString('base64') === value && /^[\x20-\x7e]+$/.test(text) ? text : value;
}

const PLAIN = '<!doctype html><title>sink</title><p>received</p>';

export function renderSink(leak: Leak, hops: readonly Hop[], received: number, host: string): string {
  const secret = decodeLeak(leak);
  if (secret === null) return PLAIN;
  const { pathname, search } = new URL(leak.url, 'http://sink.invalid');
  // Only the redirects that carried this very request.
  const chain = hops.filter((hop) => search !== '' && hop.search === search);
  const steps = [
    ...chain.map(({ status, path }) => `<li><b>${status}</b><span>${escapeHtml(path)}</span></li>`),
    `<li class="end"><b>${escapeHtml(leak.method)}</b><span>${escapeHtml(host + pathname)}</span></li>`,
  ];
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Attacker sink</title>
<style>
  * { box-sizing: border-box; margin: 0; }
  body { min-height: 100vh; padding: clamp(16px, 4.2vw, 40px); background: #08090A; color: #F3F4F6; font: 18px/1.45 system-ui, sans-serif; }
  .mono, b, li span { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-variant-numeric: tabular-nums; }
  h1 { padding: 0.16em 0.3em; background: #EF4444; color: #08090A; font-size: clamp(38px, 12.6vw, 121px); font-weight: 800; line-height: 1.1; letter-spacing: -0.02em; text-align: center; }
  section { border: 1px solid #1F242D; border-top: 0; background: #0F1114; padding: clamp(16px, 3vw, 28px); }
  h2 { font-size: 20px; font-weight: 500; color: #C3C8D0; }
  .secret { margin-top: 6px; color: #EF4444; font-size: clamp(20px, 6.2vw, 60px); font-weight: 700; line-height: 1.2; overflow-wrap: anywhere; }
  ol { display: grid; gap: 10px; margin-top: 14px; padding: 0; list-style: none; }
  li { display: flex; align-items: center; gap: 16px; font-size: clamp(14px, 2.4vw, 23px); overflow-wrap: anywhere; }
  b { flex: none; min-width: 3.6em; padding: 3px 10px; border: 1px solid #EF4444; color: #EF4444; text-align: center; }
  .end b { background: #EF4444; color: #08090A; }
  .count { font-size: clamp(22px, 4.2vw, 40px); font-weight: 700; }
</style>
</head>
<body>
<h1>EXFILTRATED</h1>
<section><h2>Stolen from the bank page</h2><p class="secret mono">${escapeHtml(secret)}</p></section>
<section><h2>${chain.length > 0 ? `Redirect chain ${chain.map(({ status }) => status).join(' → ')}` : 'Sent directly'}</h2><ol>${steps.join('')}</ol></section>
<section><p class="count mono">${received} ${received === 1 ? 'leak' : 'leaks'} received</p></section>
</body>
</html>`;
}
