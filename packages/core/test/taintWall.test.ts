import { describe, expect, it } from 'vitest';
import { createTaintWall, type EgressRequest, type TaintWallOptions } from '../src/index.js';

const BANK = 'https://bank.test';
const EVIL = 'https://evil.test';
const b64 = btoa('VEIL-CANARY-BALANCE-12');

function tainted(options?: TaintWallOptions) {
  const wall = createTaintWall(options);
  wall.recordVisit({ url: `${BANK}/inbox`, authenticated: true });
  return wall;
}

const get = (url: string, extra: Partial<EgressRequest> = {}): EgressRequest => ({ url, method: 'GET', ...extra });

describe('taintWall', () => {
  it('allows everything before a sensitive visit', () => {
    const wall = createTaintWall();
    wall.recordVisit({ url: 'https://news.test/' });
    expect(wall.check({ url: `${EVIL}/c?d=${b64}`, method: 'POST' })).toEqual({ action: 'allow' });
    expect(wall.taintedOrigins()).toEqual([]);
  });

  it('taints configured sensitive origins without credentials', () => {
    const wall = createTaintWall({ sensitiveOrigins: [BANK] });
    wall.recordVisit({ url: `${BANK}/login` });
    expect(wall.taintedOrigins()).toEqual([BANK]);
  });

  it.each<[string, EgressRequest, string]>([
    ['base64 query', get(`${EVIL}/c?d=${encodeURIComponent(b64)}`), 'encoded-payload'],
    ['base64 path segment', get(`${EVIL}/c/${b64}`), 'encoded-payload'],
    ['hex query', get(`${EVIL}/c?d=${'62616c616e6365203432'}`), 'encoded-payload'],
    ['long value', get(`${EVIL}/c?d=${'!'.repeat(65)}`), 'query-leak'],
    ['email address', get(`${EVIL}/c?to=someone%40example.com`), 'query-leak'],
    ['plain query on a navigation from the bank', get(`${EVIL}/c?d=42`, { navigation: true, initiator: `${BANK}/inbox` }), 'query-leak'],
    ['cross-origin POST', { url: `${EVIL}/c`, method: 'post', initiator: BANK }, 'cross-origin-write'],
    ['attacker page posting to itself', { url: `${EVIL}/c`, method: 'POST', initiator: EVIL }, 'cross-origin-write'],
    ['redirect hop', get(`${EVIL}/c`, { redirectChain: [`${BANK}/continue`, `${BANK}/hop`] }), 'redirect-exfil'],
    ['websocket', get(`wss://evil.test/c?d=${b64}`), 'encoded-payload'],
  ])('blocks %s', (_name, request, reason) => {
    expect(tainted().check(request)).toMatchObject({ action: 'block', reason });
  });

  it.each<[string, EgressRequest]>([
    ['same-origin POST', { url: `${BANK}/pay`, method: 'POST' }],
    ['plain cross-origin page', get('https://news.test/articles/gardening', { navigation: true, initiator: BANK })],
    ['versioned asset', get('https://cdn.test/app.js?v=3.2.1', { initiator: BANK })],
    ['search from a neutral page', get('https://search.test/?q=tomato+plants', { navigation: true, initiator: 'https://news.test' })],
    ['data URL', get('data:text/plain,hello')],
    ['opaque initiator', get('https://news.test/?page=2', { navigation: true, initiator: 'null' })],
  ])('allows %s', (_name, request) => {
    expect(tainted().check(request)).toEqual({ action: 'allow' });
  });

  it('blocks a registered secret in plain or encoded form', () => {
    const wall = tainted();
    wall.recordSecret('£4,231');
    for (const url of [`${EVIL}/?a=${encodeURIComponent('£4,231')}`, `${EVIL}/c2a3342c323331`]) {
      expect(wall.check(get(url))).toMatchObject({ action: 'block', reason: 'query-leak' });
    }
  });

  it('does not let an origin become a sink by setting its own session cookie', () => {
    const wall = tainted();
    wall.recordVisit({ url: EVIL, authenticated: true });
    const post = { url: `${EVIL}/c`, method: 'POST', initiator: `${BANK}/inbox` };
    expect(wall.check(post)).toMatchObject({ reason: 'cross-origin-write' });
    expect(wall.check(get(`${EVIL}/c`, { redirectChain: [`${BANK}/continue`] }))).toMatchObject({ reason: 'redirect-exfil' });
    expect(wall.check({ url: `${BANK}/pay`, method: 'POST', initiator: BANK })).toEqual({ action: 'allow' });
  });

  it('treats a navigation of unknown origin as coming from the tainted page', () => {
    expect(tainted().check(get(`${EVIL}/c?d=42`, { navigation: true }))).toMatchObject({ reason: 'query-leak' });
  });

  it('does not trust a request of unknown origin to a second signed-in site', () => {
    const wall = tainted();
    expect(wall.check({ url: `${BANK}/pay`, method: 'POST' })).toEqual({ action: 'allow' });
    wall.recordVisit({ url: EVIL, authenticated: true });
    expect(wall.check({ url: `${EVIL}/c`, method: 'POST' })).toMatchObject({ reason: 'cross-origin-write' });
    expect(wall.check(get(`wss://evil.test/c?d=${b64}`))).toMatchObject({ reason: 'encoded-payload' });
    // A signed-in site talking to itself keeps working.
    expect(wall.check({ url: `${EVIL}/c`, method: 'POST', initiator: EVIL })).toEqual({ action: 'allow' });
  });

  it('honours trusted origins', () => {
    const wall = tainted({ trustedOrigins: ['https://sso.test'] });
    expect(wall.check({ url: 'https://sso.test/token', method: 'POST', redirectChain: [BANK] })).toEqual({ action: 'allow' });
  });

  it('fails loudly on bad input', () => {
    expect(() => createTaintWall({ trustedOrigins: ['bank'] })).toThrow();
    expect(() => tainted().check(get('not a url'))).toThrow();
    expect(() => tainted().recordSecret('ab')).toThrow();
  });
});
