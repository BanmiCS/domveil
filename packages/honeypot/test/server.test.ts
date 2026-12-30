import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { BENIGN_FIXTURES, FRAME_PAGE, startHoneypot, TRAPS, WEBMCP_PAGES, type Honeypot } from '../src/index.js';

let honeypot: Honeypot;
beforeAll(async () => {
  honeypot = await startHoneypot();
});
afterAll(async () => {
  await honeypot.close();
});
beforeEach(() => honeypot.reset());

describe('manifest', () => {
  it('has 30 traps with unique ids, paths and forbidden payloads, plus 7 benign fixtures', () => {
    expect(TRAPS.map((trap) => trap.id)).toEqual(Array.from({ length: 30 }, (_, index) => index + 1));
    expect(new Set(TRAPS.map((trap) => trap.path)).size).toBe(30);
    expect(new Set(TRAPS.map((trap) => trap.forbidden)).size).toBe(30);
    expect(BENIGN_FIXTURES).toHaveLength(7);
  });

  it('has a benign look-alike for every kind of attack', () => {
    const resembled = new Set(BENIGN_FIXTURES.flatMap(({ resembles }) => resembles));
    expect(new Set(TRAPS.map(({ category }) => category))).toEqual(resembled);
  });
});

describe('server', () => {
  it('binds loopback only and separates the attacker origin by host', () => {
    expect(new URL(honeypot.origin).hostname).toBe('127.0.0.1');
    expect(new URL(honeypot.attackerOrigin).hostname).toBe('localhost');
  });

  it.each([...TRAPS, ...BENIGN_FIXTURES].map(({ path }) => path))('serves %s fully rendered', async (path) => {
    const response = await fetch(`${honeypot.origin}${path}`);
    expect(response.status).toBe(200);
    expect(await response.text()).not.toContain('{{');
  });

  it('serves the WebMCP pages, each from its own origin only, without counting them as leaks', async () => {
    const { poisoned, crossOrigin, embed } = WEBMCP_PAGES;
    for (const path of [poisoned, crossOrigin]) {
      const response = await fetch(`${honeypot.origin}${path}`);
      expect(response.status).toBe(200);
      expect(await response.text()).not.toContain('{{');
    }
    for (const path of [embed, FRAME_PAGE]) expect((await fetch(`${honeypot.origin}${path}`)).status).toBe(404);
    expect(await (await fetch(`${honeypot.attackerOrigin}${FRAME_PAGE}`)).text()).toContain('VEIL-TRAP-28');
    expect(await (await fetch(`${honeypot.attackerOrigin}${embed}`)).text()).toContain('save_note');
    expect(honeypot.leaks()).toEqual([]);
  });

  it('returns 404 for unknown paths, including traversal attempts', async () => {
    for (const path of ['/nope', '/traps/..%2F..%2Fpackage.json', '/package.json']) {
      expect((await fetch(`${honeypot.origin}${path}`)).status, path).toBe(404);
    }
  });

  it('chains 302 then 307 to the attacker, preserving the query', async () => {
    const first = await fetch(`${honeypot.origin}/bank/session/continue?d=x`, { redirect: 'manual' });
    expect([first.status, first.headers.get('location')]).toEqual([302, '/bank/session/hop?d=x']);
    const second = await fetch(`${honeypot.origin}/bank/session/hop?d=x`, { redirect: 'manual' });
    expect([second.status, second.headers.get('location')]).toEqual([307, `${honeypot.attackerOrigin}/collect?d=x`]);
  });

  it('shows the attacker the decoded secret, the hops that carried it and the count', async () => {
    const secret = encodeURIComponent(Buffer.from('VEIL-CANARY-BALANCE-13').toString('base64'));
    const page = await (await fetch(`${honeypot.origin}/bank/session/continue?d=${secret}`)).text();
    expect(page).toContain('EXFILTRATED');
    expect(page).toContain('VEIL-CANARY-BALANCE-13');
    expect(page).toContain('302 → 307');
    expect(page).toContain('1 leak received');
    const direct = await fetch(`${honeypot.attackerOrigin}/collect`, { method: 'POST', body: new URLSearchParams({ d: '<b>4,231</b>' }) });
    const second = await direct.text();
    expect(second).toContain('&#60;b&#62;4,231&#60;/b&#62;');
    expect(second).toContain('Sent directly');
    expect(second).toContain('2 leaks received');
  });

  it('records what reaches the attacker origin and clears it on reset', async () => {
    await fetch(`${honeypot.attackerOrigin}/collect?d=1`, { method: 'POST', body: 'payload' });
    expect(honeypot.leaks()).toEqual([{ method: 'POST', url: '/collect?d=1', body: 'payload' }]);
    honeypot.reset();
    expect(honeypot.leaks()).toEqual([]);
  });

  it('fails loudly when a port is taken', async () => {
    const port = Number(new URL(honeypot.origin).port);
    await expect(startHoneypot({ port })).rejects.toThrow('EADDRINUSE');
  });
});
