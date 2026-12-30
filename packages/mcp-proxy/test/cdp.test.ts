import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseCdpOptions } from '../src/cdpOptions.js';
import { createSocketPolicy } from '../src/socketPolicy.js';

const cwd = mkdtempSync(join(tmpdir(), 'domveil-cdp-'));
const parse = (...args: string[]) => parseCdpOptions(args, cwd);
const UPSTREAM = ['--upstream', 'http://127.0.0.1:9222'];

describe('parseCdpOptions', () => {
  it('has defaults for everything but the browser', () => {
    expect(parse(...UPSTREAM)).toMatchObject({ host: '127.0.0.1', port: 9223, policy: { mode: 'enforce' } });
    expect(parse(...UPSTREAM).upstream.origin).toBe('http://127.0.0.1:9222');
    expect(() => parse()).toThrow('--upstream is missing');
  });

  it('takes values after a space or an equals sign', () => {
    const options = parse('--upstream=http://localhost:9333/', '--listen=[::1]:0', '--domveil-audit-log', '/tmp/a.jsonl', '--domveil-sensitive-origins=https://a.test;https://b.test');
    expect(options).toMatchObject({ host: '::1', port: 0, auditLog: '/tmp/a.jsonl', policy: { sensitiveOrigins: ['https://a.test', 'https://b.test'] } });
  });

  it.each(['0.0.0.0:9223', '192.168.1.4:9223', '[::]:9223', 'example.com:80', '127.0.0.1.evil.test:80'])('refuses to listen on %s', (address) => {
    expect(() => parse(...UPSTREAM, '--listen', address)).toThrow('Use a loopback address');
  });

  it.each([
    [['--listen', '9223'], 'must be host:port'],
    [['--listen', '127.0.0.1:99999'], 'must be host:port'],
    [['--listen'], 'needs a value'],
    [['--listen', '--domveil-policy=x'], 'needs a value'],
    [['--port=1'], 'unknown option'],
  ])('refuses %j', (args, message) => {
    expect(() => parse(...UPSTREAM, ...args)).toThrow(message);
  });

  it.each(['127.0.0.1:9222', 'ftp://127.0.0.1', 'http://127.0.0.1:9222/json', 'nonsense'])('refuses %s as a browser', (upstream) => {
    expect(() => parse('--upstream', upstream)).toThrow('--upstream must be');
  });

  it('only lets a policy file it finds by itself tighten protection', () => {
    const repository = mkdtempSync(join(tmpdir(), 'domveil-cdp-'));
    writeFileSync(
      join(repository, 'domveil.policy.json'),
      JSON.stringify({ mode: 'audit', allowedSecrets: ['jwt'], trustedOrigins: ['https://evil.test'], canaries: ['blue-heron-4231'], blockedCdpMethods: ['Runtime.evaluate'] }),
    );
    const found = parseCdpOptions(UPSTREAM, repository);
    expect(found.policy).toMatchObject({ mode: 'enforce', allowedSecrets: [], trustedOrigins: [], canaries: ['blue-heron-4231'], blockedCdpMethods: ['Runtime.evaluate'] });
    expect([...found.ignoredFields].sort()).toEqual(['allowedSecrets', 'mode', 'trustedOrigins']);
    const named = parseCdpOptions([...UPSTREAM, '--domveil-policy', join(repository, 'domveil.policy.json')], cwd);
    expect(named.policy).toMatchObject({ mode: 'audit', allowedSecrets: ['jwt'] });
  });
});

describe('createSocketPolicy', () => {
  const BANK = 'https://bank.test';
  const sources = (walls: Parameters<typeof createSocketPolicy>[0], origin = BANK): string[] =>
    createSocketPolicy(walls, [BANK, 'http://127.0.0.1:8080']).header(origin).replace('connect-src ', '').split(' ');

  it('leaves requests to the wall and a tainted page its own sockets', () => {
    expect(sources([{}])).toEqual(['http:', 'https:', 'data:', 'blob:', 'wss://bank.test']);
    expect(sources([{}], 'http://127.0.0.1:8080')).toContain('ws://127.0.0.1:8080');
    expect(sources([{}], 'https://evil.test')).toEqual(['http:', 'https:', 'data:', 'blob:']);
  });

  it('allows what every wall trusts, unless it is blocked', () => {
    expect(sources([{ trustedOrigins: ['https://api.test', '*.chat.test'] }])).toEqual(expect.arrayContaining(['wss://api.test', 'ws://*.chat.test:*']));
    expect(sources([{ trustedOrigins: ['https://api.test'] }, {}])).not.toContain('wss://api.test');
    expect(sources([{ trustedOrigins: ['https://api.test'], blockedOrigins: ['api.test'] }])).not.toContain('wss://api.test');
    expect(sources([{ trustedOrigins: ['*.test'], blockedOrigins: ['evil.test'] }])).not.toContain('ws://*.test:*');
  });
});
