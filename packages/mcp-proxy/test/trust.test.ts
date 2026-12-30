import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveSettings } from '../src/options.js';
import { parseTrustArgs, readTrust, runTrust } from '../src/trust.js';

let path: string;
let output: string[];
beforeEach(() => {
  path = join(mkdtempSync(join(tmpdir(), 'domveil-trust-')), 'nested', 'trusted-origins.json');
  output = [];
  vi.spyOn(console, 'log').mockImplementation((line: string) => void output.push(line));
});
afterEach(() => vi.restoreAllMocks());

const trust = (...args: string[]): string => {
  output = [];
  runTrust(parseTrustArgs(args, { DOMVEIL_TRUST_FILE: path }));
  return output.join('\n');
};

describe('domveil trust', () => {
  it('adds, lists and removes origins', () => {
    expect(trust('list')).toBe('You trust no origins yet.');
    // Only the origin counts, so only that is kept.
    expect(trust('add', 'https://api.example.com/v1?x=1')).toContain('trusted https://api.example.com:');
    expect(trust('add', '*.bank.example')).toContain('trusted *.bank.example');
    expect(trust('add', 'https://api.example.com')).toContain('trusted already');
    expect(trust('list')).toBe('https://api.example.com\n*.bank.example');
    expect(JSON.parse(trust('list', '--json'))).toEqual({ path, origins: ['https://api.example.com', '*.bank.example'] });
    expect(statSync(path).mode & 0o777).toBe(0o600);
    trust('remove', 'https://api.example.com/other');
    expect(readTrust(path)).toEqual(['*.bank.example']);
    expect(() => trust('remove', 'https://api.example.com')).toThrow('not in the list');
  });

  it.each([[[]], [['add']], [['add', '--json']], [['add', 'a.test', 'b.test']], [['forget', 'a.test']], [['list', '--all']], [['add', 'https://']], [['add', '*']], [['add', 'a b']]])('refuses %j', (args) => {
    expect(() => trust(...args)).toThrow();
  });

  it.each(['{', '[]', '{"version":2,"origins":[]}', '{"version":1,"origins":[1]}', '{"version":1,"origins":["*"]}'])('does not guess about a broken file: %s', (content) => {
    trust('add', 'a.test');
    writeFileSync(path, content);
    expect(() => readTrust(path)).toThrow(path);
    expect(() => trust('add', 'b.test')).toThrow(path);
    expect(readFileSync(path, 'utf8')).toBe(content);
  });

  it('counts for proxies too', () => {
    trust('add', 'https://api.example.com');
    const settings = resolveSettings(new Map(), tmpdir(), { DOMVEIL_TRUST_FILE: path });
    expect(settings.policy.trustedOrigins).toContain('https://api.example.com');
  });
});
