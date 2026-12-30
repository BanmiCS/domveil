import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_POLICY, EXTRA_SECRET_KINDS, parsePolicy, tightenPolicy } from '@domveil/core';
import { undoChanges } from '../src/backup.js';
import { parseHttpOptions } from '../src/httpOptions.js';
import { parseOptions, resolveSettings } from '../src/options.js';
import { applyPreset, parsePolicyArgs, PRESETS, runPolicy, type PolicyPreset } from '../src/presets.js';
import { parseProtectArgs, runProtect } from '../src/protect.js';
import { parseScanArgs } from '../src/scan.js';

let home: string;
let file: string;
let env: NodeJS.ProcessEnv;
let printed: string[];

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'domveil-presets-'));
  file = join(home, '.domveil', 'policy.json');
  env = { DOMVEIL_POLICY_FILE: file, DOMVEIL_TRUST_FILE: join(home, 'trust.json'), DOMVEIL_TAINT_FILE: join(home, 'taint.json') };
  printed = [];
  vi.spyOn(console, 'log').mockImplementation((text: string) => void printed.push(text));
});
afterEach(() => vi.restoreAllMocks());

const read = (): unknown => JSON.parse(readFileSync(file, 'utf8'));
const write = (fields: object): void => {
  mkdirSync(join(home, '.domveil'), { recursive: true });
  writeFileSync(file, JSON.stringify(fields));
};
const settings = (flags: Record<string, string> = {}) => resolveSettings(new Map(Object.entries(flags)), home, env);
const run = (...args: string[]): void => runPolicy(parsePolicyArgs([...args, ...(args[0] === 'preset' && !args.includes('--print') ? ['--backup-dir', join(home, 'backups')] : [])]), env, home);

describe('presets', () => {
  it.each(Object.keys(PRESETS))('%s is a valid policy that gets less strict nowhere', (name) => {
    const { policy } = applyPreset(name as PolicyPreset);
    expect(parsePolicy(JSON.parse(JSON.stringify(policy)))).toEqual(policy);
    // Tightening the defaults by it changes nothing about it but what a found file may not say.
    expect(tightenPolicy(DEFAULT_POLICY, policy).policy).toEqual({ ...policy, localOnly: false });
  });

  it('say what they promise', () => {
    expect(applyPreset('default').policy).toEqual(DEFAULT_POLICY);
    expect(applyPreset('strict').policy).toMatchObject({ taintMode: 'strict', requirePins: false });
    expect(applyPreset('enterprise').policy).toMatchObject({ taintMode: 'strict', requirePins: true, requireAuditIntegrity: true, scanFailOn: 'medium', localOnly: false });
    expect(applyPreset('sovereign-ksa').policy).toMatchObject({ taintMode: 'strict', requirePins: true, requireAuditIntegrity: true, localOnly: true, extraSecrets: EXTRA_SECRET_KINDS });
  });

  it('keep lists, drop exceptions, and say so', () => {
    const lists = { sensitiveOrigins: ['bank.test'], trustedOrigins: ['api.test'], blockedOrigins: ['evil.test'], blockedTools: ['x'], canaries: ['canary-123'], blockedActions: ['wire'], requireApprovalPatterns: ['pay'], blockedCdpMethods: ['Debugger.*'] };
    const before = parsePolicy({ ...lists, mode: 'audit', allowedSecrets: ['jwt'], allowedUnsafeTools: ['evaluate_script'], webhook: { url: 'https://siem.test/x' }, otlpEndpoint: 'http://127.0.0.1:4318' });
    expect(applyPreset('enterprise', before)).toEqual({ policy: expect.objectContaining({ ...lists, mode: 'enforce', allowedSecrets: [], allowedUnsafeTools: [], webhook: { url: 'https://siem.test/x' } }), dropped: ['mode', 'allowedUnsafeTools', 'allowedSecrets'] });
    const { policy, dropped } = applyPreset('sovereign-ksa', before);
    expect(policy).not.toHaveProperty('webhook');
    expect(policy.otlpEndpoint).toBe('http://127.0.0.1:4318/v1/logs');
    expect(dropped).toContain('webhook');
    expect(applyPreset('sovereign-ksa', { ...before, trustedOrigins: ['siem.test'] }).policy).toHaveProperty('webhook');
  });
});

describe('domveil policy', () => {
  it('writes the file, saves the one before, and takes it back', () => {
    run('preset', 'strict');
    expect(read()).toEqual(applyPreset('strict').policy);
    expect(settings()).toMatchObject({ userPolicy: file, policy: { taintMode: 'strict' }, walls: [expect.anything()] });
    write({ trustedOrigins: ['api.test'], mode: 'audit' });
    const before = readFileSync(file, 'utf8');
    run('preset', 'enterprise');
    expect(read()).toMatchObject({ trustedOrigins: ['api.test'], mode: 'enforce', requirePins: true });
    expect(printed.join('\n')).toContain('No longer in force: mode');
    run('preset', 'enterprise');
    expect(printed.at(-1)).toContain('says that already');
    undoChanges('latest', join(home, 'backups'));
    expect(readFileSync(file, 'utf8')).toBe(before);
  });

  it('only shows it with --print', () => {
    run('preset', 'sovereign-ksa', '--print');
    expect(JSON.parse(printed.join('\n'))).toEqual(applyPreset('sovereign-ksa').policy);
    expect(existsSync(file)).toBe(false);
  });

  it('does not replace a file that it cannot read', () => {
    write({ blockedOrigin: ['typo.test'] });
    expect(() => run('preset', 'strict')).toThrow('unknown key "blockedOrigin"');
    expect(read()).toEqual({ blockedOrigin: ['typo.test'] });
  });

  it('shows what is in force, without secrets', () => {
    write({ canaries: ['my-canary-01'], webhook: { url: 'https://siem.test/hook/s3cret', headers: { authorization: 'Bearer t0ken' } } });
    writeFileSync(join(home, 'domveil.policy.json'), JSON.stringify({ taintMode: 'strict', mode: 'audit' }));
    run('show', '--json');
    expect(JSON.parse(printed[0]!)).toMatchObject({ userPolicy: file, projectPolicy: join(home, 'domveil.policy.json'), ignoredFields: ['mode'], policy: { mode: 'enforce', taintMode: 'strict', canaries: 1, webhook: { url: 'https://siem.test' } } });
    run('show');
    expect(printed.join('\n')).not.toMatch(/s3cret|t0ken|my-canary/);
  });

  it.each([[], ['set'], ['preset'], ['preset', 'max'], ['preset', 'constructor'], ['show', '--x']])('refuses %s', (...args) => expect(() => parsePolicyArgs(args)).toThrow());
});

describe('domveil protect --preset', () => {
  it('shows it first, then writes it, and --undo takes it back', () => {
    const backups = join(home, 'backups');
    const protect = (...args: string[]): void => runProtect(parseProtectArgs(['--backup-dir', backups, ...args], home, home), { home, cwd: home }, file);
    protect('--preset', 'enterprise');
    expect(existsSync(file)).toBe(false);
    expect(printed.join('\n')).toContain('* preset enterprise');
    protect('--preset', 'enterprise', '--apply');
    expect(read()).toMatchObject({ requirePins: true });
    protect('--preset', 'enterprise', '--apply');
    expect(readdirSync(backups)).toHaveLength(1);
    protect('--undo', 'latest');
    expect(existsSync(file)).toBe(false);
    expect(() => parseProtectArgs(['--undo', 'latest', '--preset', 'strict'], home, home)).toThrow();
    expect(() => parseProtectArgs(['--preset', 'x'], home, home)).toThrow();
  });
});

describe('what the fields do', () => {
  it('localOnly refuses addresses elsewhere', () => {
    write({ localOnly: true, trustedOrigins: ['siem.corp.test'] });
    expect(settings().policy.localOnly).toBe(true);
    for (const url of ['https://siem.test/x', 'http://localhost.evil.test']) {
      expect(() => settings({ '--domveil-webhook': url }), url).toThrow('the webhook is');
      expect(() => settings({ '--domveil-otlp': url }), url).toThrow('the OTLP collector is');
    }
    for (const url of ['http://127.0.0.1:4318', 'http://localhost:4318', 'https://siem.corp.test']) expect(settings({ '--domveil-otlp': url }).policy.otlpEndpoint).toContain(url);
    vi.stubEnv('DOMVEIL_POLICY_FILE', file);
    expect(() => parseHttpOptions(['--upstream', 'https://mcp.test/mcp?token=s3cret'], home)).toThrow(/^(?!.*s3cret).*the upstream server is https:\/\/mcp\.test/);
    expect(parseHttpOptions(['--upstream', 'http://127.0.0.1:9/mcp'], home).upstream.port).toBe('9');
    vi.unstubAllEnvs();
  });

  it('requirePins does not let anyone turn pins off', () => {
    write({ requirePins: true });
    expect(() => parseOptions(['--domveil-no-pin'], env, home)).toThrow('requirePins');
    expect(parseOptions([], env, home).pins).toBeDefined();
  });

  it('scanFailOn is asked only by --ci without --fail-on', () => {
    const ask = vi.fn(() => 'medium' as const);
    expect(parseScanArgs(['--ci'], ask).failOn).toBe('medium');
    expect(parseScanArgs(['--ci', '--fail-on', 'high'], ask).failOn).toBe('high');
    expect(parseScanArgs([], ask).failOn).toBeUndefined();
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it('a found file can only tighten them', () => {
    write({ taintMode: 'strict', extraSecrets: ['iban'], requirePins: true, requireAuditIntegrity: true, localOnly: true, scanFailOn: 'medium' });
    writeFileSync(join(home, 'domveil.policy.json'), JSON.stringify({ taintMode: 'balanced', extraSecrets: ['npm-token'], scanFailOn: 'high' }));
    expect(settings().policy).toMatchObject({ taintMode: 'strict', extraSecrets: ['iban', 'npm-token'], requirePins: true, requireAuditIntegrity: true, localOnly: true, scanFailOn: 'medium' });
    write({});
    writeFileSync(join(home, 'domveil.policy.json'), JSON.stringify({ localOnly: true, requirePins: true }));
    expect(settings()).toMatchObject({ ignoredFields: ['localOnly'], policy: { localOnly: false, requirePins: true } });
  });

  it('--domveil-policy replaces the file of the user', () => {
    write({ taintMode: 'strict' });
    writeFileSync(join(home, 'other.json'), '{}');
    const found = settings({ '--domveil-policy': 'other.json' });
    expect(found.policy.taintMode).toBe('balanced');
    expect(found).not.toHaveProperty('userPolicy');
  });
});

it.each([{ taintMode: 'off' }, { extraSecrets: ['jwt'] }, { requirePins: 1 }, { localOnly: 'yes' }, { scanFailOn: 'low' }])('refuses %j', (fields) => expect(() => parsePolicy(fields)).toThrow('policy:'));
