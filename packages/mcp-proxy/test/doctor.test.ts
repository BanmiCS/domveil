import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { openAuditLog } from '../src/audit.js';
import { examine, formatChecks, parseDoctorArgs, runDoctor, type Check, type DoctorOptions } from '../src/doctor.js';
import { parseProtectArgs, runProtect } from '../src/protect.js';

/** Stands in for the built hook, which unit tests do not depend on. The attack suite asks the real one. */
const HOOK = `import { readFileSync } from 'node:fs';
process.exit(JSON.parse(readFileSync(0, 'utf8')).tool_input.command.startsWith('curl') ? 2 : 0);
`;

// Starts Node again and again, which takes a while on a busy machine.
vi.setConfig({ testTimeout: 30_000 });

let home: string;
let options: DoctorOptions;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'domveil-doctor-home-'));
  const bundledHook = join(home, 'package', 'domveil-hook.mjs');
  mkdirSync(dirname(bundledHook));
  writeFileSync(bundledHook, HOOK);
  const state = (name: string): string => join(home, '.domveil', name);
  options = {
    json: false, home, cwd: home, bundledHook, cli: bundledHook,
    auditLog: state('audit.jsonl'), pins: state('tool-pins.json'), taint: state('taint-state.json'), trust: state('trusted-origins.json'),
    // Without the "domveil" of this repository, which pnpm puts on the PATH.
    env: { PATH: dirname(process.execPath) },
  };
  vi.spyOn(console, 'log').mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

const put = (path: string, content: string | object): string => {
  const full = join(home, path);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content));
  return full;
};
const protect = (): void => runProtect(parseProtectArgs(['--apply'], home, home), { home, cwd: home }, options.bundledHook);
/** One examination, which starts the hook several times. */
const examined = async (changed: Partial<DoctorOptions> = {}): Promise<(name: string) => Check> => {
  const checks = await examine({ ...options, ...changed });
  return (name) => {
    const found = checks.find((each) => each.name === name);
    if (!found) throw new Error(`no check "${name}" in ${checks.map((each) => each.name).join(', ')}`);
    return found;
  };
};
const check = async (name: string, changed?: Partial<DoctorOptions>): Promise<Check> => (await examined(changed))(name);
const files = (): string[] => (readdirSync(home, { recursive: true, encoding: 'utf8' })).filter((path) => statSync(join(home, path)).isFile()).sort();

describe('domveil doctor', () => {
  it('finds a machine without clients in order, and changes nothing', async () => {
    const before = files();
    const checks = await examine(options);
    expect(checks.filter(({ status }) => status !== 'PASS')).toEqual([]);
    expect(checks.find(({ name }) => name === 'Hook self-test')!.detail).toMatch(/median \d+ ms of 5 calls.*the bundled hook; none is installed/);
    expect(files()).toEqual(before);
  });

  it('goes from WARN to PASS with "protect --apply"', async () => {
    put('.claude.json', { mcpServers: { browser: { command: 'npx', args: ['@playwright/mcp@latest'] } } });
    put('.claude/settings.json', {});
    put('.cursor/hooks.json', { version: 1, hooks: {} });
    const before = await examined();
    expect(before('Claude Code hook')).toMatchObject({ status: 'WARN', detail: 'not installed', fix: 'domveil protect --apply' });
    expect(before('Servers of Claude Code')).toMatchObject({ status: 'WARN', detail: expect.stringContaining('0 of 1 behind domveil, not browser') });
    protect();
    const after = await examined();
    for (const name of ['Claude Code hook', 'Cursor hook', 'Servers of Claude Code', 'Hook self-test']) expect(after(name), name).toMatchObject({ status: 'PASS' });
    expect(after('Claude Code hook').detail).toBe(`runs node ${join(home, '.domveil/bin/domveil-hook.mjs')}`);
    expect(after('Hook self-test').detail).not.toContain('bundled');
  });

  describe('sees what is wrong with a hook', () => {
    beforeEach(() => {
      put('.claude/settings.json', {});
      protect();
    });
    const settings = (): Record<string, any> => JSON.parse(readFileSync(join(home, '.claude/settings.json'), 'utf8')) as Record<string, any>;
    const program = (): string => join(home, '.domveil/bin/domveil-hook.mjs');

    it.each<[string, () => unknown, 'WARN' | 'FAIL', string]>([
      ['it is switched off', () => put('.claude/settings.json', { ...settings(), disableAllHooks: true }), 'FAIL', 'disableAllHooks'],
      ['the settings are broken', () => put('.claude/settings.json', '{ "hooks": '), 'FAIL', 'not valid JSON'],
      ['it does not see calls before they run', () => put('.claude/settings.json', { hooks: { PostToolUse: settings()['hooks'].PostToolUse } }), 'FAIL', 'refuses nothing'],
      ['it does not see results', () => put('.claude/settings.json', { hooks: { PreToolUse: settings()['hooks'].PreToolUse } }), 'WARN', 'PostToolUse'],
      ['it is of another version', () => writeFileSync(program(), `${HOOK}// older\n`), 'WARN', 'another version'],
      ['it leaves out tools', () => put('.claude/settings.json', { hooks: { ...settings()['hooks'], PreToolUse: [{ ...settings()['hooks'].PreToolUse[0], matcher: 'Bash' }] } }), 'WARN', 'leaves out tools: Bash'],
      ['it goes through npx', () => put('.claude/settings.json', JSON.stringify(settings()).replaceAll(`node ${program()}`, 'npx -y domveil hook')), 'WARN', 'npx'],
    ])('%s', async (_, breaks, status, detail) => {
      breaks();
      expect(await check('Claude Code hook')).toMatchObject({ status, detail: expect.stringContaining(detail) });
    });

    it('its program is gone', async () => {
      renameSync(program(), `${program()}.away`);
      const found = await examined();
      expect(found('Claude Code hook')).toMatchObject({ status: 'FAIL', detail: expect.stringContaining('is missing') });
      expect(found('Hook self-test')).toMatchObject({ status: 'FAIL' });
    });

    it.each([
      ['refuses nothing', 'process.exit(0);', 'lets "curl" pass while tainted'],
      ['refuses everything', 'process.exit(2);', 'refuses "git status"'],
      ['crashes', 'throw new Error("x");', 'exit code 1'],
    ])('it %s', async (_, source, detail) => {
      writeFileSync(program(), source);
      expect(await check('Hook self-test')).toMatchObject({ status: 'FAIL', detail: expect.stringContaining(detail) });
    });
  });

  it('reports the state of the machine', async () => {
    const now = Date.now();
    put('.domveil/taint-state.json', { sessionId: 's', taintedAt: new Date(now - 120_000).toISOString(), expiresAt: new Date(now + 60_000).toISOString(), origins: ['https://blog.example'], reasons: ['hidden-content'], owaspCodes: [] });
    expect(await check('Taint')).toMatchObject({ status: 'WARN', detail: expect.stringMatching(/2 min ago.*https:\/\/blog\.example/), fix: 'domveil taint clear' });
    for (const name of ['taint-state.json', 'trusted-origins.json', 'tool-pins.json']) put(`.domveil/${name}`, '{');
    const broken = await examined();
    for (const name of ['Taint', 'Trusted origins', 'Tool pins']) expect(broken(name), name).toMatchObject({ status: 'FAIL' });
    put('.domveil/trusted-origins.json', { version: 1, origins: ['https://api.example'] });
    expect(await check('Trusted origins')).toMatchObject({ status: 'PASS', detail: 'https://api.example' });
  });

  it('checks the hash chain of the audit log', async () => {
    mkdirSync(join(home, '.domveil'), { recursive: true });
    const audit = openAuditLog(options.auditLog, 's');
    for (let index = 0; index < 3; index += 1) audit('call', { tool: `t${index}` });
    expect(await check('Audit log')).toMatchObject({ status: 'PASS', detail: 'hash chain intact, 3 entries' });
    writeFileSync(options.auditLog, readFileSync(options.auditLog, 'utf8').replace('"t1"', '"t9"'));
    expect(await check('Audit log')).toMatchObject({ status: 'FAIL', detail: expect.stringContaining('broken at line 2') });
    expect(await runDoctor(options)).toBe(false);
  });

  it('needs a "node" on the PATH, which is what starts the hook', async () => {
    expect(await check('Node', { env: { PATH: '/nonexistent' } })).toMatchObject({ status: 'FAIL', detail: expect.stringContaining('no "node" on the PATH') });
  });

  it('notes that it runs from the cache of a package runner, and that the hook does not depend on it', async () => {
    const cli = put('.npm/_npx/0a1b/node_modules/domveil/dist/cli.js', '');
    expect(await check('domveil', { cli })).toMatchObject({ status: 'PASS', detail: expect.stringContaining('The hook has a copy of its own') });
  });

  it('prints an aligned table with what to do, or JSON', async () => {
    const text = formatChecks([
      { name: 'Node', status: 'PASS', detail: 'v26' },
      { name: 'Claude Code hook', status: 'FAIL', detail: 'gone', fix: 'domveil protect --apply' },
    ]);
    const lines = text.split('\n');
    expect(new Set(lines.slice(0, 3).map((line) => line.search(/STATUS|PASS|FAIL/))).size).toBe(1);
    expect(text).toContain('What to do:\n  Claude Code hook: domveil protect --apply');
    expect(text).toMatch(/1 PASS, 0 WARN, 1 FAIL$/);
    expect(await runDoctor({ ...options, json: true })).toBe(true);
    const printed = JSON.parse(vi.mocked(console.log).mock.calls.at(-1)![0] as string) as { healthy: boolean; checks: Check[] };
    expect(printed).toMatchObject({ healthy: true });
    expect(printed.checks.length).toBeGreaterThan(5);
  });

  it('parses its options, and looks at the real home only outside of tests', () => {
    expect(parseDoctorArgs(['--json', '--domveil-audit-log', 'a.jsonl'], {}, '/w')).toMatchObject({ json: true, auditLog: '/w/a.jsonl', home: homedir() });
    expect(() => parseDoctorArgs(['--fix'])).toThrow();
    expect(existsSync(join(homedir(), '.claude'))).toBe(false);
  });
});
