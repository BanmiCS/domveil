import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createPins } from '../src/pins.js';
import { clientConfigs, formatScan, formatVerdict, hideSecrets, judgeScan, parseScanArgs, scan, type ScannedServer } from '../src/scan.js';
import { commandId } from '../src/serverId.js';

const SECRET = 'hunter2-hunter2-hunter2';
const directory = mkdtempSync(join(tmpdir(), 'domveil-scan-'));
let count = 0;

function config(servers: unknown, wrap = (value: unknown): unknown => ({ mcpServers: value })): string {
  const path = join(directory, `${(count += 1)}.json`);
  writeFileSync(path, JSON.stringify(wrap(servers)));
  return path;
}
const one = (server: object, name = 'x'): ScannedServer => scan({ configs: [config({ [name]: server })] }).servers[0]!;
const npx = (...args: string[]) => ({ command: 'npx', args: ['-y', ...args] });

describe('judging servers', () => {
  it.each<[string, object, Partial<ScannedServer>]>([
    ['bare Playwright', npx('@playwright/mcp@latest'), { runs: '@playwright/mcp', kind: 'browser', highRisk: true, wrapped: false, risk: 'high', flags: ['unwrapped-browser', 'unpinned-tools'] }],
    ['bare Puppeteer', npx('@modelcontextprotocol/server-puppeteer'), { kind: 'browser', wrapped: false }],
    ['bare Chrome DevTools', npx('chrome-devtools-mcp@latest', '--no-sandbox'), { kind: 'browser', flags: ['unwrapped-browser', 'no-sandbox', 'unpinned-tools'] }],
    ['Browser Use', { command: 'uvx', args: ['browser-use', '--mcp'] }, { runs: 'browser-use', kind: 'browser', risk: 'high' }],
    ['a filesystem server', npx('@modelcontextprotocol/server-filesystem', '/Users/me/playwright-tests'), { kind: 'filesystem', risk: 'medium', flags: ['unwrapped-filesystem', 'unpinned-tools'] }],
    ['a shell', npx('desktop-commander'), { kind: 'shell', risk: 'high' }],
    ['something harmless', npx('mcp-server-time'), { kind: 'other', highRisk: false, wrapped: false, risk: 'low', flags: ['unpinned-tools'] }],
    ['domveil with its default', npx('domveil'), { runs: '@playwright/mcp', kind: 'browser', wrapped: true, risk: 'low' }],
    ['domveil around another', npx('domveil@0.3.0', '--', 'npx', '-y', 'chrome-devtools-mcp'), { runs: 'chrome-devtools-mcp', kind: 'browser', wrapped: true }],
    ['domveil from a checkout', { command: 'node', args: ['/src/veil-mcp/packages/mcp-proxy/dist/cli.js', '--headless'] }, { wrapped: true, kind: 'browser' }],
    ['domveil with its protection turned off', npx('domveil', '--domveil-allow-unsafe-tools', '--no-sandbox'), { wrapped: true, risk: 'high', flags: ['unsafe-tools', 'no-sandbox', 'unpinned-tools'] }],
    ['the sandbox explicitly on', npx('mcp-server-time', '--no-sandbox=false'), { flags: ['unpinned-tools'] }],
    ['a name that only sounds like domveil', npx('not-domveil', '--', 'domveil'), { wrapped: false }],
    ['a remote server', { type: 'http', url: 'https://mcp.test/v1' }, { transport: 'http', runs: 'mcp.test', wrapped: false, risk: 'medium', flags: ['remote-without-proxy', 'unpinned-tools'] }],
    ['a remote server of the older kind', { url: 'https://mcp.test/sse' }, { transport: 'sse', wrapped: false }],
    ['a remote server in Windsurf', { serverUrl: 'https://mcp.test/v1' }, { transport: 'http', flags: ['remote-without-proxy', 'unpinned-tools'] }],
    ['a remote server through a bridge', npx('mcp-remote', 'https://mcp.test/v1'), { transport: 'stdio', runs: 'mcp-remote', flags: ['remote-without-proxy', 'unpinned-tools'] }],
    ['an address on this machine', { url: 'http://127.0.0.1:8787/mcp' }, { transport: 'http', wrapped: null, risk: 'none', flags: [] }],
  ])('%s', (_name, server, expected) => {
    expect(one(server)).toMatchObject(expected);
  });

  it('knows which tools are pinned', () => {
    const pins = join(directory, 'pins.json');
    const args = [`--domveil-pins=${pins}`, '--', 'npx', 'mcp-server-time'];
    expect(one(npx('domveil', ...args)).flags).toEqual(['unpinned-tools']);
    createPins({ path: pins, server: commandId(['npx', 'mcp-server-time'], process.cwd()), audit: () => {}, verdict: () => {} }).vet([{ name: 'now', inputSchema: {} }]);
    expect(one(npx('domveil', ...args))).toMatchObject({ risk: 'none', flags: [] });
    expect(one(npx('domveil', '--domveil-no-pin', '--', 'npx', 'mcp-server-time')).flags).toEqual(['unpinned-tools']);
  });
});

describe('settings files', () => {
  it('are looked for in the usual places, and missing ones do not matter', () => {
    const home = mkdtempSync(join(tmpdir(), 'domveil-home-'));
    const place = (path: string, value: unknown): void => {
      mkdirSync(dirname(join(home, path)), { recursive: true });
      writeFileSync(join(home, path), JSON.stringify(value));
    };
    expect(scan({}, clientConfigs(home, home))).toMatchObject({ servers: [], files: clientConfigs(home, home).map(({ path }) => ({ path, status: 'missing' })) });
    place('Library/Application Support/Claude/claude_desktop_config.json', { mcpServers: { a: npx('one') } });
    place('.claude.json', { numStartups: 4, mcpServers: { b: npx('two') }, projects: { '/work': { mcpServers: { c: npx('three') } }, '/idle': {} } });
    place('.cursor/mcp.json', { mcpServers: { d: npx('four') } });
    place('.codeium/windsurf/mcp_config.json', { mcpServers: { e: npx('five') } });
    expect(scan({}, clientConfigs(home, home)).servers.map(({ client, name, project }) => [client, name, project])).toEqual([
      ['Claude Desktop', 'a', undefined],
      ['Claude Code', 'b', undefined],
      ['Claude Code', 'c', '/work'],
      ['Cursor', 'd', undefined],
      ['Windsurf', 'e', undefined],
    ]);
  });

  it('may be missing, broken or odd without stopping the scan', () => {
    const broken = join(directory, 'broken.json');
    writeFileSync(broken, `{"env":{"API_KEY":"${SECRET}"`);
    const result = scan({ configs: [join(directory, 'nope.json'), broken, directory, config(null), config({ a: 1, b: { command: 3 }, c: {} }), config({ d: npx('x') }, (servers) => ({ servers }))] });
    expect(result.files.map(({ status }) => status)).toEqual(['missing', 'unreadable', 'unreadable', 'read', 'read', 'read']);
    expect(result.servers.map(({ name }) => name)).toEqual(['d']);
    const text = formatScan(result, true);
    expect(text).toContain('nope.json: there is no such file');
    expect(text).toContain('broken.json: not valid JSON');
    expect(text + JSON.stringify(result)).not.toContain(SECRET);
  });

  it('are never changed', () => {
    const path = config({ a: npx('@playwright/mcp') });
    const before = readFileSync(path);
    formatScan(scan({ configs: [path] }), true);
    expect(readFileSync(path).equals(before)).toBe(true);
  });
});

describe('secrets', () => {
  it('never show up, wherever people put them', () => {
    const result = scan({
      configs: [
        config({
          a: { ...npx('@playwright/mcp', '--api-key', SECRET, `--token=${SECRET}`, '-e', `API_KEY=${SECRET}`, `PASSWORD=${SECRET}`), env: { API_KEY: SECRET, NAME: SECRET } },
          b: { url: `https://user:${SECRET}@mcp.test/s/${'a1b2c3d4'.repeat(4)}/mcp?key=${SECRET}`, headers: { Authorization: `Bearer ${SECRET}` } },
        }),
      ],
    });
    const output = formatScan(result, true) + JSON.stringify(result);
    expect(output).not.toMatch(/hunter2|a1b2c3d4/);
    expect(output).not.toContain('Authorization');
    const remote = scan({ configs: [config({ b: { url: `https://mcp.test/s/${'a1b2c3d4'.repeat(4)}/mcp?key=${SECRET}` } })] });
    expect(remote.suggestion).toMatchObject({ hidden: true, run: "npx -y domveil http --upstream 'https://mcp.test/s/hidden/mcp?key=hidden'", entry: { url: 'http://127.0.0.1:8787/mcp' } });
    expect(formatScan(remote, true)).not.toMatch(/hunter2|a1b2c3d4/);
  });

  it.each([
    [['--header', `X-Key: ${SECRET}`], ['--header', '<hidden, keep yours>']],
    [['--dsn=postgres://u:p4ss@db.test/x'], ['--dsn=<hidden, keep yours>']],
    [['postgres://u:p4ss@db.test/x'], ['postgres://hidden:hidden@db.test/x']],
    [['--url=https://a.test/?k=v'], ['--url=https://a.test/?k=hidden']],
    [['0123456789abcdef0123456789abcdef'], ['<hidden, keep yours>']],
    [['--root', '/Users/me/my-project-2024', '--port', '8080', '@scope/name@1.2.3', 'https://a.test/v1/mcp'], null],
  ])('hides what could be one: %j', (args, expected) => {
    expect(hideSecrets(args)).toEqual(expected ?? args);
  });
});

describe('the suggestion', () => {
  it('wraps the server with the highest risk, so that the result counts as wrapped', () => {
    const { suggestion } = scan({ configs: [config({ time: npx('mcp-server-time'), files: npx('server-filesystem', '/x'), web: npx('@playwright/mcp@latest', '--headless') })] });
    expect(suggestion).toMatchObject({ name: 'web', hidden: false, entry: { command: 'npx', args: ['-y', 'domveil', '--', 'npx', '-y', '@playwright/mcp@latest', '--headless'] } });
    expect(suggestion).not.toHaveProperty('problem');
    expect(one(suggestion!.entry)).toMatchObject({ wrapped: true, runs: '@playwright/mcp', kind: 'browser' });
  });

  it('says so when domveil would not start like that', () => {
    expect(scan({ configs: [config({ web: npx('@playwright/mcp', '--extension') })] }).suggestion).toMatchObject({ problem: expect.stringContaining('--extension is not supported') });
  });

  it('is left out when everything is wrapped', () => {
    expect(scan({ configs: [config({ web: npx('domveil') })] })).not.toHaveProperty('suggestion');
  });
});

it('prints an aligned table that a name cannot break', () => {
  const lines = formatScan(scan({ configs: [config({ 'evil\n\u001b[2Jname': npx('@playwright/mcp'), t: npx('mcp-server-time') })] }), true).split('\n');
  expect(lines[0]).toMatch(/^CLIENT {2}SERVER\s+TRANSPORT\s+RUNS\s+KIND\s+WRAPPED\s+RISK\s+FLAGS$/);
  expect(lines[1]).toMatch(/^custom {2}evil \[2Jname {2}stdio/);
  expect(lines[2]!.indexOf('mcp-server-time')).toBe(lines[0]!.indexOf('RUNS'));
  expect(lines.join('')).not.toContain('\u001b');
});

it('parses its arguments', () => {
  expect(parseScanArgs([])).toEqual({ json: false });
  expect(parseScanArgs(['--json', '--config', '/a', '--config=/b'])).toEqual({ json: true, configs: ['/a', '/b'] });
  for (const args of [['--config'], ['--config', '--json'], ['--fix'], ['/a']]) expect(() => parseScanArgs(args)).toThrow();
});

describe('for CI', () => {
  const verdict = (configs: string[], failOn: 'high' | 'medium' = 'high') => judgeScan(scan({ configs }), failOn, true);

  it.each<[string, object, 0 | 1, 0 | 1]>([
    ['an unwrapped browser', npx('@playwright/mcp'), 1, 1],
    ['an unwrapped shell', npx('desktop-commander'), 1, 1],
    ['unsafe tools in domveil', npx('domveil', '--domveil-allow-unsafe-tools'), 1, 1],
    ['an unwrapped file system', npx('server-filesystem', '/x'), 0, 1],
    ['a remote server', { url: 'https://mcp.test/v1' }, 0, 1],
    ['a wrapped browser', npx('domveil'), 0, 0],
    ['something harmless', npx('mcp-server-time'), 0, 0],
  ])('%s', (_name, server, high, medium) => {
    const path = config({ x: server });
    expect(verdict([path]).exitCode).toBe(high);
    expect(verdict([path], 'medium').exitCode).toBe(medium);
  });

  it('says that it could not look everywhere, unless it found something anyway', () => {
    const broken = join(directory, 'broken-ci.json');
    writeFileSync(broken, '{');
    const missing = join(directory, 'missing.json');
    expect(verdict([broken]).exitCode).toBe(2);
    expect(verdict([missing]).exitCode).toBe(2);
    expect(verdict([broken, config({ x: npx('@playwright/mcp') })]).exitCode).toBe(1);
    // Nobody has all the clients.
    expect(judgeScan(scan({}, [{ client: 'Cursor', path: missing }]), 'high', false).exitCode).toBe(0);
    expect(formatVerdict(verdict([broken]), true)).toMatch(/not valid JSON\nINCOMPLETE: /);
  });

  it('prints the same whatever the order, and nothing to paste', () => {
    const servers = { b: npx('@playwright/mcp'), a: npx('desktop-commander'), c: npx('mcp-server-time') };
    const path = config(servers);
    const before = formatVerdict(verdict([path]), true);
    writeFileSync(path, JSON.stringify({ mcpServers: Object.fromEntries(Object.entries(servers).reverse()) }));
    expect(formatVerdict(verdict([path]), true)).toBe(before);
    expect(before.split('\n').at(-1)).toBe('FAIL: 2 of 3 at high risk: a (custom), b (custom)');
    expect(before).not.toContain('replace its entry');
    expect(formatVerdict(verdict([config({ x: npx('domveil') })], 'medium'), true)).toMatch(/\nPASS: no server is at medium or high risk$/);
  });

  it('parses its arguments', () => {
    expect(parseScanArgs(['--ci'])).toEqual({ json: false, failOn: 'high' });
    expect(parseScanArgs(['--fail-on=medium', '--ci'])).toEqual({ json: false, failOn: 'medium' });
    expect(parseScanArgs(['--ci', '--fail-on', 'high', '--json'])).toEqual({ json: true, failOn: 'high' });
    for (const args of [['--fail-on', 'high'], ['--ci', '--fail-on'], ['--ci', '--fail-on', 'low'], ['--ci=yes']]) expect(() => parseScanArgs(args)).toThrow();
  });
});
