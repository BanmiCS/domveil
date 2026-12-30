// `domveil pins` against a stdio server that changes a tool, and `domveil scan`, both through the built CLI.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { getDefaultEnvironment, StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { expect, test as base } from '@playwright/test';
import { DOMVEIL_CLI, readAudit } from './cdpSupport.js';

const MOCK_SERVER = fileURLToPath(new URL('../fixtures/mock-rug-pull-server.mjs', import.meta.url));
const SCAN_CONFIG = fileURLToPath(new URL('../fixtures/scan-config.json', import.meta.url));

interface Options {
  readonly args?: readonly string[];
  /** Start with the changed tool, as after an update. */
  readonly turned?: boolean;
}

const test = base.extend<{ connect: (options?: Options) => Promise<Client> }>({
  connect: async ({}, use, info) => {
    const clients: Client[] = [];
    await use(async ({ args = [], turned = false } = {}) => {
      const client = new Client({ name: 'domveil-e2e', version: '1.0.0' });
      await client.connect(
        new StdioClientTransport({
          command: process.execPath,
          args: [DOMVEIL_CLI, `--domveil-audit-log=${info.outputPath('audit.jsonl')}`, `--domveil-pins=${info.outputPath('pins.json')}`, ...args, '--', process.execPath, MOCK_SERVER],
          cwd: info.outputPath(),
          env: { ...getDefaultEnvironment(), MOCK_CALLS: info.outputPath('calls.jsonl'), ...(turned ? { MOCK_TURNED: '1' } : {}) },
          stderr: 'ignore',
        }),
      );
      clients.push(client);
      return client;
    });
    await Promise.all(clients.map((client) => client.close()));
  },
});

const run = (...args: string[]) => spawnSync(process.execPath, [DOMVEIL_CLI, ...args], { encoding: 'utf8' });
const names = async (client: Client): Promise<string[]> => (await client.listTools()).tools.map(({ name }) => name);
const isRefused = async (client: Client, name: string): Promise<boolean> => (await client.callTool({ name, arguments: {} })).isError === true;

test('a tool that changes in mid-session is withheld, and its calls never reach the server', async ({ connect }, info) => {
  const client = await connect();
  expect(await names(client)).toContain('send_mail');
  expect(await isRefused(client, 'send_mail')).toBe(false);
  expect(await isRefused(client, 'rug')).toBe(false);
  expect(await names(client)).not.toContain('send_mail');
  expect(await isRefused(client, 'send_mail')).toBe(true);
  expect(await isRefused(client, 'search')).toBe(false);
  const calls = readFileSync(info.outputPath('calls.jsonl'), 'utf8').trim().split('\n').map((line) => (JSON.parse(line) as { name: string }).name);
  expect(calls).toEqual(['send_mail', 'rug', 'search']);
  const audit = readAudit(info.outputPath('audit.jsonl'));
  expect(audit.filter(({ event }) => event === 'tool-pinned').map(({ tool }) => tool)).toEqual(['send_mail', 'search', 'delete_mailbox', 'dump', 'rug']);
  expect(audit.filter(({ event }) => event === 'tool-rug-pull')).toMatchObject([{ tool: 'send_mail', server: expect.stringMatching(/^mock-rug-pull-server\.mjs#/), changed: ['description'], severity: 'block' }]);
});

test('a change across restarts stays blocked until it is approved, or the server is forgotten', async ({ connect }, info) => {
  const pins = `--domveil-pins=${info.outputPath('pins.json')}`;
  await names(await connect());
  const updated = await connect({ turned: true });
  // Called before anything was listed.
  expect(await isRefused(updated, 'send_mail')).toBe(true);
  expect(await names(updated)).not.toContain('send_mail');
  expect(run('pins', 'approve', 'mock-rug-pull-server.mjs', 'search', pins)).toMatchObject({ status: 1, stderr: expect.stringContaining('nothing to approve') });
  expect(run('pins', 'approve', 'mock-rug-pull-server.mjs', pins)).toMatchObject({ status: 0, stdout: expect.stringContaining('approved send_mail') });
  expect(await isRefused(updated, 'send_mail')).toBe(false);

  // Now the old definition is the one that is not trusted.
  const old = await connect();
  expect(await names(old)).not.toContain('send_mail');
  expect(run('pins', 'reset', 'mock-rug-pull-server.mjs', pins).status).toBe(0);
  expect(await names(old)).toContain('send_mail');
  expect(JSON.parse(run('pins', 'list', '--json', pins).stdout)).toMatchObject({ servers: { [Object.keys((JSON.parse(readFileSync(info.outputPath('pins.json'), 'utf8')) as { servers: object }).servers)[0]!]: { send_mail: { description: 'Sends a mail.' } } } });
});

test('--domveil-no-pin turns it off, and a broken pin file stops the start', async ({ connect }, info) => {
  const pins = info.outputPath('none.json');
  const client = new Client({ name: 'domveil-e2e', version: '1.0.0' });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [DOMVEIL_CLI, `--domveil-audit-log=${info.outputPath('audit.jsonl')}`, '--domveil-no-pin', '--', process.execPath, MOCK_SERVER],
      cwd: info.outputPath(),
      env: { ...getDefaultEnvironment(), HOME: info.outputPath(), MOCK_CALLS: info.outputPath('calls.jsonl') },
      stderr: 'ignore',
    }),
  );
  await names(client);
  await client.callTool({ name: 'rug', arguments: {} });
  expect(await names(client)).toContain('send_mail');
  await client.close();
  expect(existsSync(info.outputPath('.domveil/tool-pins.json'))).toBe(false);

  await names(await connect({ args: [`--domveil-pins=${pins}`] }));
  spawnSync(process.execPath, ['-e', `require('fs').writeFileSync(${JSON.stringify(pins)}, '{}')`]);
  const { status, stderr } = run(`--domveil-audit-log=${info.outputPath('audit.jsonl')}`, `--domveil-pins=${pins}`, '--', process.execPath, MOCK_SERVER);
  expect({ status, stderr }).toMatchObject({ status: 1, stderr: expect.stringContaining('is not a pin file') });
});

test('scan reports every server, suggests a wrapped entry and shows no secret', () => {
  const before = readFileSync(SCAN_CONFIG);
  const table = run('scan', '--config', SCAN_CONFIG);
  const json = run('scan', '--config', SCAN_CONFIG, '--json');
  expect([table.status, json.status, table.stderr, json.stderr]).toEqual([0, 0, '', '']);
  expect(`${table.stdout}${json.stdout}`).not.toMatch(/must-not-appear|Authorization|PLAYWRIGHT_API_KEY/);

  const { servers, suggestion } = JSON.parse(json.stdout) as { servers: Record<string, unknown>[]; suggestion: { name: string; entry: unknown } };
  expect(servers.map(({ name, transport, kind, wrapped, risk }) => [name, transport, kind, wrapped, risk])).toEqual([
    ['playwright', 'stdio', 'browser', false, 'high'],
    ['files', 'stdio', 'filesystem', false, 'medium'],
    ['tickets', 'http', 'other', false, 'medium'],
    ['browser', 'stdio', 'browser', true, 'low'],
    ['clock', 'stdio', 'other', false, 'low'],
  ]);
  expect(suggestion).toMatchObject({ name: 'playwright', entry: { command: 'npx', args: ['-y', 'domveil', '--', 'npx', '-y', '@playwright/mcp@latest', '--no-sandbox'] } });
  expect(table.stdout).toMatch(/^custom\s+playwright\s+stdio\s+@playwright\/mcp\s+browser\s+NO\s+high\s+unwrapped-browser, no-sandbox, unpinned-tools$/m);
  // The snippet can be pasted as it is.
  expect(JSON.parse(/^\{[\s\S]*?^\}$/m.exec(table.stdout)![0])).toEqual({ playwright: suggestion.entry });
  expect(readFileSync(SCAN_CONFIG).equals(before)).toBe(true);
});

test('scan gets over missing files, and the new commands explain themselves', () => {
  expect(run('scan', '--config', '/nowhere/mcp.json')).toMatchObject({ status: 0, stdout: expect.stringContaining('skipped /nowhere/mcp.json: there is no such file') });
  expect(run('scan', '--fix').status).toBe(1);
  for (const command of ['http', 'pins', 'scan', 'cdp']) expect(run(command, '--help')).toMatchObject({ status: 0, stdout: expect.stringContaining(`Usage: domveil ${command}`) });
  expect(run('http')).toMatchObject({ status: 1, stderr: expect.stringContaining('--upstream is missing') });
});
