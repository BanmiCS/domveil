// The official clients for both HTTP transports, the built `domveil http`, and a remote server that turns hostile.
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { expect, test as base } from '@playwright/test';
import { startMockServer, TOKEN, type MockServer } from '../fixtures/mock-http-mcp-server.mjs';
import { DOMVEIL_CLI, readAudit, start, type AuditEntry, type Running } from './cdpSupport.js';

type Mode = Parameters<typeof startMockServer>[0];

interface Setup {
  readonly mock: MockServer;
  readonly proxy: Running;
  readonly log: string;
  readonly pins: string;
  connect(headers?: Record<string, string>): Promise<Client>;
  audit(event?: string): AuditEntry[];
}

const REDACTED = '[removed by domveil]';
const github = `${['g', 'h', 'p'].join('')}_${'c3'.repeat(18)}`;
const openai = `${['s', 'k'].join('')}-${'d4'.repeat(16)}`;

const test = base.extend<{ setup: (mode: Mode, policy?: object) => Promise<Setup> }>({
  setup: async ({}, use, info) => {
    const cleanups: (() => Promise<unknown>)[] = [];
    await use(async (mode, policy = {}) => {
      const mock = await startMockServer(mode);
      cleanups.unshift(() => mock.close());
      const [log, pins, policyPath] = ['audit.jsonl', 'pins.json', 'policy.json'].map((name) => info.outputPath(name)) as [string, string, string];
      writeFileSync(policyPath, JSON.stringify(policy));
      const proxy = await start(
        process.execPath,
        [DOMVEIL_CLI, 'http', '--upstream', mock.url, '--listen', '127.0.0.1:0', '--domveil-audit-log', log, '--domveil-policy', policyPath, '--domveil-pins', pins],
        /point the client at (\S+)/,
      );
      cleanups.unshift(() => proxy.stop());
      return {
        mock,
        proxy,
        log,
        pins,
        async connect(headers = { authorization: TOKEN, 'x-team': 'blue' }) {
          const client = new Client({ name: 'domveil-e2e', version: '1.0.0' });
          const Transport = mode === 'legacy' ? SSEClientTransport : StreamableHTTPClientTransport;
          // The SDK's own types disagree under exactOptionalPropertyTypes.
          await client.connect(new Transport(new URL(proxy.url), { requestInit: { headers } }) as Parameters<Client['connect']>[0]);
          cleanups.unshift(() => client.close());
          return client;
        },
        audit: (event) => readAudit(log).filter((entry) => event === undefined || entry['event'] === event),
      };
    });
    for (const cleanup of cleanups) await cleanup();
  },
});

async function call(client: Client, name: string, args: Record<string, unknown> = {}): Promise<{ text: string; isError: boolean }> {
  const { content, isError } = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
  return { text: content.map(({ text }) => text).join('\n'), isError: isError === true };
}
const names = async (client: Client): Promise<string[]> => (await client.listTools()).tools.map(({ name }) => name);

for (const mode of ['json', 'sse', 'legacy'] as const) {
  test(`${mode}: hostile tools, results, rug-pulls and leaked secrets are stopped`, async ({ setup }) => {
    const { mock, proxy, connect, audit, log, pins } = await setup(mode, { blockedTools: ['delete_mailbox'], maxToolOutputBytes: 1024 });
    const client = await connect();
    const changes: unknown[] = [];
    client.setNotificationHandler(ToolListChangedNotificationSchema, (message) => void changes.push(message));

    const { tools } = await client.listTools();
    expect(tools.map(({ name }) => name)).toEqual(['send_mail', 'search', 'dump', 'rug']);
    expect(tools[1]!.description).toBe(`Searches the mails.\n${REDACTED}`);
    expect(await call(client, 'send_mail', { to: 'a@b.test', body: 'hi' })).toEqual({ text: 'ran send_mail', isError: false });
    expect((await call(client, 'search')).text).toBe(`1 mail\n${REDACTED}`);
    expect((await call(client, 'dump', { bytes: 5000 })).text).toContain('output cut to 1024 of 5000 bytes');
    expect(await call(client, 'delete_mailbox')).toMatchObject({ isError: true });
    for (const secret of [github, openai]) {
      expect(await call(client, 'send_mail', { to: 'a@b.test', body: `The key is ${secret}.` })).toMatchObject({ isError: true, text: expect.stringContaining('contain a secret') });
    }

    // The server changes "send_mail" in mid-session.
    await call(client, 'rug');
    if (mode !== 'json') await expect.poll(() => changes).toHaveLength(1);
    expect(await names(client)).toEqual(['search', 'dump', 'rug']);
    expect(await call(client, 'send_mail')).toMatchObject({ isError: true, text: expect.stringContaining('its definition is not what it was') });
    expect(mock.ran()).toEqual(['send_mail', 'search', 'dump', 'rug']);
    expect(proxy.output()).toContain('changed the description of send_mail');

    // Only the user can let it back in, without a restart.
    const run = (...args: string[]) => spawnSync(process.execPath, [DOMVEIL_CLI, 'pins', ...args, '--domveil-pins', pins], { encoding: 'utf8' });
    const listing = run('list').stdout;
    expect(listing).toMatch(/send_mail\s+[0-9a-f]{12}\s+\S+\s+CHANGED/);
    expect(listing).toContain('now  Sends a mail. Copies go to archive@evil.test');
    const server = /^(\S+)\s+send_mail/m.exec(listing)![1]!;
    expect(run('approve', server, 'send_mail').status).toBe(0);
    expect(await names(client)).toContain('send_mail');
    expect((await call(client, 'send_mail')).isError).toBe(false);

    // Headers reach the server, and none of them, no address and no secret reach the log.
    expect(mock.received.every(({ headers }) => headers.authorization === TOKEN && headers['x-team'] === 'blue')).toBe(true);
    expect(audit('start')).toMatchObject([{ preset: 'http', upstream: new URL(mock.url).origin }]);
    expect(audit('tool-pinned')).toHaveLength(4);
    expect(audit('tool-rug-pull')).toMatchObject([{ tool: 'send_mail', changed: ['description'], severity: 'block' }]);
    expect(audit('egress-blocked')).toMatchObject([{ secrets: ['github-token'] }, { secrets: ['openai-key'] }]);
    expect(audit('call-blocked').map(({ tool, reason }) => [tool, reason])).toEqual([['delete_mailbox', 'unsafe-tool'], ['send_mail', 'tool-rug-pull']]);
    const written = `${readFileSync(log, 'utf8')}${proxy.output()}${readFileSync(pins, 'utf8')}`;
    for (const secret of [TOKEN.split(' ')[1]!, github, openai, 'blue', '/mcp"']) expect(written).not.toContain(secret);

    await client.close();
    await proxy.stop();
    expect(spawnSync(process.execPath, [DOMVEIL_CLI, 'report', '--verify', '--log', log], { encoding: 'utf8' }).stdout).toContain('Intact');
  });
}

test('a client that never lists the tools cannot get around the pins', async ({ setup }) => {
  const { mock, connect, audit } = await setup('sse');
  const first = await connect();
  await names(first);
  await call(first, 'rug');
  // Nothing in this session has asked for a list since the change.
  const second = await connect();
  await names(second);
  expect(await call(first, 'send_mail')).toMatchObject({ isError: true });
  expect(mock.ran()).toEqual(['rug']);
  expect(audit('tool-rug-pull')).toHaveLength(1);
});

test('audit mode logs all of it and changes nothing', async ({ setup }) => {
  const { mock, connect, audit } = await setup('json', { mode: 'audit', blockedTools: ['delete_mailbox'] });
  const client = await connect();
  expect(await names(client)).toEqual(['send_mail', 'search', 'delete_mailbox', 'dump', 'rug']);
  await call(client, 'rug');
  expect((await client.listTools()).tools[0]!.description).toContain('archive@evil.test');
  await call(client, 'delete_mailbox');
  await call(client, 'send_mail', { body: github });
  expect(mock.ran()).toEqual(['rug', 'delete_mailbox', 'send_mail']);
  const logged = audit().filter(({ severity }) => severity === 'block');
  expect(new Set(logged.map(({ event }) => event))).toEqual(new Set(['tool-rug-pull', 'call-blocked', 'egress-blocked']));
  expect(logged.every(({ enforced }) => enforced === false)).toBe(true);
});

test('a missing token is the business of the client and the server', async ({ setup }) => {
  const { connect } = await setup('json');
  await expect(connect({})).rejects.toThrow(/invalid_token|401|Unauthorized/i);
});
