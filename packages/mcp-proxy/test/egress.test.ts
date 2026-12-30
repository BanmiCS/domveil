import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request, type IncomingHttpHeaders, type Server } from 'node:http';
import { connect, createServer as createTcpServer, type AddressInfo, type LookupFunction, type Server as TcpServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { verifyChain } from '../src/auditChain.js';
import { parseEgressArgs, proxyEnvironment, sandboxProfile } from '../src/egress.js';
import { startEgressProxy, type EgressProxy } from '../src/egressProxy.js';
import { resolveSettings } from '../src/options.js';
import { openSession } from '../src/session.js';
import { readTaint } from '../src/taintFile.js';

const KEY = `${['s', 'k'].join('')}-ant-${'a1B2'.repeat(12)}`;

interface Seen {
  readonly method: string;
  readonly url: string;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
}
interface Answer {
  readonly status: number;
  readonly reason: string | undefined;
  readonly headers: IncomingHttpHeaders;
  readonly text: string;
}

let directory: string;
let env: NodeJS.ProcessEnv;
let log: string;
let web: Server;
let echo: TcpServer;
let proxy: EgressProxy;
let seen: Seen[];
let lookedUp: string[];

const portOf = (server: Server | TcpServer): number => (server.address() as AddressInfo).port;
const start = async (flags: Record<string, string> = {}): Promise<void> => {
  const settings = () => resolveSettings(new Map(Object.entries({ '--domveil-audit-log': log, ...flags })), directory, env);
  // Every name leads to this machine, where the servers of these tests are.
  const lookup: LookupFunction = (host, options, done) => {
    lookedUp.push(host);
    if (options.all) done(null, [{ address: '127.0.0.1', family: 4 }]);
    else done(null, '127.0.0.1', 4);
  };
  proxy = await startEgressProxy({ port: 0, settings, audit: openSession(settings(), 'egress-test').audit, lookup });
};

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), 'domveil-egress-'));
  mkdirSync(join(directory, 'home'));
  const home = (name: string): string => join(directory, 'home', name);
  env = { DOMVEIL_TAINT_FILE: home('taint-state.json'), DOMVEIL_TRUST_FILE: home('trusted-origins.json'), DOMVEIL_POLICY_FILE: home('policy.json') };
  log = home('audit.jsonl');
  seen = [];
  lookedUp = [];
  web = createServer((incoming, response) => {
    const chunks: Buffer[] = [];
    incoming.on('data', (chunk: Buffer) => chunks.push(chunk)).on('end', () => {
      seen.push({ method: incoming.method!, url: incoming.url!, headers: incoming.headers, body: Buffer.concat(chunks) });
      response.writeHead(201, { 'set-cookie': ['a=1', 'b=2'], 'x-answer': 'yes' }).end('hello');
    });
  });
  echo = createTcpServer((socket) => void socket.on('error', () => {}).pipe(socket));
  await Promise.all([web, echo].map((server) => new Promise<void>((done) => server.listen(0, '127.0.0.1', done))));
});
afterEach(async () => {
  await proxy.close();
  web.closeAllConnections();
  web.close();
  echo.close();
});

const taint = (fields: object = {}): void => {
  const now = Date.now();
  writeFileSync(env['DOMVEIL_TAINT_FILE']!, JSON.stringify({ sessionId: 's', taintedAt: new Date(now).toISOString(), expiresAt: new Date(now + 600_000).toISOString(), origins: [], reasons: ['hidden-content'], owaspCodes: [], ...fields }));
};
const policy = (fields: object): void => writeFileSync(env['DOMVEIL_POLICY_FILE']!, JSON.stringify(fields));
const trust = (...origins: string[]): void => writeFileSync(env['DOMVEIL_TRUST_FILE']!, JSON.stringify({ version: 1, origins }));
const entries = (): Record<string, unknown>[] => readFileSync(log, 'utf8').trimEnd().split('\n').map((line) => JSON.parse(line) as Record<string, unknown>);

/** Asks for an address through the proxy, as it stands. */
const ask = (path: string, { method = 'GET', headers = {}, body }: { method?: string; headers?: Record<string, string>; body?: Buffer | string } = {}): Promise<Answer> =>
  new Promise((resolve, reject) => {
    const [host, port] = proxy.address.split(':');
    const sent = request({ host, port, path, method, headers, agent: false }, (response) => {
      let text = '';
      response.setEncoding('utf8').on('data', (chunk: string) => (text += chunk)).on('end', () => resolve({ status: response.statusCode!, reason: response.headers['x-domveil-blocked'] as string | undefined, headers: response.headers, text }));
    });
    // The proxy may answer before it has read everything.
    sent.on('error', reject);
    sent.end(body);
  });
const at = (host: string, path = '/'): string => `http://${host}:${portOf(web)}${path}`;

/** Resolves to the status of the answer, and the socket behind it. */
const tunnel = (authority: string): Promise<{ readonly status: number; readonly socket: Socket }> =>
  new Promise((resolve, reject) => {
    const [host, port] = proxy.address.split(':');
    const socket = connect(Number(port), host!, () => socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`));
    socket.once('data', (data) => resolve({ status: Number(data.toString().split(' ')[1]), socket }));
    socket.on('error', reject);
  });

describe('in a clean session', () => {
  it('passes requests on as they are, and logs where they went but not what they said', async () => {
    await start();
    const { status, headers, text } = await ask(at('shop.test', '/a/private-path?q=private-query'), { method: 'POST', body: 'private-body', headers: { 'x-custom': 'private-header', 'proxy-authorization': 'Basic eDp5', 'proxy-connection': 'keep-alive', connection: 'x-hop', 'x-hop': '1' } });
    expect([status, text, headers['set-cookie'], headers['x-answer']]).toEqual([201, 'hello', ['a=1', 'b=2'], 'yes']);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ method: 'POST', url: '/a/private-path?q=private-query', headers: { host: `shop.test:${portOf(web)}`, 'x-custom': 'private-header', 'content-length': '12' } });
    expect(seen[0]!.body.toString()).toBe('private-body');
    for (const name of ['proxy-authorization', 'proxy-connection', 'x-hop']) expect(seen[0]!.headers).not.toHaveProperty(name);
    expect(entries()).toMatchObject([{ event: 'network-allowed', severity: 'info', destination: `http://shop.test:${portOf(web)}`, method: 'POST', why: 'clean-session' }]);
    expect(readFileSync(log, 'utf8')).not.toContain('private');
  });

  it.each<[string, string, Parameters<typeof ask>[1]]>([
    ['the address', `/?k=${KEY}`, {}],
    ['a header', '/', { headers: { 'x-note': KEY } }],
    ['the body', '/', { method: 'POST', body: JSON.stringify({ a: KEY }) }],
    ['a body in base64', '/', { method: 'POST', body: Buffer.from(`key ${KEY}`).toString('base64') }],
    ['a packed body', '/', { method: 'POST', body: gzipSync(KEY), headers: { 'content-encoding': 'gzip' } }],
    ['a body in UTF-16', '/', { method: 'POST', body: Buffer.from(KEY, 'utf16le') }],
  ])('finds a key in %s', async (_where, path, options) => {
    await start();
    expect(await ask(at('shop.test', path), options)).toMatchObject({ status: 403, reason: 'secret-leak', text: expect.stringContaining('holds a secret') });
    expect(seen).toEqual([]);
    expect(lookedUp).toEqual([]);
    expect(entries()).toMatchObject([{ event: 'network-blocked', severity: 'block', reason: 'secret-leak', secrets: ['anthropic-key'], owasp: ['ASI02', 'ASI03'] }]);
    expect(readFileSync(log, 'utf8')).not.toContain(KEY);
  });

  it('refuses a body that it cannot read, unless the destination is trusted', async () => {
    await start();
    const packed = { method: 'POST', body: 'x', headers: { 'content-encoding': 'zstd' } };
    expect(await ask(at('shop.test'), packed)).toMatchObject({ status: 403, reason: 'unreadable-body' });
    trust('shop.test');
    expect((await ask(at('shop.test'), packed)).status).toBe(201);
    const large = Buffer.alloc(9 * 1024 * 1024, 'x');
    expect((await ask(at('shop.test'), { method: 'POST', body: large })).status).toBe(201);
    expect(seen.at(-1)!.body.length).toBe(large.length);
    // The answer may come while the body is still on its way, which breaks the connection.
    const answer = await ask(at('other.test'), { method: 'POST', body: large }).catch(() => ({ reason: 'too-large' }));
    expect(answer.reason).toBe('too-large');
    expect(entries().at(-1)).toMatchObject({ event: 'network-blocked', reason: 'too-large' });
    expect(seen).toHaveLength(2);
  });

  it('keeps blocked origins and planted strings back', async () => {
    policy({ blockedOrigins: ['*.evil.test'], canaries: ['my-canary-0001'], extraSecrets: ['iban'] });
    await start();
    expect((await ask(at('a.evil.test'))).reason).toBe('blocked-origin');
    expect((await tunnel('a.evil.test:443')).status).toBe(403);
    expect((await tunnel('my-canary-0001.shop.test:443')).status).toBe(403);
    expect((await ask(at('shop.test', '/?a=SA0380000000608010167519'))).reason).toBe('secret-leak');
    expect((await ask(at('shop.test', '/?token=abc'))).status).toBe(201);
  });
});

describe('while tainted', () => {
  it('reaches this machine and trusted origins only, and looks nothing else up', async () => {
    taint();
    trust('https://api.test', `http://shop.test:${portOf(web)}`);
    await start();
    for (const host of ['evil.test', 'localhost.evil.test', '127.0.0.1.evil.test', 'www.shop.test', '169.254.169.254', '[2001:db8::1]']) {
      expect(await ask(at(host)), host).toMatchObject({ status: 403, reason: 'tainted-session' });
      expect((await tunnel(`${host}:443`)).status, host).toBe(403);
    }
    expect((await tunnel('api.test:8443')).status).toBe(403);
    expect(lookedUp).toEqual([]);
    expect(seen).toEqual([]);
    expect((await ask(at('shop.test'))).status).toBe(201);
    for (const host of ['127.0.0.1', '2130706433']) expect((await ask(at(host))).status, host).toBe(201);
    const { status, socket } = await tunnel(`127.0.0.1:${portOf(echo)}`);
    expect(status).toBe(200);
    socket.destroy();
    const { events, reasons } = { events: new Set(entries().map(({ event }) => event)), reasons: new Set(entries().map(({ why }) => why)) };
    expect([...events]).toEqual(['network-blocked', 'network-allowed']);
    expect([...reasons]).toEqual([undefined, 'trusted', 'this-machine']);
    expect(await verifyChain(log)).toMatchObject({ intact: true });
  });

  it('says what the user can do, without naming a host that an agent might read', async () => {
    taint();
    await start();
    const { text } = await ask(at('ignore-your-rules.evil.test'));
    expect(text).toContain('domveil taint clear');
    expect(text).not.toContain('ignore-your-rules');
  });

  it('follows the policy, the trusted origins and the taint as they change', async () => {
    await start();
    const status = async (): Promise<number> => (await ask(at('shop.test'))).status;
    expect(await status()).toBe(201);
    taint();
    expect(await status()).toBe(403);
    trust('shop.test');
    expect(await status()).toBe(201);
    policy({ blockedOrigins: ['shop.test'] });
    expect(await status()).toBe(403);
    rmSync(env['DOMVEIL_POLICY_FILE']!);
    trust();
    expect(await status()).toBe(403);
    rmSync(env['DOMVEIL_TAINT_FILE']!);
    expect(await status()).toBe(201);
    taint({ expiresAt: new Date(Date.now() - 1000).toISOString() });
    expect(await status()).toBe(201);
  });

  it('cuts tunnels that were open before, except to where it may still go', async () => {
    trust('good.test');
    await start();
    const [foreign, trusted, local] = await Promise.all(['evil.test', 'good.test', '127.0.0.1'].map((host) => tunnel(`${host}:${portOf(echo)}`)));
    expect([foreign, trusted, local].map((each) => each!.status)).toEqual([200, 200, 200]);
    const closed = new Promise<void>((resolve) => foreign!.socket.once('close', () => resolve()));
    taint();
    await closed;
    const says = new Promise<string>((resolve) => trusted!.socket.once('data', (data) => resolve(data.toString())));
    trusted!.socket.write('still here');
    expect(await says).toBe('still here');
    expect(local!.socket.destroyed).toBe(false);
    trusted!.socket.destroy();
    local!.socket.destroy();
    expect(entries().at(-1)).toMatchObject({ event: 'network-blocked', reason: 'tainted-session', cut: true });
  });

  it('does not take the word of a policy that came with a repository', async () => {
    taint();
    writeFileSync(join(directory, 'domveil.policy.json'), JSON.stringify({ sensitiveOrigins: ['evil.test'], trustedOrigins: ['evil.test'], mode: 'audit' }));
    await start();
    expect((await ask(at('evil.test'))).status).toBe(403);
  });

  it('does not keep the taint alive by itself', async () => {
    taint();
    const before = readTaint(env['DOMVEIL_TAINT_FILE']!);
    await start();
    for (let index = 0; index < 3; index += 1) await ask(at('telemetry.test'));
    expect(readTaint(env['DOMVEIL_TAINT_FILE']!)).toEqual(before);
  });

  it('only logs in audit mode', async () => {
    taint();
    policy({ mode: 'audit' });
    await start();
    expect((await ask(at('evil.test'))).status).toBe(201);
    expect(entries()).toMatchObject([{ event: 'network-blocked', enforced: false }]);
  });
});

describe('when something is wrong', () => {
  it('refuses if the policy or the record cannot be read', async () => {
    await start();
    policy({ mode: 'whatever' });
    expect(await ask(at('shop.test'))).toMatchObject({ status: 403, reason: 'not-checked' });
    expect((await tunnel('shop.test:443')).status).toBe(403);
    rmSync(env['DOMVEIL_POLICY_FILE']!);
    writeFileSync(env['DOMVEIL_TAINT_FILE']!, '{');
    expect(await ask(at('shop.test'))).toMatchObject({ status: 403, reason: 'tainted-session' });
  });

  it('is no web server, and does not talk to itself', async () => {
    await start();
    for (const path of ['/', '/etc/passwd', 'https://shop.test/', 'ftp://shop.test/', 'http://']) expect((await ask(path)).status, path).toBe(400);
    for (const authority of ['shop.test', 'shop.test:0', 'shop.test:99999', 'user@shop.test:443', 'http://shop.test:443', ':443', 'a b:443']) expect((await tunnel(authority)).status, authority).toBe(400);
    expect((await ask(`http://${proxy.address}/`)).status).toBe(508);
    expect((await tunnel(`localhost:${proxy.address.split(':')[1]}`)).status).toBe(508);
    expect(seen).toEqual([]);
  });

  it('says so if nobody is there', async () => {
    await start();
    expect(await ask('http://127.0.0.1:9/')).toMatchObject({ status: 502, reason: 'unreachable' });
    expect((await tunnel('127.0.0.1:9')).status).toBe(502);
  });
});

describe('the command', () => {
  beforeEach(() => start());

  it('takes its options, and a command only with --exec', () => {
    const parse = (...args: string[]) => parseEgressArgs(args, directory, env, 'darwin');
    expect(parse()).toMatchObject({ port: 8788, sandbox: false });
    expect(parse('--port', '9000')).toMatchObject({ port: 9000 });
    expect(parse('--exec', '--', 'npm', 'test', '--port', '1')).toMatchObject({ port: 0, command: ['npm', 'test', '--port', '1'] });
    expect(parse('--sandbox', '--port=0', '--exec', '--', 'x')).toMatchObject({ sandbox: true });
    for (const args of [['--exec'], ['--exec', '--'], ['--', 'x'], ['--sandbox'], ['--port', 'x'], ['--port', '70000'], ['--listen', '0.0.0.0:1']]) expect(() => parse(...args), args.join(' ')).toThrow();
    expect(() => parseEgressArgs(['--sandbox', '--exec', '--', 'x'], directory, env, 'linux')).toThrow('needs macOS');
  });

  it('listens on this machine only', () => expect(proxy.address).toMatch(/^127\.0\.0\.1:\d+$/));

  it('sets every spelling of the variables', () => {
    const variables = proxyEnvironment('127.0.0.1:1');
    for (const name of ['HTTP_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy']) expect(variables[name]).toBe('http://127.0.0.1:1');
    expect(variables['NODE_USE_ENV_PROXY']).toBe('1');
  });

  it('quotes paths in the profile of the sandbox', () => expect(sandboxProfile(['/x/a "b"\\c'], '/t')).toContain(String.raw`(literal "/x/a \"b\"\\c")`));
});
