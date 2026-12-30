// `domveil egress`: a wall at the network for programs that no hook can look into, such as a script started by a script.
import { spawn } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { constants, homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { startEgressProxy, type EgressProxy } from './egressProxy.js';
import { readFlags, SETTING_FLAGS } from './flags.js';
import { resolveSettings, userPolicyPath, type Settings } from './options.js';
import type { Session } from './session.js';
import { trustPath } from './trust.js';

export const DEFAULT_EGRESS_PORT = 8788;

export const EGRESS_USAGE = `Usage: domveil egress [--port <port>] [options]
       domveil egress [--port <port>] [--sandbox] [options] --exec -- <command> [args]

An HTTP and HTTPS proxy on 127.0.0.1. While a browser session has tainted this machine, programs that use it reach this
machine and the origins you trust, and nothing else. Connections from before the taint are cut. Plain HTTP requests are
also searched for secrets, at any time. Each decision is logged with its origin, never with its path.

  --port <port>                         port to listen on (default: ${DEFAULT_EGRESS_PORT}; with --exec, any free one)
  --exec -- <command> [args]            run this with HTTP_PROXY, HTTPS_PROXY and ALL_PROXY set, and exit as it does
  --sandbox                             macOS: have the system refuse every connection that does not use the proxy
  --domveil-policy <path>               JSON policy (default: ~/.domveil/policy.json)
  --domveil-audit-log <path>            JSONL audit log (default: ~/.domveil/audit.jsonl)
  --domveil-trusted-origins <a;b>       origins that may always receive data; "domveil trust add" works while this runs
  --domveil-taint-file <path>           taint record (default: ~/.domveil/taint-state.json)
  --domveil-webhook, --domveil-otlp     also send the decisions there

The variables are a request, and a program can ignore them. Only --sandbox makes it more than that. Inside HTTPS nothing
can be read, so there the host decides alone. A proxy that is set already is not used by this one.`;

export interface EgressOptions {
  readonly port: number;
  readonly sandbox: boolean;
  readonly command?: readonly string[];
  /** Reads the policy, the trusted origins and the options again. */
  readonly settings: () => Settings;
}

export function parseEgressArgs(args: readonly string[], cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): EgressOptions {
  const separator = args.indexOf('--');
  const own = separator === -1 ? args : args.slice(0, separator);
  const command = separator === -1 ? [] : args.slice(separator + 1);
  const given = readFlags(own, { values: new Set(['--port', ...SETTING_FLAGS]), switches: new Set(['--exec', '--sandbox']), command: 'domveil egress' });
  const isExec = given.has('--exec');
  if (isExec && command.length === 0) throw new Error('--exec needs a command behind "--", such as domveil egress --exec -- npm test');
  if (!isExec && separator !== -1) throw new Error('a command behind "--" needs --exec in front of it');
  const sandbox = given.has('--sandbox');
  if (sandbox && !isExec) throw new Error('--sandbox only means something together with --exec');
  if (sandbox && platform !== 'darwin') throw new Error('--sandbox needs macOS. On Linux, run the command in a network namespace or a container that reaches nothing but this proxy');
  const port = given.get('--port') ?? (isExec ? '0' : String(DEFAULT_EGRESS_PORT));
  if (!/^\d{1,5}$/.test(port) || Number(port) > 65535) throw new Error(`--port must be a number up to 65535, not "${port}"`);
  return { port: Number(port), sandbox, ...(isExec ? { command } : {}), settings: () => resolveSettings(given, cwd, env) };
}

/** What makes programs use the proxy. */
export function proxyEnvironment(address: string): Record<string, string> {
  const url = `http://${address}`;
  const local = 'localhost,127.0.0.1,::1';
  return {
    ...Object.fromEntries(['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'].flatMap((name) => [name, name.toLowerCase()].map((each) => [each, url]))),
    NO_PROXY: local,
    no_proxy: local,
    // Node looks at the others only if it is told to, and Yarn has names of its own.
    NODE_USE_ENV_PROXY: '1',
    YARN_HTTP_PROXY: url,
    YARN_HTTPS_PROXY: url,
  };
}

const literal = (path: string): string => `"${path.replace(/[\\"]/g, '\\$&')}"`;
/** The system compares paths without links, and the file may be yet to come. */
const realPath = (path: string): string => (existsSync(path) ? realpathSync(path) : dirname(path) === path ? path : join(realPath(dirname(path)), path.slice(dirname(path).length).replace(/^\//, '')));

/**
 * Nothing but this machine can be reached, names cannot be looked up, and nothing else can be asked to do it: neither
 * another application nor a service. The files that would lift the rules cannot be written.
 */
export function sandboxProfile(locked: readonly string[], temporary = tmpdir()): string {
  const sockets = `(subpath ${literal(realPath(temporary))})`;
  return [
    '(version 1)',
    '(allow default)',
    '(deny network-outbound)',
    `(allow network-outbound (remote ip "localhost:*") ${sockets})`,
    '(deny network-inbound)',
    `(allow network-inbound (local ip "localhost:*") ${sockets})`,
    '(deny lsopen)',
    '(deny appleevent-send)',
    '(deny job-creation)',
    '(deny mach-lookup (global-name "com.apple.nsurlsessiond") (global-name "com.apple.dnssd.service"))',
    `(deny file-write* ${locked.map((path) => `(literal ${literal(realPath(path))})`).join(' ')})`,
  ].join('\n');
}

/** Resolves to the exit code of the command, as a shell would report it. */
function execute(command: readonly string[], { address }: EgressProxy, { sandbox }: EgressOptions): Promise<number> {
  const { env } = process;
  const locked = [userPolicyPath(env, process.cwd()), trustPath(env, process.cwd()), join(homedir(), '.domveil', 'bin')];
  const [program, ...args] = sandbox ? ['/usr/bin/sandbox-exec', '-p', sandboxProfile(locked), ...command] : command;
  const child = spawn(program!, args, { stdio: 'inherit', env: { ...env, ...proxyEnvironment(address) } });
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
  // Ctrl+C reaches the command by itself. This has to outlive it in any case.
  const pass = (signal: NodeJS.Signals): void => {
    if (signal !== 'SIGINT' || !process.stdin.isTTY) child.kill(signal);
  };
  for (const signal of signals) process.on(signal, pass);
  return new Promise<number>((resolve, reject) => {
    child.on('error', (error: NodeJS.ErrnoException) => reject(new Error(`cannot start ${command[0]}: ${error.code ?? error.message}`)));
    child.on('close', (code, signal) => resolve(code ?? 128 + (signal ? constants.signals[signal] : 0)));
  }).finally(() => {
    for (const signal of signals) process.off(signal, pass);
  });
}

/** Resolves to the exit code once it is over. */
export async function runEgress(options: EgressOptions, session: Session, notice: (text: string) => void): Promise<number> {
  const { audit } = session;
  const { command, port, settings, sandbox } = options;
  const proxy = await startEgressProxy({ port, settings, audit });
  audit('start', { preset: 'egress', mode: settings().policy.mode, ...(command ? { exec: true, sandbox } : {}) });
  if (['HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'HTTP_PROXY', 'http_proxy'].some((name) => process.env[name])) notice('WARNING: a proxy is set already. It is not used: this one connects directly');
  let code = 0;
  try {
    if (command) {
      if (!sandbox) notice('the command is asked to use the proxy, not forced to. On macOS, --sandbox does that');
      code = await execute(command, proxy, options);
    } else {
      notice(`listening on http://${proxy.address}. To use it: export HTTP_PROXY=http://${proxy.address} HTTPS_PROXY=http://${proxy.address} ALL_PROXY=http://${proxy.address} NODE_USE_ENV_PROXY=1`);
      await new Promise<void>((resolve) => {
        process.once('SIGINT', resolve);
        process.once('SIGTERM', resolve);
      });
    }
  } finally {
    await proxy.close();
    audit('stop', command ? { code } : {});
  }
  return code;
}
