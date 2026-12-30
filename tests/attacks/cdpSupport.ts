// A real headless Chromium with an open DevTools port, and the built `domveil cdp` in front of it.
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { chromium } from '@playwright/test';

export const DOMVEIL_CLI = fileURLToPath(new URL('../../packages/mcp-proxy/dist/cli.js', import.meta.url));

/** What an MCP client passes on, with a taint record that is not the user's own. */
export function testEnvironment(): Record<string, string> {
  const taintFile = process.env['DOMVEIL_TAINT_FILE'];
  if (!taintFile) throw new Error('DOMVEIL_TAINT_FILE must be set, so that nothing writes to ~/.domveil');
  return { ...getDefaultEnvironment(), DOMVEIL_TAINT_FILE: taintFile };
}

export interface Running {
  /** Address of the DevTools endpoint. */
  readonly url: string;
  readonly process: ChildProcess;
  /** Everything written to stderr so far. */
  output(): string;
  readonly exited: Promise<number | null>;
  stop(): Promise<void>;
}

/** Starts a program and waits until it says where it listens. */
export async function start(command: string, args: readonly string[], ready: RegExp, cwd?: string): Promise<Running> {
  const child = spawn(command, args, { stdio: ['ignore', 'ignore', 'pipe'], ...(cwd ? { cwd } : {}) });
  let output = '';
  const exited = new Promise<number | null>((resolve) => child.once('close', resolve));
  const url = await new Promise<string>((resolve, reject) => {
    child.stderr!.on('data', (chunk: Buffer) => {
      output += chunk.toString();
      const [, address] = ready.exec(output) ?? [];
      if (address) resolve(address);
    });
    void exited.then((code) => reject(new Error(`${command} exited with ${code} before it was ready:\n${output}`)));
  });
  return {
    url,
    process: child,
    output: () => output,
    exited,
    async stop() {
      child.kill('SIGINT');
      await exited;
    },
  };
}

export async function launchChrome(): Promise<Running> {
  const profile = mkdtempSync(join(tmpdir(), 'domveil-chrome-'));
  const args = ['--headless', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--enable-features=WebMCP', 'about:blank'];
  // Linux runners cannot always set up the sandbox, and Playwright runs without it as well.
  if (process.platform === 'linux') args.unshift('--no-sandbox');
  const chrome = await start(chromium.executablePath(), args, /DevTools listening on ws:\/\/([^/\s]+)/);
  return {
    ...chrome,
    url: `http://${chrome.url}`,
    async stop() {
      await chrome.stop();
      rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

export const startCdpProxy = (upstream: string, log: string, args: readonly string[] = [], cwd?: string): Promise<Running> =>
  start(
    process.execPath,
    [DOMVEIL_CLI, 'cdp', '--upstream', upstream, '--listen', '127.0.0.1:0', '--domveil-audit-log', log, ...args],
    /connect clients to (\S+)/,
    cwd,
  );

export type AuditEntry = Readonly<Record<string, unknown>>;
export const readAudit = (path: string): AuditEntry[] =>
  readFileSync(path, 'utf8').trimEnd().split('\n').map((line) => JSON.parse(line) as AuditEntry);
