// The official MCP client, in front of the real @playwright/mcp, with domveil in between or without it.
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { chromium, type TestInfo } from '@playwright/test';
import { testEnvironment } from './cdpSupport.js';

export const UPSTREAM_CLI = join(dirname(createRequire(import.meta.url).resolve('@playwright/mcp/package.json')), 'cli.js');

export interface Agent {
  /** Everything the agent reads from one call: the reply plus the snapshot files it links to. */
  call(name: string, args?: Record<string, unknown>): Promise<string>;
  tools(): Promise<string[]>;
  close(): Promise<void>;
}

/** Uses a fresh persistent profile, the upstream default. With --isolated, Chromium 159 sometimes hangs at startup. */
export async function connect(cli: string, args: readonly string[], info: TestInfo, env: Readonly<Record<string, string>> = {}): Promise<Agent> {
  const configPath = info.outputPath('playwright-mcp.json');
  // The bundled Chromium belongs to @playwright/test; WebMCP is still behind a flag in it.
  const launchOptions = { executablePath: chromium.executablePath(), args: ['--enable-features=WebMCP'] };
  writeFileSync(configPath, JSON.stringify({ browser: { launchOptions } }));
  const start = async (): Promise<Client | null> => {
    // Outside the repository: gitleaks mistakes the hashes in Chromium's preference files for API keys.
    const profile = mkdtempSync(join(tmpdir(), 'domveil-profile-'));
    const client = new Client({ name: 'domveil-e2e', version: '1.0.0' });
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: [cli, '--headless', `--config=${configPath}`, `--output-dir=${info.outputPath('mcp')}`, `--user-data-dir=${profile}`, ...args],
        cwd: info.outputPath(),
        env: { ...testEnvironment(), ...env },
      }),
    );
    try {
      await client.callTool({ name: 'browser_navigate', arguments: { url: 'about:blank' } }, undefined, { timeout: 15_000 });
      return client;
    } catch {
      await client.close();
      return null;
    }
  };
  // Chromium itself hangs at about one start in 150, with bare @playwright/mcp too. Only the start is ever tried again.
  const client = (await start()) ?? (await start());
  if (!client) throw new Error('the browser did not start twice in a row');
  return {
    async call(name, input = {}) {
      const { content } = (await client.callTool({ name, arguments: input })) as { content: { type: string; text?: string }[] };
      const reply = content.map(({ text = '' }) => text).join('\n');
      const files = Array.from(reply.matchAll(/^- \[Snapshot\]\((.+)\)$/gm), ([, path]) => readFileSync(path!, 'utf8'));
      return [reply, ...files].join('\n');
    },
    tools: async () => (await client.listTools()).tools.map(({ name }) => name),
    close: () => client.close(),
  };
}

export const open = (agent: Agent, url: string): Promise<string> => agent.call('browser_navigate', { url });
