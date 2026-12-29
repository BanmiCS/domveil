#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Readable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';
import { openAuditLog } from './audit.js';
import { createFilter } from './filter.js';
import { initScriptPath } from './index.js';
import { CONFIG_VARIABLE, parseOptions, USAGE, type CliOptions, type InitPageConfig } from './options.js';

/** Splits on "\n" only. node:readline also splits on U+2028, which is legal inside a JSON string. */
function onLine(stream: Readable, handle: (line: string) => void): void {
  const decoder = new StringDecoder('utf8');
  let partial: string[] = [];
  stream.on('data', (chunk: Buffer) => {
    const [head = '', ...lines] = decoder.write(chunk).split('\n');
    partial.push(head);
    for (const next of lines) {
      const line = partial.join('').trim();
      partial = [next];
      if (line !== '') handle(line);
    }
  });
}

function version(): string {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  return manifest.version;
}

function run(options: CliOptions): void {
  const session = randomUUID();
  const audit = openAuditLog(options.auditLog, session);
  const { auditLog, sensitiveOrigins, trustedOrigins } = options;
  const config: InitPageConfig = { auditLog, session, sensitiveOrigins, trustedOrigins };

  const [command, ...prefix] = options.server ? [process.execPath, options.server] : ['npx', '-y', '@playwright/mcp@latest'];
  const child = spawn(
    command!,
    [
      ...prefix,
      `--init-script=${initScriptPath}`,
      `--init-page=${fileURLToPath(new URL('./init-page.js', import.meta.url))}`,
      ...options.passthrough,
      // Last, so it wins: the proxy must be able to find snapshot files to scrub them.
      '--file-paths=absolute',
    ],
    { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, [CONFIG_VARIABLE]: JSON.stringify(config) } },
  );

  const filter = createFilter({
    audit,
    allowUnsafeTools: options.allowUnsafeTools,
    toClient: (line) => process.stdout.write(`${line}\n`),
    toServer: (line) => child.stdin.write(`${line}\n`),
  });
  onLine(process.stdin, filter.fromClient);
  onLine(child.stdout, filter.fromServer);
  audit('start', { unsafeTools: options.allowUnsafeTools, sensitiveOrigins, trustedOrigins });

  // Upstream closes its browser and exits once its stdin ends.
  const stop = (): void => {
    child.stdin.end();
  };
  process.stdin.on('end', stop);
  process.stdout.on('error', stop);
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  child.stdin.on('error', (error: NodeJS.ErrnoException) => {
    // The pipe breaks when upstream dies, which "close" reports.
    if (error.code !== 'EPIPE' && error.code !== 'ERR_STREAM_WRITE_AFTER_END') throw error;
  });
  child.on('error', (error) => {
    console.error(`domveil: cannot start ${command}: ${error.message}`);
    process.exitCode = 1;
  });
  child.on('close', (code, signal) => {
    audit('stop', { code, signal });
    process.stdin.destroy();
    process.exitCode ||= code ?? 1;
  });
}

try {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) console.log(USAGE);
  else if (args.includes('--version')) console.log(version());
  else run(parseOptions(args, process.env));
} catch (error) {
  console.error(`domveil: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
}
