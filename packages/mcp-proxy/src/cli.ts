#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { combineWalls, createTaintWall } from '@domveil/core';
import { openAuditLog } from './audit.js';
import { createFilter } from './filter.js';
import { initScriptPath } from './index.js';
import { writeStarterPolicy } from './init.js';
import { onLine } from './lines.js';
import { CONFIG_VARIABLE, parseOptions, POLICY_FILE, upstreamCommand, USAGE, type CliOptions, type InitPageConfig } from './options.js';
import { parseReportArgs, printReport } from './report.js';
import { createUrlGuard } from './urlGuard.js';
import { createWebhook, followLog } from './webhook.js';

/** MCP clients kill a server that takes much longer than this to exit. */
const WEBHOOK_DEADLINE_MS = 1500;

function version(): string {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  return manifest.version;
}

const notice = (text: string): void => console.error(`domveil: ${text}`);

function run(options: CliOptions): void {
  const session = randomUUID();
  const audit = openAuditLog(options.auditLog, session);
  const { auditLog, preset, policy, policyPath, walls, ignoredFields } = options;
  const { mode, sensitiveOrigins, trustedOrigins } = policy;

  const webhook = policy.webhook && createWebhook(policy.webhook);
  const follower = webhook && followLog(auditLog, session, webhook.push);

  if (policyPath) notice(`policy: ${policyPath}`);
  if (ignoredFields.length > 0) {
    notice(`WARNING: ignored ${ignoredFields.join(', ')} in it: a policy found by itself can only tighten protection. If you trust the file, pass --domveil-policy=${POLICY_FILE}`);
  }
  if (mode === 'audit') notice('audit mode: threats are logged, not blocked');
  if (preset !== 'playwright' && sensitiveOrigins.length === 0) {
    notice(`with ${preset} servers only sensitiveOrigins can taint a session, and none are set, so only blockedOrigins restrict where data can go`);
  }

  // Playwright gets the wall inside the browser server instead, where cookies and redirects are visible.
  const wall = preset === 'playwright' ? undefined : combineWalls(walls.map(createTaintWall));
  const egress = wall && {
    wall,
    guard: createUrlGuard({
      wall,
      onTaint: (origin) => audit('origin-tainted', { origin }),
      blockCode: !options.allowUnsafeTools && !policy.allowedUnsafeTools.includes('evaluate_script'),
    }),
  };

  const [command, ...args] = upstreamCommand(options, {
    initScript: initScriptPath,
    initPage: fileURLToPath(new URL('./init-page.js', import.meta.url)),
  });
  const config: InitPageConfig = { auditLog, session, mode, walls };
  const child = spawn(command!, args, {
    stdio: ['pipe', 'pipe', 'inherit'],
    env: preset === 'playwright' ? { ...process.env, [CONFIG_VARIABLE]: JSON.stringify(config) } : process.env,
  });

  const filter = createFilter({
    audit,
    allowUnsafeTools: options.allowUnsafeTools,
    policy,
    ...(egress ? { egress } : {}),
    toClient: (line) => process.stdout.write(`${line}\n`),
    toServer: (line) => child.stdin.write(`${line}\n`),
  });
  onLine(process.stdin, filter.fromClient);
  onLine(child.stdout, filter.fromServer);
  audit('start', {
    preset,
    mode,
    unsafeTools: options.allowUnsafeTools,
    sensitiveOrigins,
    trustedOrigins,
    ...(policyPath ? { policy: policyPath, ignoredFields } : {}),
  });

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
    notice(`cannot start ${command}: ${error.message}`);
    process.exitCode = 1;
  });
  child.on('close', (code, signal) => {
    audit('stop', { code, signal });
    process.stdin.destroy();
    process.exitCode ||= code ?? 1;
    follower?.stop();
    void webhook?.close(WEBHOOK_DEADLINE_MS).then(({ sent, failed, dropped }) => {
      if (failed + dropped > 0) audit('webhook-failed', { sent, failed, dropped });
    });
  });
}

function init(args: readonly string[]): void {
  const unknown = args.find((arg) => arg !== '--force');
  if (unknown !== undefined) throw new Error(`unknown option: ${unknown}; usage: domveil init [--force]`);
  console.log(`wrote ${writeStarterPolicy(process.cwd(), args.includes('--force'))}`);
  console.log(`Used from here on, but only to tighten protection. To loosen anything, pass --domveil-policy=${POLICY_FILE}`);
}

async function main(args: readonly string[]): Promise<void> {
  // Anything after "--" belongs to the wrapped server.
  const own = args.includes('--') ? args.slice(0, args.indexOf('--')) : args;
  if (own.includes('--help') || own.includes('-h')) console.log(USAGE);
  else if (own.includes('--version')) console.log(version());
  else if (own[0] === 'init') init(own.slice(1));
  else if (own[0] === 'report') await printReport(parseReportArgs(own.slice(1)));
  else run(parseOptions(args, process.env));
}

main(process.argv.slice(2)).catch((error: unknown) => {
  notice(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
