#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { combineWalls, createTaintWall } from '@domveil/core';
import { openAuditLog, type Audit } from './audit.js';
import { runPublicBench } from './benchPublic.js';
import { CDP_USAGE, parseCdpOptions, type CdpOptions } from './cdpOptions.js';
import { startCdpProxy } from './cdpProxy.js';
import { createFilter } from './filter.js';
import { initScriptPath } from './index.js';
import { frameScriptPath } from './scriptlessFrames.js';
import { writeStarterPolicy } from './init.js';
import { onLine } from './lines.js';
import { CONFIG_VARIABLE, parseOptions, POLICY_FILE, upstreamCommand, USAGE, type CliOptions, type InitPageConfig, type Settings } from './options.js';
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

interface Session {
  readonly id: string;
  readonly audit: Audit;
  /** Gives the webhook a last chance to deliver. */
  end(): void;
}

/** Opens the log and the webhook, and says which policy is in force. */
function openSession({ auditLog, policy, policyPath, ignoredFields }: Settings): Session {
  const session = randomUUID();
  const audit = openAuditLog(auditLog, session, policy.canaries);
  const webhook = policy.webhook && createWebhook(policy.webhook);
  const follower = webhook && followLog(auditLog, session, webhook.push);

  if (policyPath) notice(`policy: ${policyPath}`);
  if (ignoredFields.length > 0) {
    notice(`WARNING: ignored ${ignoredFields.join(', ')} in it: a policy found by itself can only tighten protection. If you trust the file, pass --domveil-policy=${POLICY_FILE}`);
  }
  if (policy.mode === 'audit') notice('audit mode: threats are logged, not blocked');
  return {
    id: session,
    audit,
    end() {
      follower?.stop();
      void webhook?.close(WEBHOOK_DEADLINE_MS).then(({ sent, failed, dropped }) => {
        if (failed + dropped > 0) audit('webhook-failed', { sent, failed, dropped });
      });
    },
  };
}

/** The first entry of every session. */
const startFields = ({ policy, policyPath, ignoredFields }: Settings): Record<string, unknown> => ({
  mode: policy.mode,
  sensitiveOrigins: policy.sensitiveOrigins,
  trustedOrigins: policy.trustedOrigins,
  ...(policyPath ? { policy: policyPath, ignoredFields } : {}),
});

async function runCdp(options: CdpOptions): Promise<void> {
  const { audit, end } = openSession(options);
  const proxy = await startCdpProxy(options, audit, {
    page: readFileSync(initScriptPath, 'utf8'),
    scriptless: readFileSync(frameScriptPath, 'utf8'),
  });
  audit('start', { preset: 'cdp', ...startFields(options) });
  notice(`protecting ${options.upstream.origin}; connect clients to http://${proxy.address}`);
  let stopping = false;
  const stop = (): void => {
    stopping = true;
    void proxy.close();
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  const asked = await proxy.ended;
  audit('stop');
  end();
  if (stopping || asked) return;
  notice('the browser closed the connection');
  process.exitCode = 1;
}

function run(options: CliOptions): void {
  const { id: session, audit, end } = openSession(options);
  const { auditLog, preset, policy, walls } = options;
  const { mode, sensitiveOrigins } = policy;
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
    ...(egress ? { egress } : { secrets: combineWalls(walls.map(createTaintWall)) }),
    toClient: (line) => process.stdout.write(`${line}\n`),
    toServer: (line) => child.stdin.write(`${line}\n`),
  });
  onLine(process.stdin, filter.fromClient);
  onLine(child.stdout, filter.fromServer);
  audit('start', { preset, unsafeTools: options.allowUnsafeTools, ...startFields(options) });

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
    end();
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
  if (own.includes('--help') || own.includes('-h')) console.log(own[0] === 'cdp' ? CDP_USAGE : USAGE);
  else if (own.includes('--version')) console.log(version());
  else if (own[0] === 'init') init(own.slice(1));
  else if (own[0] === 'report') process.exitCode = (await printReport(parseReportArgs(own.slice(1)))) ? 0 : 1;
  else if (own[0] === 'cdp') await runCdp(parseCdpOptions(args.slice(1)));
  else if (own[0] === 'bench-public') process.exitCode = await runPublicBench(own.slice(1));
  else run(parseOptions(args, process.env));
}

main(process.argv.slice(2)).catch((error: unknown) => {
  notice(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
