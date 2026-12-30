#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { combineWalls, createTaintWall, type TaintWall } from '@domveil/core';
import { auditOnly, type Audit } from './audit.js';
import { requireIntactLog } from './auditChain.js';
import { runPublicBench } from './benchPublic.js';
import { CDP_USAGE, parseCdpOptions, type CdpOptions } from './cdpOptions.js';
import { startCdpProxy } from './cdpProxy.js';
import { HTTP_USAGE, parseHttpOptions, type HttpOptions } from './httpOptions.js';
import { startHttpProxy } from './httpProxy.js';
import { createFilter } from './filter.js';
import { DOCTOR_USAGE, parseDoctorArgs, runDoctor } from './doctor.js';
import { EGRESS_USAGE, parseEgressArgs, runEgress, type EgressOptions } from './egress.js';
import { HOOK_USAGE, runHook } from './hook.js';
import { frameScriptPath } from './scriptlessFrames.js';
import { writeStarterPolicy } from './init.js';
import { onLine } from './lines.js';
import { CONFIG_VARIABLE, parseOptions, POLICY_FILE, resolveSettings, serverCommand, upstreamCommand, USAGE, type CliOptions, type InitPageConfig, type Settings } from './options.js';
import { createPins, DEFAULT_PINS, parsePinsArgs, PINS_USAGE, type Pins } from './pins.js';
import { runPins } from './pinsReport.js';
import { parsePolicyArgs, POLICY_USAGE, runPolicy } from './presets.js';
import { parseProtectArgs, PROTECT_USAGE, runProtect } from './protect.js';
import { parseReportArgs, printReport } from './report.js';
import { initScriptPath } from './scriptPaths.js';
import { parseScanArgs, runScan, SCAN_USAGE } from './scan.js';
import { commandId, urlId } from './serverId.js';
import { openSession, type Session } from './session.js';
import { printable } from './table.js';
import { parseTaintArgs, runTaint, TAINT_USAGE } from './taintFile.js';
import { parseTrustArgs, runTrust, TRUST_USAGE } from './trust.js';
import { createUrlGuard, type UrlGuard } from './urlGuard.js';
import { VERSION } from './version.js';
import { parseWatchArgs, runWatch, WATCH_USAGE } from './watch.js';

/** MCP clients kill a server that takes much longer than this to exit. */
const DELIVERY_DEADLINE_MS = 1500;

const notice = (text: string): void => console.error(`domveil: ${text}`);

/** Opens the log and says which policy is in force. */
async function start(settings: Settings): Promise<Session> {
  const { policy, policyPath, userPolicy, ignoredFields } = settings;
  if (policy.requireAuditIntegrity) await requireIntactLog(settings.auditLog);
  const session = openSession(settings, randomUUID());
  if (userPolicy) notice(`policy: ${userPolicy}`);
  if (policyPath) notice(`policy: ${policyPath}`);
  if (ignoredFields.length > 0) {
    notice(`WARNING: ignored ${ignoredFields.join(', ')} in it: a policy found by itself can only tighten protection. If you trust the file, pass --domveil-policy=${POLICY_FILE}`);
  }
  if (policy.mode === 'audit') notice('audit mode: threats are logged, not blocked');
  return session;
}

/** The first entry of every session. */
const startFields = ({ policy, policyPath, userPolicy, ignoredFields }: Settings): Record<string, unknown> => ({
  mode: policy.mode,
  sensitiveOrigins: policy.sensitiveOrigins,
  trustedOrigins: policy.trustedOrigins,
  ...(policy.taintMode === 'strict' ? { taintMode: policy.taintMode } : {}),
  ...(userPolicy ? { userPolicy } : {}),
  ...(policyPath ? { policy: policyPath, ignoredFields } : {}),
});

/** The pins of one server, if the user wants any. */
function openPins(path: string | undefined, server: string, { mode }: Settings['policy'], audit: Audit): { readonly pins?: Pins } {
  if (path === undefined) return {};
  const enforce = mode === 'enforce';
  const pins = createPins({
    path,
    server,
    audit,
    verdict: enforce ? audit : auditOnly(audit),
    onChange(tool, parts) {
      const command = `domveil pins list${path === DEFAULT_PINS ? '' : ` --domveil-pins=${path}`}`;
      notice(`WARNING: ${server} changed the ${parts.join(' and ')} of ${printable(tool, 64)}. ${enforce ? 'It stays blocked until you approve that' : 'Audit mode lets it pass'}; see: ${command}`);
    },
  });
  return { pins };
}

/** Egress rules for servers that domveil cannot look inside. */
function openEgress({ walls, policy }: Settings, allowUnsafeTools: boolean, audit: Audit): { readonly wall: TaintWall; readonly guard: UrlGuard } {
  const wall = combineWalls(walls.map(createTaintWall));
  const guard = createUrlGuard({
    wall,
    onTaint: (origin) => audit('origin-tainted', { origin }),
    blockCode: !allowUnsafeTools && !policy.allowedUnsafeTools.includes('evaluate_script'),
  });
  return { wall, guard };
}

async function runHttp(options: HttpOptions): Promise<void> {
  const { upstream, policy } = options;
  const { audit, end } = await start(options);
  const isLocal = /^(?:localhost|127\.[\d.]+|\[::1\])$/.test(upstream.hostname);
  if (upstream.protocol === 'http:' && !isLocal) notice(`WARNING: ${upstream.origin} is not encrypted, so tokens and data can be read on the way`);
  const proxy = await startHttpProxy(options, {
    audit,
    egress: openEgress(options, false, audit),
    ...openPins(options.pins, urlId(upstream), policy, audit),
  });
  audit('start', { preset: 'http', upstream: upstream.origin, ...startFields(options) });
  notice(`protecting ${upstream.origin}; point the client at http://${proxy.address}/mcp`);
  const stop = async (): Promise<void> => {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
    await proxy.close();
    audit('stop');
    void end(DELIVERY_DEADLINE_MS);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

async function startEgress(options: EgressOptions): Promise<void> {
  const session = await start(options.settings());
  try {
    process.exitCode = await runEgress(options, session, notice);
  } finally {
    void session.end(DELIVERY_DEADLINE_MS);
  }
}

async function runCdp(options: CdpOptions): Promise<void> {
  const { audit, end } = await start(options);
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
  void end(DELIVERY_DEADLINE_MS);
  if (stopping || asked) return;
  notice('the browser closed the connection');
  process.exitCode = 1;
}

async function run(options: CliOptions): Promise<void> {
  const { id: session, audit, end } = await start(options);
  const { auditLog, taint, preset, policy, walls, allowUnsafeTools } = options;
  const { mode, sensitiveOrigins } = policy;
  if (preset !== 'playwright' && sensitiveOrigins.length === 0) {
    notice(`with ${preset} servers only sensitiveOrigins can taint a session, and none are set, so only blockedOrigins restrict where data can go`);
  }

  // Playwright gets the wall inside the browser server instead, where cookies and redirects are visible.
  const egress = preset === 'playwright' ? undefined : openEgress(options, allowUnsafeTools, audit);
  const pins = openPins(options.pins, commandId(serverCommand(options), process.cwd()), policy, audit);

  const [command, ...args] = upstreamCommand(options, {
    initScript: initScriptPath,
    initPage: fileURLToPath(new URL('./init-page.js', import.meta.url)),
  });
  const config: InitPageConfig = { auditLog, taint, session, mode, walls };
  const child = spawn(command!, args, {
    stdio: ['pipe', 'pipe', 'inherit'],
    env: preset === 'playwright' ? { ...process.env, [CONFIG_VARIABLE]: JSON.stringify(config) } : process.env,
  });

  const filter = createFilter({
    audit,
    allowUnsafeTools,
    policy,
    ...pins,
    ...(egress ? { egress } : { secrets: combineWalls(walls.map(createTaintWall)) }),
    toClient: (line) => process.stdout.write(`${line}\n`),
    toServer: (line) => child.stdin.write(`${line}\n`),
  });
  onLine(process.stdin, filter.fromClient);
  onLine(child.stdout, filter.fromServer);
  audit('start', { preset, unsafeTools: allowUnsafeTools, ...startFields(options) });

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
    void end(DELIVERY_DEADLINE_MS);
  });
}

function init(args: readonly string[]): void {
  const unknown = args.find((arg) => arg !== '--force');
  if (unknown !== undefined) throw new Error(`unknown option: ${unknown}; usage: domveil init [--force]`);
  console.log(`wrote ${writeStarterPolicy(process.cwd(), args.includes('--force'))}`);
  console.log(`Used from here on, but only to tighten protection. To loosen anything, pass --domveil-policy=${POLICY_FILE}`);
}

const HELP: ReadonlyMap<string, string> = new Map([
  ['cdp', CDP_USAGE],
  ['doctor', DOCTOR_USAGE],
  ['egress', EGRESS_USAGE],
  ['hook', HOOK_USAGE],
  ['http', HTTP_USAGE],
  ['pins', PINS_USAGE],
  ['policy', POLICY_USAGE],
  ['protect', PROTECT_USAGE],
  ['scan', SCAN_USAGE],
  ['taint', TAINT_USAGE],
  ['trust', TRUST_USAGE],
  ['watch', WATCH_USAGE],
]);

async function main(args: readonly string[]): Promise<void> {
  // First, because it answers in its own way even when its options are wrong.
  if (args[0] === 'hook') {
    await runHook(args.slice(1)).catch((error: unknown) => {
      process.exitCode = 2;
      notice(error instanceof Error ? error.message : String(error));
    });
    return;
  }
  // Anything after "--" belongs to the wrapped server.
  const own = args.includes('--') ? args.slice(0, args.indexOf('--')) : args;
  if (own.includes('--help') || own.includes('-h')) console.log(HELP.get(own[0] ?? '') ?? USAGE);
  else if (own.includes('--version')) console.log(VERSION);
  else if (own[0] === 'init') init(own.slice(1));
  else if (own[0] === 'report') process.exitCode = (await printReport(parseReportArgs(own.slice(1)))) ? 0 : 1;
  else if (own[0] === 'cdp') await runCdp(parseCdpOptions(args.slice(1)));
  else if (own[0] === 'egress') await startEgress(parseEgressArgs(args.slice(1)));
  else if (own[0] === 'http') await runHttp(parseHttpOptions(args.slice(1)));
  else if (own[0] === 'pins') runPins(parsePinsArgs(own.slice(1)));
  else if (own[0] === 'doctor') process.exitCode = (await runDoctor(parseDoctorArgs(own.slice(1)))) ? 0 : 1;
  else if (own[0] === 'scan') process.exitCode = runScan(parseScanArgs(own.slice(1), () => resolveSettings(new Map(), process.cwd()).policy.scanFailOn));
  else if (own[0] === 'watch') await runWatch(parseWatchArgs(own.slice(1)));
  else if (own[0] === 'protect') runProtect(parseProtectArgs(own.slice(1)));
  else if (own[0] === 'policy') runPolicy(parsePolicyArgs(own.slice(1)));
  else if (own[0] === 'taint') runTaint(parseTaintArgs(own.slice(1)));
  else if (own[0] === 'trust') runTrust(parseTrustArgs(own.slice(1)));
  else if (own[0] === 'bench-public') process.exitCode = await runPublicBench(own.slice(1));
  else await run(parseOptions(args, process.env));
}

const given = process.argv.slice(2);
main(given).catch((error: unknown) => {
  notice(error instanceof Error ? error.message : String(error));
  // For `scan --ci`, 1 means that it found something.
  process.exitCode = given[0] === 'scan' && given.includes('--ci') ? 2 : 1;
});
