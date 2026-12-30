// `domveil policy`: ready-made policies for the user's own file, which counts in every project.
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_POLICY, EXTRA_SECRET_KINDS, type Policy } from '@domveil/core';
import { applyChanges, type FileChange } from './backup.js';
import { readFlags } from './flags.js';
import { loadPolicy, POLICY_VARIABLE, resolveSettings, userPolicyPath, vetLocalOnly } from './options.js';
import { printable } from './table.js';

export type PolicyPreset = 'default' | 'strict' | 'enterprise' | 'sovereign-ksa';

const STRICT: Partial<Policy> = { taintMode: 'strict', taintTtlMinutes: 30 };
const ENTERPRISE: Partial<Policy> = {
  taintMode: 'strict',
  taintTtlMinutes: 60,
  requirePins: true,
  requireAuditIntegrity: true,
  scanFailOn: 'medium',
  extraSecrets: ['slack-token', 'google-api-key', 'gitlab-token', 'npm-token'],
};

export const PRESETS: Readonly<Record<PolicyPreset, { readonly says: string; readonly sets: Partial<Policy> }>> = {
  default: { says: 'what applies without a policy: local builds and tests go on while tainted', sets: {} },
  strict: { says: 'while tainted, also no installs, inline code, git fetch or web searches, and no builds after an edit', sets: STRICT },
  enterprise: { says: 'strict, tool pins and an intact audit log required, more kinds of tokens, scan --ci fails on medium risk', sets: ENTERPRISE },
  'sovereign-ksa': { says: 'enterprise, events only to this machine or trusted origins, Saudi identity numbers and IBANs may not leave', sets: { ...ENTERPRISE, localOnly: true, extraSecrets: EXTRA_SECRET_KINDS } },
};

export const parsePresetName = (name: string | undefined): PolicyPreset => {
  if (name !== undefined && Object.hasOwn(PRESETS, name)) return name as PolicyPreset;
  throw new Error(`the preset must be ${Object.keys(PRESETS).join(', ')}, not "${printable(name ?? '')}"`);
};

export const POLICY_USAGE = `Usage: domveil policy show [--json]              the policy that is in force here, and where it comes from
       domveil policy preset <name> [--print]    write one of these to ~/.domveil/policy.json

${Object.entries(PRESETS).map(([name, { says }]) => `  ${name.padEnd(16)}${says}`).join('\n')}

Your own lists stay: origins, tools, actions, canaries, webhook and collector. Exceptions do not: "mode": "audit",
allowedUnsafeTools and allowedSecrets go back to their defaults, and it says so. The file from before is saved, and
"domveil protect --undo" puts it back. --print only shows the result.

The file counts in every project, for the hook at once and for a proxy from its next start. ./domveil.policy.json can
tighten it further. --domveil-policy replaces it. $${POLICY_VARIABLE} names another place for it.`;

/** What the user wrote down stays, unless it makes an exception. */
const KEPT = ['sensitiveOrigins', 'trustedOrigins', 'blockedOrigins', 'blockedTools', 'canaries', 'blockedCdpMethods', 'blockedActions', 'requireApprovalPatterns', 'webhook', 'otlpEndpoint', 'otlpHeaders'] as const satisfies readonly (keyof Policy)[];
const EXCEPTIONS = ['mode', 'allowedUnsafeTools', 'allowedSecrets'] as const satisfies readonly (keyof Policy)[];

export interface PresetPlan {
  readonly policy: Policy;
  /** Fields of the policy from before that no longer count. */
  readonly dropped: readonly string[];
}

export function applyPreset(name: PolicyPreset, before: Policy = DEFAULT_POLICY): PresetPlan {
  const kept = Object.fromEntries(KEPT.flatMap((key) => (before[key] === undefined ? [] : [[key, before[key]]]))) as Partial<Policy>;
  const dropped: string[] = EXCEPTIONS.filter((key) => JSON.stringify(before[key]) !== JSON.stringify(DEFAULT_POLICY[key]));
  const { sets } = PRESETS[name];
  let policy: Policy = { ...DEFAULT_POLICY, ...kept, ...sets };
  const isRefused = (url: string | undefined): boolean => {
    try {
      vetLocalOnly(policy, url, '');
      return false;
    } catch {
      return true;
    }
  };
  if (isRefused(policy.webhook?.url)) {
    const { webhook: _webhook, ...rest } = policy;
    policy = rest;
    dropped.push('webhook');
  }
  if (isRefused(policy.otlpEndpoint)) {
    const { otlpEndpoint: _endpoint, otlpHeaders: _headers, ...rest } = policy;
    policy = rest;
    dropped.push('otlpEndpoint');
  }
  return { policy, dropped };
}

/** The change to the user's own file. Throws if what is there cannot be read: it may hold rules that would be lost. */
export function planPreset(name: PolicyPreset, path: string): PresetPlan & { readonly change?: FileChange } {
  const before = existsSync(path) ? readFileSync(path) : null;
  const plan = applyPreset(name, before === null ? undefined : loadPolicy(path));
  const after = Buffer.from(`${JSON.stringify(plan.policy, null, 2)}\n`);
  return { ...plan, ...(before?.equals(after) ? {} : { change: { path, before, after } }) };
}

export type PolicyCommand = { readonly action: 'show'; readonly json: boolean } | { readonly action: 'preset'; readonly name: PolicyPreset; readonly print: boolean; readonly backups: string };

export function parsePolicyArgs([action, ...args]: readonly string[]): PolicyCommand {
  if (action === 'show') return { action, json: readFlags(args, { values: new Set(), switches: new Set(['--json']), command: 'domveil policy' }).has('--json') };
  if (action !== 'preset') throw new Error('say what to do: domveil policy show or domveil policy preset <name>');
  const [name, ...rest] = args;
  const given = readFlags(rest, { values: new Set(['--backup-dir']), switches: new Set(['--print']), command: 'domveil policy' });
  return { action, name: parsePresetName(name), print: given.has('--print'), backups: given.get('--backup-dir') ?? join(homedir(), '.domveil', 'backups') };
}

export function runPolicy(command: PolicyCommand, env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): void {
  const path = userPolicyPath(env, cwd);
  if (command.action === 'show') {
    const { policy, userPolicy, policyPath, ignoredFields } = resolveSettings(new Map(), cwd, env);
    const { webhook, otlpHeaders, canaries, ...open } = policy;
    // Headers hold tokens, and a canary that is printed is not a canary for long.
    const shown = { ...open, canaries: canaries.length, ...(webhook ? { webhook: { url: new URL(webhook.url).origin } } : {}), ...(otlpHeaders ? { otlpHeaders: Object.keys(otlpHeaders) } : {}) };
    if (command.json) console.log(JSON.stringify({ userPolicy: userPolicy ?? null, projectPolicy: policyPath ?? null, ignoredFields, policy: shown }, null, 2));
    else {
      console.log(`Your policy     ${userPolicy ?? `none; defaults apply (${path} does not exist)`}`);
      console.log(`Project policy  ${policyPath ?? 'none'}${ignoredFields.length > 0 ? `, without ${ignoredFields.join(', ')}, which would loosen yours` : ''}`);
      console.log(JSON.stringify(shown, null, 2));
    }
    return;
  }
  const { policy, dropped, change } = planPreset(command.name, path);
  if (command.print) {
    console.log(JSON.stringify(policy, null, 2));
    return;
  }
  if (dropped.length > 0) console.log(`No longer in force: ${dropped.join(', ')}`);
  if (!change) {
    console.log(`${path} says that already.`);
    return;
  }
  const id = applyChanges([change], command.backups);
  console.log(`Wrote the preset "${command.name}" to ${path}. The hook uses it at once; restart running proxies.\nTo take it back: domveil protect --undo ${id}`);
}
