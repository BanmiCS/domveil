// Origins that the user trusts to receive data, on every project of this machine.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { compileOrigins, originOf } from '@domveil/core';
import { withLock } from './auditChain.js';
import { readFlags } from './flags.js';
import { printable } from './table.js';

export const TRUST_VARIABLE = 'DOMVEIL_TRUST_FILE';

export const trustPath = (env: NodeJS.ProcessEnv, cwd: string): string => resolve(cwd, env[TRUST_VARIABLE] || join(homedir(), '.domveil', 'trusted-origins.json'));

const VERSION = 1;

/** Throws on anything unexpected: guessing would trust too much, or silently too little. */
export function readTrust(path: string): readonly string[] {
  if (!existsSync(path)) return [];
  const fail = (): never => {
    throw new Error(`${path} is not a list of trusted origins of this version of domveil. Repair it, or move it away to trust none`);
  };
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return fail();
  }
  const { version, origins } = (value ?? {}) as { version?: unknown; origins?: unknown };
  if (version !== VERSION || !Array.isArray(origins) || !origins.every((origin) => typeof origin === 'string')) return fail();
  try {
    compileOrigins(origins as string[]);
  } catch {
    return fail();
  }
  return origins as string[];
}

function change(path: string, edit: (origins: readonly string[]) => readonly string[]): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  withLock(path, () => {
    const before = readTrust(path);
    const after = edit(before);
    if (after === before) return;
    // Readers never see half a file.
    const temporary = `${path}.${process.pid}.tmp`;
    writeFileSync(temporary, `${JSON.stringify({ version: VERSION, origins: after }, null, 2)}\n`, { mode: 0o600 });
    renameSync(temporary, path);
  });
}

/** The origin of a URL; a pattern such as "*.bank.com" as it is. Throws on anything else. */
function patternOf(given: string): string {
  compileOrigins([given]);
  const pattern = given.trim();
  return /^[a-z]+:\/\//i.test(pattern) && !/\*/.test(pattern) ? (originOf(pattern) ?? pattern) : pattern;
}

export const TRUST_USAGE = `Usage: domveil trust list [--json]               show the origins you trust to receive data
       domveil trust add <origin>                trust one: https://api.example.com, api.example.com or *.example.com
       domveil trust remove <origin>             stop trusting it

They count like "trustedOrigins" of a policy, for the hook at once and for a proxy from its next start. "blockedOrigins"
of a policy still wins. They are kept in ~/.domveil/trusted-origins.json, or where $${TRUST_VARIABLE} says.`;

export type TrustCommand = { readonly path: string } & ({ readonly action: 'list'; readonly json: boolean } | { readonly action: 'add' | 'remove'; readonly origin: string });

export function parseTrustArgs([action, ...args]: readonly string[], env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): TrustCommand {
  const path = trustPath(env, cwd);
  if (action === 'list') return { action, path, json: readFlags(args, { values: new Set(), switches: new Set(['--json']), command: 'domveil trust' }).has('--json') };
  const [origin, ...rest] = args;
  if ((action === 'add' || action === 'remove') && origin !== undefined && !origin.startsWith('-') && rest.length === 0) return { action, path, origin: patternOf(origin) };
  throw new Error('expected list, add <origin> or remove <origin>; see domveil trust --help');
}

export function runTrust(command: TrustCommand): void {
  const { path } = command;
  if (command.action === 'list') {
    const origins = readTrust(path);
    if (command.json) console.log(JSON.stringify({ path, origins }, null, 2));
    else console.log(origins.length === 0 ? 'You trust no origins yet.' : origins.map((origin) => printable(origin)).join('\n'));
    return;
  }
  const { action, origin } = command;
  let had = false;
  change(path, (origins) => {
    had = origins.includes(origin);
    if (action === 'add') return had ? origins : [...origins, origin];
    return had ? origins.filter((each) => each !== origin) : origins;
  });
  if (action === 'add') console.log(had ? `${printable(origin)} was trusted already` : `trusted ${printable(origin)}: agents may send data there, also after they have seen a hostile page. Restart running proxies to have them know.`);
  else if (had) console.log(`${printable(origin)} is not trusted any more. Restart running proxies to have them know.`);
  else throw new Error(`${printable(origin)} is not in the list; see domveil trust list`);
}
