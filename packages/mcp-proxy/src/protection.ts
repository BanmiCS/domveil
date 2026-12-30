// What protectPage gives back, and the bookkeeping behind it. Nothing in here depends on the browser library.
import { randomUUID } from 'node:crypto';
import { createTaintWall, DEFAULT_POLICY, parsePolicy, taintOf, type OwaspCode, type Policy, type TaintWall } from '@domveil/core';
import { auditOnly, createEntry, logEgress, openLogFile, type Audit } from './audit.js';
import type { BlockedEgress } from './egressWall.js';
import type { PagePolicy, Protection, ProtectionStats, ProtectPageOptions } from './sdkTypes.js';
import type { Stripped, StrippedKind } from './stripped.js';

const PAGE_KEYS = ['mode', 'sensitiveOrigins', 'trustedOrigins', 'blockedOrigins', 'allowedSecrets', 'canaries', 'extraSecrets', 'blockedActions', 'requireApprovalPatterns'] as const satisfies readonly (keyof PagePolicy)[];

/** One protected context or browser. */
export interface Watch {
  readonly wall: TaintWall;
  readonly policy: Policy;
  readonly enforce: boolean;
  readonly audit: Audit;
  /** For what was stopped, or would have been. */
  readonly verdict: Audit;
  readonly onStripped: (stripped: Stripped, origin?: string) => void;
  readonly onBlock: (blocked: BlockedEgress) => boolean;
  getStats(): ProtectionStats;
  isTainted(): boolean;
}

function readPolicy(value: unknown): Policy {
  if (value === undefined) return DEFAULT_POLICY;
  const policy = parsePolicy(value);
  const other = Object.keys(value as object).find((key) => !(PAGE_KEYS as readonly string[]).includes(key));
  if (other !== undefined) throw new Error(`policy: "${other}" does nothing for a page; expected ${PAGE_KEYS.join(', ')}`);
  return policy;
}

export function createWatch({ policy: given, auditLog, onEvent, ...rest }: ProtectPageOptions): Watch {
  const [unknown] = Object.keys(rest);
  if (unknown !== undefined) throw new TypeError(`protectPage: unknown option "${unknown}"; expected policy, auditLog, onEvent`);
  const policy = readPolicy(given);
  const append = auditLog === undefined ? undefined : openLogFile(auditLog);
  const session = randomUUID();
  const enforce = policy.mode === 'enforce';
  const counts = new Map<StrippedKind, number>();
  const blocked = new Map<string, number>();
  const codes = new Set<OwaspCode>();
  let instructions = 0;
  let wasMisled = false;

  const audit: Audit = (event, fields = {}) => {
    const entry = createEntry(session, event, fields, policy.canaries);
    for (const code of entry.owasp) codes.add(code);
    wasMisled ||= taintOf(event, fields) !== null;
    append?.(entry);
    // Later, so that an error in there stops the program and not the protection.
    if (onEvent) queueMicrotask(() => onEvent(entry));
  };
  const log = enforce ? audit : auditOnly(audit);
  const verdict: Audit = (event, fields = {}) => {
    const reason = String(fields['reason']);
    blocked.set(reason, (blocked.get(reason) ?? 0) + 1);
    log(event, fields);
  };
  const memory = createTaintWall(policy);
  const wall: TaintWall = {
    ...memory,
    recordVisit(visit) {
      const tainted = memory.recordVisit(visit);
      if (tainted) audit('origin-tainted', { origin: new URL(visit.url).origin });
      return tainted;
    },
  };

  return {
    wall,
    policy,
    enforce,
    audit,
    verdict,
    onStripped(stripped, origin) {
      for (const [kind, count] of Object.entries(stripped.counts) as [StrippedKind, number][]) counts.set(kind, (counts.get(kind) ?? 0) + count);
      instructions += stripped.instructions;
      audit('dom-stripped', { ...stripped, ...(origin === undefined ? {} : { origin }) });
    },
    onBlock(egress) {
      logEgress(verdict, egress);
      return !enforce;
    },
    getStats: () => ({
      counts: Object.fromEntries(counts) as ProtectionStats['counts'],
      instructions,
      blocked: Object.fromEntries(blocked),
      taintedOrigins: wall.taintedOrigins(),
      owaspCodes: [...codes].sort(),
    }),
    isTainted: () => wasMisled || wall.taintedOrigins().length > 0,
  };
}

/** What protects one context or browser, however many pages of it were passed in. */
export interface Guard {
  readonly watch: Watch;
  readonly remove: () => Promise<void>;
}

/**
 * Sets something up once per `key` and shares it. It goes when the last of those who asked for it lets go. Options only
 * count the first time, so giving other ones later is a mistake.
 */
export function createRegistry<K extends object>(what: string): (key: K, options: ProtectPageOptions | undefined, install: (watch: Watch) => Promise<() => Promise<void>>) => Promise<Protection> {
  const entries = new WeakMap<K, { readonly guard: Promise<Guard>; users: number }>();
  return async (key, options, install) => {
    let entry = entries.get(key);
    if (entry && options !== undefined) {
      throw new Error(`protectPage: this ${what} is protected already, and all its pages share that. Leave the options out to join it, or dispose() of it first`);
    }
    if (!entry) {
      const watch = createWatch(options ?? {});
      entry = { guard: install(watch).then((remove) => ({ watch, remove })), users: 0 };
      entries.set(key, entry);
    }
    const mine = entry;
    mine.users += 1;
    let guard: Guard;
    try {
      guard = await mine.guard;
    } catch (error) {
      // Not half protected for good: the next call tries again.
      if (entries.get(key) === mine) entries.delete(key);
      throw error;
    }
    let isMine = true;
    return {
      getStats: guard.watch.getStats,
      isTainted: guard.watch.isTainted,
      async dispose() {
        if (!isMine) return;
        isMine = false;
        mine.users -= 1;
        if (mine.users > 0) return;
        entries.delete(key);
        await guard.remove();
      },
    };
  };
}
