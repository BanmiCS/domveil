// What protectPage does without a browser. tests/attacks/sdk.spec.ts has the rest.
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import type { AuditEntry } from '../src/auditEvent.js';
import { createRegistry, createWatch, type Watch } from '../src/protection.js';

const BANK = 'https://bank.test';

describe('one watch', () => {
  it('counts, reports and tells what taints', async () => {
    const events: AuditEntry[] = [];
    const watch = createWatch({ policy: { sensitiveOrigins: [BANK] }, onEvent: (event) => events.push(event) });
    expect(watch.getStats()).toEqual({ counts: {}, instructions: 0, blocked: {}, taintedOrigins: [], owaspCodes: [] });
    watch.onStripped({ counts: { comment: 2 }, instructions: 0 });
    expect(watch.isTainted()).toBe(false);
    watch.onStripped({ counts: { comment: 1, transparent: 1 }, instructions: 1 }, 'https://shop.test');
    expect(watch.isTainted()).toBe(true);
    expect(watch.wall.recordVisit({ url: `${BANK}/inbox` })).toBe(true);
    expect(watch.onBlock({ action: 'block', reason: 'query-leak', destination: 'https://evil.test', method: 'GET' })).toBe(false);
    expect(watch.getStats()).toEqual({ counts: { comment: 3, transparent: 1 }, instructions: 1, blocked: { 'query-leak': 1 }, taintedOrigins: [BANK], owaspCodes: ['ASI01', 'ASI02'] });
    await Promise.resolve();
    expect(events.map(({ event, severity }) => [event, severity])).toEqual([['dom-stripped', 'warn'], ['dom-stripped', 'warn'], ['origin-tainted', 'warn'], ['egress-blocked', 'block']]);
  });

  it('lets everything pass in audit mode, and says so in the log', () => {
    const auditLog = join(mkdtempSync(join(tmpdir(), 'domveil-sdk-')), 'new', 'audit.jsonl');
    const watch = createWatch({ policy: { mode: 'audit' }, auditLog });
    expect(watch.onBlock({ action: 'block', reason: 'query-leak', destination: 'https://evil.test', method: 'GET' })).toBe(true);
    expect(JSON.parse(readFileSync(auditLog, 'utf8'))).toMatchObject({ event: 'egress-blocked', enforced: false, seq: 1 });
  });

  it('rejects options that would silently do nothing', () => {
    expect(() => createWatch({ polcy: {} } as never)).toThrow(/unknown option "polcy"/);
    expect(() => createWatch({ policy: { pins: true } as never })).toThrow(/unknown key/);
    expect(() => createWatch({ policy: { webhook: { url: 'https://a.test' } } as never })).toThrow(/"webhook" does nothing for a page/);
    expect(() => createWatch({ policy: { sensitiveOrigins: ['not an origin'] } })).toThrow(/sensitiveOrigins/);
  });
});

describe('sharing', () => {
  const setup = () => {
    const remove = vi.fn(async () => {});
    return { remove, install: vi.fn(async (_watch: Watch) => remove), key: {}, protect: createRegistry<object>('thing') };
  };

  it('installs once, and removes with the last one', async () => {
    const { remove, install, key, protect } = setup();
    const [first, second] = await Promise.all([protect(key, { policy: {} }, install), protect(key, undefined, install)]);
    expect(install).toHaveBeenCalledTimes(1);
    await first.dispose();
    await first.dispose();
    expect(remove).not.toHaveBeenCalled();
    await second.dispose();
    expect(remove).toHaveBeenCalledTimes(1);
    await protect(key, { policy: {} }, install);
    expect(install).toHaveBeenCalledTimes(2);
  });

  it('does not ignore options that come too late', async () => {
    const { install, key, protect } = setup();
    await protect(key, undefined, install);
    await expect(protect(key, {}, install)).rejects.toThrow(/this thing is protected already/);
  });

  it('tries again after a failure', async () => {
    const { install, key, protect } = setup();
    install.mockRejectedValueOnce(new Error('no'));
    await expect(protect(key, undefined, install)).rejects.toThrow('no');
    await expect(protect(key, {}, install)).resolves.toBeDefined();
  });
});
