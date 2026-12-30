import { mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { openAuditLog, type AuditEntry } from '../src/audit.js';
import { createOtlpExporter, otlpPayload } from '../src/otlp.js';
import { createTaintRecorder, formatTaint, parseTaintArgs, readTaint, runTaint, taintPath } from '../src/taintFile.js';

const STRIPPED = { counts: { transparent: 1 }, instructions: 1, origin: 'https://a.test' };
const MINUTE = 60_000;

let path: string;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.parse('2026-12-30T10:00:00.000Z') });
  path = join(mkdtempSync(join(tmpdir(), 'domveil-taint-')), 'state', 'taint-state.json');
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('the taint record', () => {
  it('is written by the audit log, for the user only, with nothing half finished next to it', () => {
    const audit = openAuditLog(join(dirname(path), 'audit.jsonl'), 'one', [], { path, ttlMs: 15 * MINUTE });
    audit('start');
    audit('dom-stripped', { counts: { comment: 1 }, instructions: 0 });
    expect(readTaint(path)).toEqual({ status: 'clean' });
    audit('dom-stripped', STRIPPED);
    expect(readTaint(path)).toEqual({
      status: 'tainted',
      record: { sessionId: 'one', taintedAt: '2026-12-30T10:00:00.000Z', expiresAt: '2026-12-30T10:15:00.000Z', origins: ['https://a.test'], reasons: ['hidden-content'], owaspCodes: ['ASI01'] },
    });
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(readdirSync(dirname(path)).sort()).toEqual(['audit.jsonl', 'audit.jsonl.head', 'taint-state.json']);
  });

  it('lasts as long as the session goes on, but not because of others', () => {
    const [one, two] = ['one', 'two'].map((session) => createTaintRecorder({ path, ttlMs: 15 * MINUTE }, session)) as [ReturnType<typeof createTaintRecorder>, ReturnType<typeof createTaintRecorder>];
    one('dom-stripped', STRIPPED);
    vi.advanceTimersByTime(10 * MINUTE);
    vi.setSystemTime(Date.now());
    two('call', {});
    expect(JSON.parse(readFileSync(path, 'utf8'))).toMatchObject({ expiresAt: '2026-12-30T10:15:00.000Z' });
    one('call', {});
    expect(JSON.parse(readFileSync(path, 'utf8'))).toMatchObject({ taintedAt: '2026-12-30T10:00:00.000Z', expiresAt: '2026-12-30T10:25:00.000Z' });
    vi.setSystemTime(Date.parse('2026-12-30T10:26:00.000Z'));
    expect(readTaint(path)).toMatchObject({ status: 'expired' });
    one('call', {});
    expect(readTaint(path), 'an old taint does not come back').toMatchObject({ status: 'expired' });
  });

  it('counts as tainted when it cannot be read, and is replaced by the next finding', () => {
    mkdirSync(dirname(path), { recursive: true });
    for (const broken of ['', '{', '{}', '[]']) {
      writeFileSync(path, broken);
      expect(readTaint(path)).toEqual({ status: 'unreadable' });
    }
    createTaintRecorder({ path, ttlMs: MINUTE }, 'one')('dom-stripped', STRIPPED);
    expect(readTaint(path)).toMatchObject({ status: 'tainted' });
  });

  it('is found by option, then environment, then default', () => {
    expect(taintPath('a.json', { DOMVEIL_TAINT_FILE: '/b.json' }, '/work')).toBe('/work/a.json');
    expect(taintPath(undefined, { DOMVEIL_TAINT_FILE: '/b.json' }, '/work')).toBe('/b.json');
    expect(taintPath(undefined, {}, '/work')).toBe(join(homedir(), '.domveil', 'taint-state.json'));
  });
});

describe('domveil taint', () => {
  it('shows and clears it', () => {
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: string) => void lines.push(line));
    const run = (...args: string[]): string => {
      lines.length = 0;
      runTaint(parseTaintArgs([...args, '--taint-file', path], {}));
      return lines.join('\n');
    };
    expect(run('status')).toContain('Clean');
    expect(run('clear')).toBe('nothing to clear');
    createTaintRecorder({ path, ttlMs: 15 * MINUTE }, 'one')('dom-stripped', { ...STRIPPED, origin: 'https://a.test\u001B[2J' });
    expect(run('status')).toMatch(/TAINTED {7}just now, for another 15 min/);
    expect(run('status')).not.toContain('\u001B');
    expect(JSON.parse(run('status', '--json'))).toMatchObject({ path, status: 'tainted' });
    expect(run('clear')).toContain('cleared');
    expect(readTaint(path)).toEqual({ status: 'clean' });
    expect(formatTaint(path, { status: 'unreadable' })).toContain('counts as tainted');
  });

  it('checks its options', () => {
    expect(() => parseTaintArgs([])).toThrow('say what to do');
    expect(() => parseTaintArgs(['wipe'])).toThrow('say what to do');
    expect(() => parseTaintArgs(['status', '--nope'])).toThrow('unknown option');
  });
});

describe('the OpenTelemetry exporter', () => {
  const entry = (fields: object = {}): AuditEntry => ({ ts: '2026-12-30T10:00:00.123Z', session: 's-1', event: 'egress-blocked', severity: 'block', owasp: ['ASI02'], ...fields });
  type Reply = ConstructorParameters<typeof Response> | Error;
  const exporter = (...replies: Reply[]) => {
    const bodies: { resourceLogs: { scopeLogs: { logRecords: unknown[] }[] }[] }[] = [];
    const send = vi.fn((_url: unknown, init?: RequestInit) => {
      bodies.push(JSON.parse(init!.body as string));
      const reply = replies.length > 1 ? replies.shift()! : replies[0]!;
      return reply instanceof Error ? Promise.reject(reply) : Promise.resolve(new Response(...reply));
    });
    return { bodies, send, sink: createOtlpExporter({ url: 'http://127.0.0.1:4318/v1/logs' }, send as unknown as typeof fetch) };
  };

  it('encodes values as the protocol asks', () => {
    const payload = otlpPayload([entry({ count: 3, ratio: 0.5, enforced: false, nothing: null, counts: { comment: 2 } })], 1) as { resourceLogs: { scopeLogs: { logRecords: { attributes: unknown[] }[] }[] }[] };
    const record = payload.resourceLogs[0]!.scopeLogs[0]!.logRecords[0]!;
    expect(record).toEqual({
      timeUnixNano: '1798624800123000000',
      observedTimeUnixNano: '1000000',
      severityNumber: 17,
      severityText: 'block',
      eventName: 'domveil.egress-blocked',
      body: { stringValue: 'egress-blocked' },
      attributes: [
        { key: 'event.name', value: { stringValue: 'domveil.egress-blocked' } },
        { key: 'session.id', value: { stringValue: 's-1' } },
        { key: 'owasp.codes', value: { arrayValue: { values: [{ stringValue: 'ASI02' }] } } },
        { key: 'domveil.count', value: { intValue: '3' } },
        { key: 'domveil.ratio', value: { doubleValue: 0.5 } },
        { key: 'domveil.enforced', value: { boolValue: false } },
        { key: 'domveil.counts', value: { kvlistValue: { values: [{ key: 'comment', value: { intValue: '2' } }] } } },
      ],
    });
  });

  it('sends in batches', async () => {
    const { bodies, sink } = exporter([null, { status: 200 }]);
    for (let index = 0; index < 150; index += 1) sink.push(entry());
    expect(await sink.close(1000)).toEqual({ sent: 150, failed: 0, dropped: 0 });
    expect(bodies.map(({ resourceLogs }) => resourceLogs[0]!.scopeLogs[0]!.logRecords.length)).toEqual([64, 64, 22]);
  });

  it('tries again when the collector is busy, but not when it refuses', async () => {
    const busy = exporter([null, { status: 503 }], [null, { status: 200 }]);
    busy.sink.push(entry());
    expect(await busy.sink.close(2000)).toEqual({ sent: 1, failed: 0, dropped: 0 });
    expect(busy.send).toHaveBeenCalledTimes(2);
    const refused = exporter([null, { status: 400 }]);
    refused.sink.push(entry());
    expect(await refused.sink.close(2000)).toEqual({ sent: 0, failed: 1, dropped: 0 });
    expect(refused.send).toHaveBeenCalledTimes(1);
  });

  it('counts records that the collector threw away', async () => {
    const { sink } = exporter([JSON.stringify({ partialSuccess: { rejectedLogRecords: '1', errorMessage: 'too old' } }), { status: 200 }]);
    sink.push(entry());
    sink.push(entry());
    expect(await sink.close(1000)).toEqual({ sent: 1, failed: 1, dropped: 0 });
  });

  it('gives up at the deadline', async () => {
    const { sink } = exporter(new Error('no connection'));
    for (let index = 0; index < 70; index += 1) sink.push(entry());
    const started = performance.now();
    const { sent, failed, dropped } = await sink.close(50);
    expect(performance.now() - started).toBeLessThan(500);
    expect([sent, failed + dropped]).toEqual([0, 70]);
  });
});
