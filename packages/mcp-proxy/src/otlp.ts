// Sends audit events as OpenTelemetry logs: OTLP over HTTP with JSON. The format is small enough to need no SDK.
import type { Severity } from '@domveil/core';
import type { AuditEntry } from './audit.js';
import { VERSION } from './version.js';
import { redactEntry, type LogSink } from './webhook.js';

export interface OtlpOptions {
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
}

const TIMEOUT_MS = 2000;
const BATCH_ENTRIES = 64;
const BATCH_WAIT_MS = 1000;
const MAX_QUEUED = 2048;
const MAX_ATTEMPTS = 3;
const RETRY_WAIT_MS = 250;
/** The specification allows no others to be tried again. */
const RETRYABLE = new Set([429, 502, 503, 504]);

/** SeverityNumber of the OpenTelemetry log data model. */
const SEVERITY_NUMBER: Readonly<Record<Severity, number>> = { info: 9, warn: 13, block: 17 };

type AnyValue =
  | { readonly stringValue: string }
  | { readonly boolValue: boolean }
  /** 64-bit integers are strings in this encoding. */
  | { readonly intValue: string }
  | { readonly doubleValue: number }
  | { readonly arrayValue: { readonly values: readonly AnyValue[] } }
  | { readonly kvlistValue: { readonly values: readonly KeyValue[] } };

interface KeyValue {
  readonly key: string;
  readonly value: AnyValue;
}

function anyValue(value: unknown): AnyValue {
  if (typeof value === 'boolean') return { boolValue: value };
  if (typeof value === 'number') return Number.isSafeInteger(value) ? { intValue: String(value) } : { doubleValue: value };
  if (Array.isArray(value)) return { arrayValue: { values: value.map(anyValue) } };
  if (typeof value === 'object' && value !== null) return { kvlistValue: { values: keyValues(value) } };
  return { stringValue: String(value) };
}

const keyValues = (fields: object): KeyValue[] =>
  Object.entries(fields)
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([key, value]) => ({ key, value: anyValue(value) }));

const nanoseconds = (ms: number): string => `${BigInt(ms) * 1_000_000n}`;

function logRecord(entry: AuditEntry, now: number): object {
  const { ts, session, event, severity, owasp, ...fields } = redactEntry(entry) as unknown as AuditEntry;
  const own = Object.fromEntries(Object.entries(fields).map(([key, value]) => [`domveil.${key}`, value]));
  return {
    timeUnixNano: nanoseconds(Date.parse(ts)),
    observedTimeUnixNano: nanoseconds(now),
    severityNumber: SEVERITY_NUMBER[severity],
    severityText: severity,
    eventName: `domveil.${event}`,
    body: { stringValue: event },
    // Collectors older than "eventName" find it here.
    attributes: keyValues({ 'event.name': `domveil.${event}`, 'session.id': session, 'owasp.codes': owasp, ...own }),
  };
}

/** The body of one export request. */
export const otlpPayload = (entries: readonly AuditEntry[], now = Date.now()): object => ({
  resourceLogs: [
    {
      resource: { attributes: keyValues({ 'service.name': 'domveil', 'service.version': VERSION }) },
      scopeLogs: [{ scope: { name: 'domveil.audit', version: VERSION }, logRecords: entries.map((entry) => logRecord(entry, now)) }],
    },
  ],
});

/** How many entries the collector took and then threw away. */
async function rejectedBy(response: Response): Promise<number> {
  try {
    const { partialSuccess } = (await response.json()) as { readonly partialSuccess?: { readonly rejectedLogRecords?: string | number } };
    return Number(partialSuccess?.rejectedLogRecords ?? 0) || 0;
  } catch {
    // Many collectors answer with nothing at all.
    return 0;
  }
}

const pause = (ms: number, signal: AbortSignal): Promise<void> =>
  new Promise((resolve) => {
    const done = (): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener('abort', done);
    if (signal.aborted) done();
  });

export function createOtlpExporter({ url, headers = {} }: OtlpOptions, send: typeof fetch = fetch): LogSink {
  const queue: AuditEntry[] = [];
  const abort = new AbortController();
  let active: Promise<void> | undefined;
  let timer: NodeJS.Timeout | undefined;
  let sent = 0;
  let failed = 0;
  let dropped = 0;

  async function deliver(batch: readonly AuditEntry[]): Promise<void> {
    const body = JSON.stringify(otlpPayload(batch));
    for (let attempt = 1; !abort.signal.aborted; attempt += 1) {
      let isWorthRetrying = true;
      try {
        const response = await send(url, {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/json' },
          body,
          // A redirect would carry the headers to another host.
          redirect: 'error',
          signal: AbortSignal.any([abort.signal, AbortSignal.timeout(TIMEOUT_MS)]),
        });
        if (response.ok) {
          const rejected = Math.min(batch.length, await rejectedBy(response));
          sent += batch.length - rejected;
          failed += rejected;
          return;
        }
        await response.body?.cancel();
        isWorthRetrying = RETRYABLE.has(response.status);
      } catch {
        // No connection, or no answer in time. Counted below, and reported in the local log when the session ends.
      }
      if (!isWorthRetrying || attempt === MAX_ATTEMPTS) break;
      await pause(RETRY_WAIT_MS * 2 ** (attempt - 1), abort.signal);
    }
    failed += batch.length;
  }

  function flush(): void {
    clearTimeout(timer);
    timer = undefined;
    // One at a time, so that a slow collector gets larger batches rather than more connections.
    if (active || queue.length === 0) return;
    active = deliver(queue.splice(0, BATCH_ENTRIES)).finally(() => {
      active = undefined;
      flush();
    });
  }

  return {
    push(entry) {
      if (queue.length >= MAX_QUEUED) {
        dropped += 1;
        return;
      }
      queue.push(entry);
      if (queue.length >= BATCH_ENTRIES) flush();
      else timer ??= setTimeout(flush, BATCH_WAIT_MS).unref();
    },
    async close(deadlineMs) {
      const deadline = setTimeout(() => {
        dropped += queue.splice(0).length;
        abort.abort();
      }, deadlineMs);
      flush();
      while (active) await active;
      clearTimeout(deadline);
      return { sent, failed, dropped };
    },
  };
}
