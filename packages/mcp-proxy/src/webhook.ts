import { closeSync, fstatSync, openSync, readSync, statSync } from 'node:fs';
import { redactSecrets, SEVERITIES, type WebhookPolicy } from '@domveil/core';
import type { AuditEntry } from './audit.js';

export interface DeliveryStats {
  readonly sent: number;
  readonly failed: number;
  /** Never tried, because the collector could not keep up. */
  readonly dropped: number;
}

/** Somewhere audit entries are sent. */
export interface LogSink {
  /** Returns at once and never throws. */
  push(entry: AuditEntry): void;
  /** Gives pending deliveries a last chance. */
  close(deadlineMs: number): Promise<DeliveryStats>;
}

const TIMEOUT_MS = 2000;
const MAX_QUEUED = 256;
const MAX_IN_FLIGHT = 4;

const URLS = /\b(https?|wss?):\/\/([^\s/?#"'<>\\]*)([^\s"'<>]*)/gi;
const TOKENS: readonly RegExp[] = [
  // key=value pairs left over from a query string, JWTs, long opaque runs (but not long snake_case names), email addresses and canaries
  /\b[\w-]*(?:token|secret|password|passwd|api[_-]?key|auth|session|sid|code|signature)=[^\s&"']+/gi,
  /\beyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?/g,
  /(?=[a-z+/_-]*[A-Z0-9])[A-Za-z0-9+/_-]{32,}={0,2}/g,
  /[^\s@/"']+@[^\s@/"']+\.[a-z]{2,}/gi,
  /[\w-]*canary[\w-]*/gi,
];
const REDACTED = '[redacted]';
/** Written by domveil itself. The session id and the hashes look like tokens, but group and link the entries. */
const OWN_FIELDS = new Set(['ts', 'session', 'event', 'severity', 'seq', 'prevHash', 'hash']);

function redact(text: string): string {
  const cut = redactSecrets(text).replace(URLS, (_match, scheme: string, authority: string, rest: string) => {
    const host = authority.slice(authority.lastIndexOf('@') + 1);
    return `${scheme}://${host}${rest === '' || rest === '/' ? rest : `/${REDACTED}`}`;
  });
  return TOKENS.reduce((result, pattern) => result.replace(pattern, REDACTED), cut);
}

/** The audit log holds no URLs or page text to begin with. This keeps that true for whatever leaves the machine. */
export function redactEntry(entry: AuditEntry): Record<string, unknown> {
  const clean = (value: unknown): unknown => {
    if (typeof value === 'string') return redact(value);
    if (Array.isArray(value)) return value.map(clean);
    if (typeof value !== 'object' || value === null) return value;
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [redact(key), clean(child)]));
  };
  return Object.fromEntries(Object.entries(entry).map(([key, value]) => [key, OWN_FIELDS.has(key) ? value : clean(value)]));
}

export function createWebhook({ url, headers = {}, minSeverity = 'warn' }: WebhookPolicy, send: typeof fetch = fetch): LogSink {
  const threshold = SEVERITIES.indexOf(minSeverity);
  const queue: string[] = [];
  const abort = new AbortController();
  const active = new Set<Promise<void>>();
  let sent = 0;
  let failed = 0;
  let dropped = 0;

  async function deliver(body: string): Promise<void> {
    try {
      const response = await send(url, {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body,
        // A redirect would carry the headers to another host.
        redirect: 'error',
        signal: AbortSignal.any([abort.signal, AbortSignal.timeout(TIMEOUT_MS)]),
      });
      await response.body?.cancel();
      if (response.ok) sent += 1;
      else failed += 1;
    } catch {
      // Counted, and reported in the local log when the session ends.
      failed += 1;
    }
  }

  function pump(): void {
    while (active.size < MAX_IN_FLIGHT && queue.length > 0) {
      const delivery = deliver(queue.shift()!).finally(() => {
        active.delete(delivery);
        pump();
      });
      active.add(delivery);
    }
  }

  return {
    push(entry) {
      if (SEVERITIES.indexOf(entry.severity) < threshold) return;
      if (queue.length >= MAX_QUEUED) {
        dropped += 1;
        return;
      }
      queue.push(JSON.stringify({ source: 'domveil', ...redactEntry(entry) }));
      pump();
    },
    async close(deadlineMs) {
      const timer = setTimeout(() => {
        dropped += queue.splice(0).length;
        abort.abort();
      }, deadlineMs);
      while (active.size > 0) await Promise.all(active);
      clearTimeout(timer);
      return { sent, failed, dropped };
    },
  };
}

const POLL_MS = 200;
const CHUNK_BYTES = 1024 * 1024;

export interface LogFollower {
  /** Reads what is left and stops. */
  stop(): void;
}

/**
 * Hands over what this session appends to the audit log from now on. Two processes write to it, the proxy and the
 * browser server, and only the proxy should know where else entries go. Read errors never reach the caller.
 */
export function followLog(path: string, session: string, onEntry: (entry: AuditEntry) => void): LogFollower {
  if (!statSync(path).isFile()) throw new Error(`sending audit events elsewhere needs an audit log that is a regular file, not ${path}`);
  let offset = statSync(path).size;
  let partial = Buffer.alloc(0);

  function read(): void {
    let file: number | undefined;
    try {
      file = openSync(path, 'r');
      const { size } = fstatSync(file);
      if (size < offset) {
        // Rotated or emptied.
        offset = 0;
        partial = Buffer.alloc(0);
      }
      while (offset < size) {
        const chunk = Buffer.alloc(Math.min(CHUNK_BYTES, size - offset));
        const count = readSync(file, chunk, 0, chunk.length, offset);
        if (count === 0) break;
        offset += count;
        const data = Buffer.concat([partial, chunk.subarray(0, count)]);
        const end = data.lastIndexOf(0x0a) + 1;
        partial = data.subarray(end);
        for (const line of data.subarray(0, end).toString('utf8').split('\n')) if (line.includes(session)) take(line);
      }
    } catch {
      // The log is gone or unreadable for now; writing to it fails loudly elsewhere.
    } finally {
      if (file !== undefined) closeSync(file);
    }
  }

  function take(line: string): void {
    let entry: AuditEntry;
    try {
      entry = JSON.parse(line) as AuditEntry;
    } catch {
      return;
    }
    if (entry.session === session) onEntry(entry);
  }

  const timer = setInterval(read, POLL_MS);
  timer.unref();
  return {
    stop() {
      clearInterval(timer);
      read();
    },
  };
}
