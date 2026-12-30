// What a session of any kind opens: the audit log, and whoever else gets its entries.
import { openAuditLog, type Audit } from './audit.js';
import { createOtlpExporter } from './otlp.js';
import type { Settings } from './options.js';
import { createWebhook, followLog, type LogSink } from './webhook.js';

export interface Session {
  readonly id: string;
  readonly audit: Audit;
  /** Gives the webhook and the collector a last chance to deliver. */
  end(deadlineMs: number): Promise<void>;
}

export function openSession({ auditLog, taint, policy }: Settings, id: string): Session {
  const audit = openAuditLog(auditLog, id, policy.canaries, taint);
  const { webhook, otlpEndpoint: url, otlpHeaders: headers } = policy;
  const sinks: { readonly failure: string; readonly sink: LogSink }[] = [
    ...(webhook ? [{ failure: 'webhook-failed', sink: createWebhook(webhook) }] : []),
    ...(url === undefined ? [] : [{ failure: 'otlp-failed', sink: createOtlpExporter({ url, ...(headers ? { headers } : {}) }) }]),
  ];
  const follower =
    sinks.length > 0
      ? followLog(auditLog, id, (entry) => {
          for (const { sink } of sinks) sink.push(entry);
        })
      : undefined;
  return {
    id,
    audit,
    async end(deadlineMs) {
      follower?.stop();
      await Promise.all(
        sinks.map(async ({ failure, sink }) => {
          const { sent, failed, dropped } = await sink.close(deadlineMs);
          if (failed + dropped > 0) audit(failure, { sent, failed, dropped });
        }),
      );
    },
  };
}
