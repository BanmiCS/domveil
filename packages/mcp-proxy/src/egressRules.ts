// Where a program may connect to, judged for `domveil egress` from the policy and the taint as they are at that moment.
import { compileOrigins, createSecretScanner, isLoopback, originOf, type SecretKind } from '@domveil/core';
import type { Settings } from './options.js';
import { readTaint } from './taintFile.js';

export type EgressReason = 'tainted-session' | 'blocked-origin' | 'secret-leak' | 'too-large' | 'unreadable-body' | 'not-checked';

export type EgressVerdict =
  | { readonly action: 'allow'; readonly why: 'clean-session' | 'this-machine' | 'trusted'; readonly destination: string }
  | { readonly action: 'block'; readonly reason: EgressReason; readonly destination: string; readonly secrets?: readonly SecretKind[] };

/** `texts` is all of the request that can be read. Inside TLS that is nothing but the host. */
export function judgeEgress({ policy, ownOrigins, taint }: Settings, url: string, texts: readonly string[] = []): EgressVerdict {
  const destination = originOf(url)!;
  if (compileOrigins(policy.blockedOrigins)(destination)) return { action: 'block', reason: 'blocked-origin', destination };
  if (isLoopback(url)) return { action: 'allow', why: 'this-machine', destination };
  if (compileOrigins(ownOrigins)(destination)) return { action: 'allow', why: 'trusted', destination };
  const isTainted = !['clean', 'expired'].includes(readTaint(taint.path).status);
  const { allowedSecrets, canaries, extraSecrets } = policy;
  // A program that sends its own session token to its own API is no leak, unless somebody may have told it to.
  const scanner = createSecretScanner({ canaries, extraSecrets, allowedSecrets: isTainted ? allowedSecrets : [...allowedSecrets, 'jwt', 'bearer-token'] });
  const secrets = [...new Set([url, ...texts].flatMap((text) => scanner.scan(text, { destination: url })))];
  if (secrets.length > 0) return { action: 'block', reason: 'secret-leak', destination, secrets };
  return isTainted ? { action: 'block', reason: 'tainted-session', destination } : { action: 'allow', why: 'clean-session', destination };
}
