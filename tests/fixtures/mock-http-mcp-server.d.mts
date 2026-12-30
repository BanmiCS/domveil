import type { IncomingHttpHeaders } from 'node:http';

export interface MockServer {
  readonly url: string;
  readonly received: { readonly http: string; readonly headers: IncomingHttpHeaders; readonly message?: { readonly method?: string; readonly params?: { readonly name?: string } } }[];
  ran(): string[];
  close(): Promise<void>;
}
export const TOKEN: string;
export function startMockServer(mode: 'json' | 'sse' | 'legacy'): Promise<MockServer>;
