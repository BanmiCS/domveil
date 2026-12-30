// An HTTP server that only programs on this machine may talk to.
import type { IncomingMessage, Server } from 'node:http';
import { isIP, type AddressInfo } from 'node:net';
import type { Address } from './flags.js';

/** Why a request may not pass, or null. A web page must not be able to talk to the port, whatever name it finds for it. */
export function refusal({ headers }: IncomingMessage): string | null {
  if (headers.origin !== undefined) return 'requests from web pages are not allowed';
  const host = (headers.host ?? '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  return host === 'localhost' || isIP(host) !== 0 ? null : 'the Host header must be an IP address or localhost';
}

/** Resolves to the address with the port that was really taken. */
export async function listen(server: Server, { host, port }: Address): Promise<string> {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  }).catch((error: NodeJS.ErrnoException) => {
    throw error.code === 'EADDRINUSE' ? new Error(`${host}:${port} is already in use; pick another --listen address`) : error;
  });
  return `${host.includes(':') ? `[${host}]` : host}:${(server.address() as AddressInfo).port}`;
}
