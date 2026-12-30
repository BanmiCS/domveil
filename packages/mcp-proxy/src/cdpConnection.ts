// A minimal DevTools protocol client on one WebSocket, with flattened sessions.
import { WebSocket } from 'ws';

/** Screenshots and traces are single messages. */
export const MAX_MESSAGE_BYTES = 512 * 1024 * 1024;
const CONNECT_TIMEOUT_MS = 5000;

export type Params = Readonly<Record<string, unknown>>;

export interface CdpEvent {
  readonly method: string;
  readonly params: Params;
  readonly sessionId?: string;
}

export interface CdpConnection {
  /** Commands reach the browser in the order of these calls. */
  send<T = Params>(method: string, params?: Params, sessionId?: string): Promise<T>;
  close(): void;
  /** Settles when the connection is gone, for whatever reason. */
  readonly closed: Promise<void>;
}

interface Pending {
  readonly method: string;
  readonly resolve: (result: never) => void;
  readonly reject: (error: Error) => void;
}

export function openSocket(url: string): Promise<WebSocket> {
  const socket = new WebSocket(url, { perMessageDeflate: false, maxPayload: MAX_MESSAGE_BYTES, handshakeTimeout: CONNECT_TIMEOUT_MS });
  return new Promise((resolve, reject) => {
    socket.once('open', () => {
      socket.off('error', reject);
      // "close" always follows, and that is what everyone here waits for.
      socket.on('error', () => {});
      resolve(socket);
    });
    socket.once('error', reject);
  });
}

export async function connectCdp(url: string, onEvent: (event: CdpEvent) => void): Promise<CdpConnection> {
  const socket = await openSocket(url);
  const pending = new Map<number, Pending>();
  let lastId = 0;

  socket.on('message', (data) => {
    const message = JSON.parse(String(data)) as { id?: number; result?: never; error?: { message: string } } & CdpEvent;
    if (message.id === undefined) return onEvent(message);
    const call = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) call?.reject(new Error(`${call.method}: ${message.error.message}`));
    else call?.resolve(message.result as never);
  });
  const closed = new Promise<void>((resolve) => {
    socket.once('close', () => {
      for (const { method, reject } of pending.values()) reject(new Error(`${method}: the browser closed the connection`));
      pending.clear();
      resolve();
    });
  });

  return {
    send(method, params = {}, sessionId) {
      return new Promise((resolve, reject) => {
        if (socket.readyState !== WebSocket.OPEN) return reject(new Error(`${method}: the browser closed the connection`));
        const id = (lastId += 1);
        pending.set(id, { method, resolve, reject });
        socket.send(JSON.stringify({ id, method, params, ...(sessionId === undefined ? {} : { sessionId }) }));
      });
    },
    close: () => socket.close(),
    closed,
  };
}
