// Reads a log that others append to.
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';

const POLL_MS = 200;
const CHUNK_BYTES = 1024 * 1024;
const NEWLINE = 0x0a;

export interface Follower {
  /** Reads what is left and stops. */
  stop(): void;
}

/** Where to go on reading. */
export interface Position {
  readonly offset: number;
  /** Tells a file from the one that replaces it. Unset if there was none yet. */
  readonly inode?: number;
}

/**
 * Hands over every line that is complete, from `start` on. Starts again with a file that was emptied or replaced. A file
 * that is missing or unreadable for now is tried again; writing to it fails loudly elsewhere. Only keeps the program
 * running with `keepAlive`.
 */
export function followLines(path: string, start: Position, onLine: (line: string) => void, keepAlive = false): Follower {
  let { offset, inode } = start;
  let partial = Buffer.alloc(0);

  function read(): void {
    let file: number;
    try {
      file = openSync(path, 'r');
    } catch {
      return;
    }
    const lines: string[] = [];
    try {
      const { size, ino } = fstatSync(file);
      if (size < offset || (inode !== undefined && ino !== inode)) {
        offset = 0;
        partial = Buffer.alloc(0);
      }
      inode = ino;
      while (offset < size) {
        const chunk = Buffer.alloc(Math.min(CHUNK_BYTES, size - offset));
        const count = readSync(file, chunk, 0, chunk.length, offset);
        if (count === 0) break;
        offset += count;
        const data = Buffer.concat([partial, chunk.subarray(0, count)]);
        const end = data.lastIndexOf(NEWLINE) + 1;
        partial = data.subarray(end);
        if (end > 0) for (const line of data.subarray(0, end - 1).toString('utf8').split('\n')) lines.push(line);
      }
    } catch {
      // Read again next time, from the same place.
    } finally {
      closeSync(file);
    }
    lines.forEach(onLine);
  }

  const timer = setInterval(read, POLL_MS);
  if (!keepAlive) timer.unref();
  return {
    stop() {
      clearInterval(timer);
      read();
    },
  };
}

/**
 * The last complete lines that `accept` takes, oldest first, and where they end. Reads backwards, because logs get long.
 * Throws if the file cannot be read.
 */
export function lastLines<T>(path: string, count: number, accept: (line: string) => T | null, chunkBytes = 64 * 1024): { readonly found: readonly T[]; readonly end: Position } {
  const file = openSync(path, 'r');
  try {
    const { size, ino } = fstatSync(file);
    const found: T[] = [];
    let end: number | undefined;
    let position = size;
    // Bytes that belong to a line whose start has not been read yet.
    let pieces: Buffer[] = [];
    const take = (line: Buffer): void => {
      const value = line.length > 0 && found.length < count ? accept(line.toString('utf8')) : null;
      if (value !== null) found.unshift(value);
    };
    while (position > 0 && found.length < count) {
      const chunk = Buffer.alloc(Math.min(chunkBytes, position));
      position -= chunk.length;
      const read = readSync(file, chunk, 0, chunk.length, position);
      if (read < chunk.length) throw new Error(`${path} changed while it was read`);
      let stop = chunk.length;
      for (let at = chunk.lastIndexOf(NEWLINE); at !== -1; at = at === 0 ? -1 : chunk.lastIndexOf(NEWLINE, at - 1)) {
        // What follows the last newline is still being written.
        if (end === undefined) end = position + at + 1;
        else take(Buffer.concat([chunk.subarray(at + 1, stop), ...pieces]));
        pieces = [];
        stop = at;
      }
      if (end !== undefined) pieces = [chunk.subarray(0, stop), ...pieces];
    }
    if (position === 0 && end !== undefined) take(Buffer.concat(pieces));
    return { found, end: { offset: end ?? 0, inode: ino } };
  } finally {
    closeSync(file);
  }
}
