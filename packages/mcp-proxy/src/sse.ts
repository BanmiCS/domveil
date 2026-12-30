// Server-sent events, as the HTML standard defines them.
import { StringDecoder } from 'node:string_decoder';

export interface SseEvent {
  /** "message" unless the server named it, and `COMMENT` for a comment by itself, which keeps connections open. */
  readonly event: string;
  readonly data: string;
  readonly id?: string;
  readonly retry?: string;
}

export const COMMENT = ':';

/** Returns a function that takes the stream piece by piece. It throws when one event gets longer than `limit`. */
export function createSseParser(onEvent: (event: SseEvent) => void, limit: number): (chunk: Buffer) => void {
  const decoder = new StringDecoder('utf8');
  let unfinished: string[] = [];
  let afterReturn = false;
  let size = 0;
  let started = false;
  let data: string[] = [];
  let commented = false;
  let fields: { event?: string; id?: string; retry?: string } = {};

  const readLine = (line: string): void => {
    if (line === '') {
      if (data.length > 0 || Object.keys(fields).length > 0) onEvent({ ...fields, event: fields.event || 'message', data: data.join('\n') });
      else if (commented) onEvent({ event: COMMENT, data: '' });
      data = [];
      fields = {};
      commented = false;
      size = 0;
      return;
    }
    commented ||= line.startsWith(':');
    const [, name = '', value = ''] = /^([^:]*)(?::[ ]?(.*))?$/s.exec(line)!;
    if (name === 'data') data.push(value);
    else if (name === 'event') fields.event = value;
    else if (name === 'id' && !value.includes('\0')) fields.id = value;
    else if (name === 'retry' && /^\d+$/.test(value)) fields.retry = value;
  };

  return (chunk) => {
    let text = decoder.write(chunk);
    if (text === '') return;
    if (!started) text = text.replace(/^\uFEFF/, '');
    started = true;
    size += text.length;
    if (size > limit) throw new Error(`the server sent an event of more than ${limit} characters`);
    // "\r" ends a line by itself, so the "\n" of a pair that was torn apart ends nothing.
    if (afterReturn && text.startsWith('\n')) text = text.slice(1);
    afterReturn = text.endsWith('\r');
    const [head = '', ...lines] = text.split(/\r\n|\n|\r/);
    unfinished.push(head);
    for (const next of lines) {
      readLine(unfinished.join(''));
      unfinished = [next];
    }
  };
}

export const formatSse = ({ event, data, id, retry }: SseEvent): string =>
  [
    ...(event === 'message' ? [] : [`event: ${event}`]),
    ...(id === undefined ? [] : [`id: ${id}`]),
    ...(retry === undefined ? [] : [`retry: ${retry}`]),
    ...data.split('\n').map((line) => `data: ${line}`),
    '\n',
  ].join('\n');
