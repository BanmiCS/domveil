import { describe, expect, it } from 'vitest';
import { COMMENT, createSseParser, formatSse, type SseEvent } from '../src/sse.js';

function parse(chunks: readonly (string | Buffer)[], limit = 1000): SseEvent[] {
  const events: SseEvent[] = [];
  const feed = createSseParser((event) => events.push(event), limit);
  for (const chunk of chunks) feed(Buffer.from(chunk as string));
  return events;
}

const STREAM = '\uFEFF: hello\r\nevent: note\r\nid: 7\r\nretry: 10\r\ndata: one\r\ndata:two\r\ndata\r\n\r\ndata: {"a":"\u2028é"}\n\nid: 8\rdata:\r\rdata: never finished';
const EVENTS = [
  { event: 'note', id: '7', retry: '10', data: 'one\ntwo\n' },
  { event: 'message', data: '{"a":"\u2028é"}' },
  { event: 'message', id: '8', data: '' },
];

describe('createSseParser', () => {
  it('knows every line ending, comments, and fields without a value', () => {
    expect(parse([STREAM])).toEqual(EVENTS);
  });

  it('does not care where the stream is torn apart', () => {
    const bytes = Buffer.from(STREAM);
    expect(parse(Array.from(bytes, (byte) => Buffer.from([byte])))).toEqual(EVENTS);
    for (let cut = 1; cut < bytes.length; cut += 1) expect(parse([bytes.subarray(0, cut), bytes.subarray(cut)]), String(cut)).toEqual(EVENTS);
  });

  it('passes on comments that stand alone, which keep a connection open', () => {
    expect(parse([': ping\n\n\n', ': ping\ndata: x\n\n'])).toEqual([{ event: COMMENT, data: '' }, { event: 'message', data: 'x' }]);
  });

  it('gives up on an event that never ends, but not on a long stream', () => {
    expect(() => parse(['data: ', 'x'.repeat(2000)])).toThrow('more than 1000 characters');
    expect(parse(Array.from({ length: 100 }, () => `data: ${'x'.repeat(100)}\n\n`))).toHaveLength(100);
  });
});

it('formatSse is read back as it was', () => {
  for (const event of EVENTS) expect(parse([formatSse(event)])).toEqual([event]);
});
