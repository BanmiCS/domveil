import type { Readable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

/** Splits on "\n" only, and returns a function that hands over an unfinished last line. Blank lines and the space around others are dropped unless `raw`. node:readline also splits on U+2028, which is legal inside a JSON string. */
export function onLine(stream: Readable, handle: (line: string) => void, { raw = false }: { readonly raw?: boolean } = {}): () => void {
  const decoder = new StringDecoder('utf8');
  let partial: string[] = [];
  const flush = (last = true): void => {
    const text = partial.join('');
    const line = raw ? text : text.trim();
    partial = [];
    if (line !== '' || (raw && !last)) handle(line);
  };
  stream.on('data', (chunk: Buffer) => {
    const [head = '', ...lines] = decoder.write(chunk).split('\n');
    partial.push(head);
    for (const next of lines) {
      flush(false);
      partial.push(next);
    }
  });
  return flush;
}
