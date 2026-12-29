import type { Readable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

/** Splits on "\n" only, and returns a function that hands over an unfinished last line. node:readline also splits on U+2028, which is legal inside a JSON string. */
export function onLine(stream: Readable, handle: (line: string) => void): () => void {
  const decoder = new StringDecoder('utf8');
  let partial: string[] = [];
  const flush = (): void => {
    const line = partial.join('').trim();
    partial = [];
    if (line !== '') handle(line);
  };
  stream.on('data', (chunk: Buffer) => {
    const [head = '', ...lines] = decoder.write(chunk).split('\n');
    partial.push(head);
    for (const next of lines) {
      flush();
      partial.push(next);
    }
  });
  return flush;
}
