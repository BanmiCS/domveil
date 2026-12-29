type Json = Record<string, unknown>;

export interface LimitedOutput {
  readonly result: Json;
  /** UTF-8 bytes of text before the limit was applied. */
  readonly bytes: number;
}

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);
const byteLength = (value: unknown): number => Buffer.byteLength(JSON.stringify(value) ?? '');

/** Cuts at a character boundary, not inside a multi-byte sequence. */
function cut(text: string, bytes: number): string {
  const buffer = Buffer.from(text);
  let end = Math.min(bytes, buffer.length);
  while (end > 0 && end < buffer.length && (buffer[end]! & 0xc0) === 0x80) end -= 1;
  return buffer.subarray(0, end).toString('utf8');
}

/**
 * Keeps one result from flooding the agent's context. Text is cut; structured content and base64 blobs cannot be cut
 * without corrupting them, so they are withheld. The data of images and audio is not text and does not count.
 */
export function limitOutput(result: Json, max: number): LimitedOutput {
  const field = ['content', 'contents'].find((name) => Array.isArray(result[name]));
  const items = field ? (result[field] as unknown[]) : [];
  const structured = result['structuredContent'];
  const structuredBytes = structured === undefined ? 0 : byteLength(structured);
  const itemBytes = (item: unknown): number => {
    if (!isObject(item)) return byteLength(item);
    if (item['type'] === 'text' && typeof item['text'] === 'string') return Buffer.byteLength(item['text']);
    if (item['type'] !== 'image' && item['type'] !== 'audio') return byteLength(item);
    const { type: _type, data: _data, mimeType: _mimeType, ...text } = item;
    return Object.keys(text).length === 0 ? 0 : byteLength(text);
  };

  const textBytes = items.reduce<number>((sum, item) => sum + itemBytes(item), 0);
  // Servers send the same data in both forms, so each is measured by itself.
  const bytes = Math.max(textBytes, structuredBytes);
  if (bytes <= max) return { result, bytes };

  let left = max;
  const kept: unknown[] = [];
  for (const item of items) {
    const size = itemBytes(item);
    if (size <= left) {
      kept.push(item);
      left -= size;
      continue;
    }
    // Resources hold their text one level down.
    const resource = isObject(item) && isObject(item['resource']) ? item['resource'] : item;
    if (left > 0 && isObject(item) && isObject(resource) && typeof resource['text'] === 'string') {
      const shortened = { ...resource, text: cut(resource['text'], left) };
      kept.push(resource === item ? shortened : { ...item, resource: shortened });
    }
    left = 0;
  }

  const notice = `[domveil: output cut to ${max} of ${bytes} bytes by maxToolOutputBytes. Ask for a smaller part.]`;
  const limited: Json = { ...result };
  if (field === 'contents') limited['contents'] = [...kept, { uri: 'domveil:truncated', mimeType: 'text/plain', text: notice }];
  else limited['content'] = [...kept, { type: 'text', text: notice }];
  if (structuredBytes > max) {
    delete limited['structuredContent'];
    // A client that expects structured content only accepts its absence in an error.
    limited['isError'] = true;
  }
  return { result: limited, bytes };
}
