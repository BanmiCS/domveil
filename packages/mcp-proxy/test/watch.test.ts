import { appendFileSync, mkdtempSync, renameSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createEntry } from '../src/audit.js';
import { followLines, lastLines } from '../src/tail.js';
import { formatEntry, formatHeadings, parseEntry, parseWatchArgs, runWatch } from '../src/watch.js';

const directory = mkdtempSync(join(tmpdir(), 'domveil-watch-'));
let count = 0;
const file = (content = ''): string => {
  const path = join(directory, `${(count += 1)}.jsonl`);
  writeFileSync(path, content);
  return path;
};
const take = (line: string): string => line;

describe('the end of a log', () => {
  it.each([1, 2, 3, 5, 7, 64])('is read backwards, in pieces of %i bytes', (chunk) => {
    const lines = ['one', '', 'tw\u00F6 \u{1F600}', 'three', 'f'.repeat(40)];
    const path = file(`${lines.join('\n')}\nunfinished`);
    const all = lines.filter(Boolean);
    for (const wanted of [1, 2, 4, 9]) expect(lastLines(path, wanted, take, chunk).found).toEqual(all.slice(-wanted));
    expect(lastLines(path, 9, take, chunk).end.offset).toBe(Buffer.byteLength(`${lines.join('\n')}\n`));
  });

  it('may be all there is, or nothing', () => {
    expect(lastLines(file(), 3, take)).toMatchObject({ found: [], end: { offset: 0 } });
    expect(lastLines(file('unfinished'), 3, take)).toMatchObject({ found: [], end: { offset: 0 } });
    expect(lastLines(file('\n'), 3, take)).toMatchObject({ found: [], end: { offset: 1 } });
    expect(() => lastLines(join(directory, 'none'), 3, take)).toThrow(/ENOENT/);
  });

  it('counts only lines that are accepted', () => {
    expect(lastLines(file('a1\nb\na2\nb\nb\n'), 2, (line) => (line.startsWith('a') ? line : null)).found).toEqual(['a1', 'a2']);
  });
});

describe('following a log', () => {
  it('goes on where reading stopped, and starts again with a new file', async () => {
    const path = file('old\nhalf');
    const seen: string[] = [];
    const follower = followLines(path, lastLines(path, 1, take).end, (line) => seen.push(line));
    appendFileSync(path, ' a line\nnext\n');
    await expect.poll(() => seen).toEqual(['half a line', 'next']);
    renameSync(path, `${path}.1`);
    await new Promise((resolve) => setTimeout(resolve, 250));
    writeFileSync(path, `${'rotated and longer than what was there before'.repeat(3)}\n`);
    await expect.poll(() => seen.length).toBe(3);
    writeFileSync(path, 'cut\n');
    await expect.poll(() => seen.at(-1)).toBe('cut');
    appendFileSync(path, 'last\n');
    follower.stop();
    expect(seen.at(-1)).toBe('last');
  });
});

describe('a line of the view', () => {
  const plain = { isColored: false };
  const show = (event: string, fields: object = {}, look: Parameters<typeof formatEntry>[1] = plain): string => formatEntry(createEntry('s', event, { ...fields }, []), look);
  const columns = (line: string): string[] => line.split(/ {2,}/).slice(1);

  it.each<[string, object, string[]]>([
    ['egress-blocked', { reason: 'query-leak', destination: 'https://evil.test', method: 'GET', secrets: undefined }, ['block', 'ASI02', 'egress-blocked', 'https://evil.test', 'query-leak, method=GET']],
    ['egress-blocked', { reason: 'secret-leak', secrets: ['jwt', 'canary'], tool: 'fetch', enforced: false }, ['block', 'ASI02,ASI03', 'egress-blocked', 'fetch', 'secret-leak, secrets=jwt+canary, logged only']],
    ['dom-stripped', { counts: { transparent: 2, comment: 1 }, instructions: 1, origin: 'https://shop.test' }, ['warn', 'ASI01', 'dom-stripped', 'https://shop.test', '2 transparent, 1 comment (1 for an agent)']],
    ['call', { tool: 'browser_click', ms: 12, failed: false }, ['info', '-', 'call', 'browser_click', 'ms=12']],
    ['start', { mode: 'enforce', preset: 'playwright', sensitiveOrigins: [] }, ['info', '-', 'start', 'playwright', 'mode=enforce']],
    ['stop', { code: 0, signal: null }, ['info', '-', 'stop', '-', '-']],
  ])('%s', (event, fields, expected) => {
    expect(columns(show(event, fields))).toEqual(expected);
  });

  it('lines up with the headings', () => {
    const heading = formatHeadings();
    expect(heading).toMatch(/^TIME\s+SEVERITY\s+OWASP\s+EVENT\s+ORIGIN\/TOOL\s+DETAIL$/);
    const line = show('egress-blocked', { reason: 'query-leak', destination: `https://${'long.'.repeat(20)}test` });
    expect(line).toMatch(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d {2}block/);
    expect(line.indexOf('egress-blocked')).toBe(heading.indexOf('EVENT'));
    expect(line.indexOf('query-leak')).toBe(heading.indexOf('DETAIL'));
  });

  it('fits the terminal, and cannot take it over', () => {
    const line = show('call', { tool: '\u001b[2Jevil\nname', note: 'x'.repeat(500) }, { isColored: false, width: 130 });
    expect(line.length).toBeLessThanOrEqual(130);
    expect(line).not.toMatch(/[\u001b\n]/);
    expect(show('call', { tool: 'a', note: 'x'.repeat(500) }).length).toBeLessThan(220);
  });

  it('has a color for what was blocked or is suspicious', () => {
    const colored = { isColored: true };
    expect(show('egress-blocked', {}, colored)).toMatch(/^\u001b\[31m.*\u001b\[0m$/);
    expect(show('origin-tainted', {}, colored)).toMatch(/^\u001b\[33m/);
    expect(show('call', {}, colored)).not.toContain('\u001b');
  });

  it('gets by with old and odd entries', () => {
    expect(columns(formatEntry({ event: 'origin-tainted', ts: 'yesterday' }, plain))).toEqual(['-', '-', 'origin-tainted', '-', '-']);
    for (const line of ['', 'text', '[]', '{"event":1}', 'null']) expect(parseEntry(line)).toBeNull();
  });
});

describe('domveil watch --once', () => {
  afterEach(() => vi.restoreAllMocks());

  it('prints the last 20 events and is done', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const entries = Array.from({ length: 30 }, (_, index) => JSON.stringify(createEntry('s', 'call', { tool: `tool-${index}` }, [])));
    await runWatch({ log: file(`${entries.join('\n')}\nno entry\n`), once: true });
    const lines = log.mock.calls.map(([line]) => String(line));
    expect(lines).toHaveLength(21);
    expect(lines[1]).toContain('tool-10');
    expect(lines[20]).toContain('tool-29');
  });

  it('is no error without a log', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const error = vi.spyOn(console, 'error').mockImplementation(() => {});
    await runWatch({ log: join(directory, 'none'), once: true });
    expect(log).not.toHaveBeenCalled();
    expect(error).toHaveBeenCalledWith(expect.stringContaining('no audit log at'));
    await expect(runWatch({ log: directory, once: true })).rejects.toThrow();
  });
});

it('parses its arguments', () => {
  expect(parseWatchArgs([])).toEqual({ log: expect.stringMatching(/\.domveil\/audit\.jsonl$/), once: false });
  expect(parseWatchArgs(['--once', '--audit-log', '/a'])).toEqual({ log: '/a', once: true });
  expect(parseWatchArgs(['--domveil-audit-log=/b'])).toEqual({ log: '/b', once: false });
  for (const args of [['--audit-log'], ['--twice'], ['/a'], ['--once=no']]) expect(() => parseWatchArgs(args)).toThrow();
});
