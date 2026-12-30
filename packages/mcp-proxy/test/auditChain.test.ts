import { spawn } from 'node:child_process';
import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, defaultServerConditions } from 'vite';
import { beforeEach, describe, expect, it } from 'vitest';
import { openAuditLog } from '../src/audit.js';
import { canonicalJson, headPath, verifyChain } from '../src/auditChain.js';
import { formatChain } from '../src/report.js';

/** Put together here, so that no secret scanner finds a token in this file. */
const TOKEN = `${['g', 'h', 'p'].join('')}_${'UnitTestFixture000'.padEnd(36, '7')}`;

let log: string;
const lines = (): string[] => readFileSync(log, 'utf8').trimEnd().split('\n');
const rewrite = (next: readonly string[]): void => writeFileSync(log, `${next.join('\n')}\n`);
const write = (count: number, path = log): void => {
  const audit = openAuditLog(path, 'session-1');
  for (let index = 1; index <= count; index += 1) audit('call', { tool: `tool_${index}`, ok: true });
};

beforeEach(() => {
  log = join(mkdtempSync(join(tmpdir(), 'domveil-chain-')), 'audit.jsonl');
});

describe('canonicalJson', () => {
  it('does not depend on the order of keys, at any depth, but on everything else', () => {
    expect(canonicalJson({ b: 1, a: { d: [1, { y: 1, x: 2 }], c: null } })).toBe(canonicalJson({ a: { c: null, d: [1, { x: 2, y: 1 }] }, b: 1 }));
    expect(canonicalJson({ a: [1, 2] })).not.toBe(canonicalJson({ a: [2, 1] }));
    expect(canonicalJson({ a: 1 })).not.toBe(canonicalJson({ a: '1' }));
    expect(canonicalJson({ 10: 1, 9: 2 })).toBe(canonicalJson({ 9: 2, 10: 1 }));
    expect(canonicalJson({ a: undefined })).toBe(canonicalJson({}));
  });
});

describe('an untouched log', () => {
  it('is intact, and every entry names the one before', async () => {
    write(5);
    const entries = lines().map((line) => JSON.parse(line) as { seq: number; prevHash: string; hash: string });
    expect(entries.map(({ seq }) => seq)).toEqual([1, 2, 3, 4, 5]);
    expect(entries[0]!.prevHash).toBe('0'.repeat(64));
    entries.slice(1).forEach((entry, index) => expect(entry.prevHash).toBe(entries[index]!.hash));
    expect(await verifyChain(log)).toEqual({ log, intact: true, entries: 5, unchained: 0, endChecked: true });
  });

  it('may be empty', async () => {
    openAuditLog(log, 's');
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 0 });
  });

  it('goes on where another session stopped', async () => {
    write(2);
    write(2);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 4 });
  });

  it('starts over after a rotation', async () => {
    write(3);
    writeFileSync(log, '');
    write(2);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 2 });
  });
});

describe('a changed log names the line', () => {
  beforeEach(() => write(6));

  it('for any single byte', async () => {
    const original = readFileSync(log);
    const starts = [0];
    original.forEach((byte, index) => byte === 0x0a && starts.push(index + 1));
    // Every 7th position hits keys, values, punctuation, hashes and line breaks alike.
    for (let position = 0; position < original.length; position += 7) {
      const changed = Buffer.from(original);
      changed[position] = changed[position] === 0x78 ? 0x79 : 0x78;
      writeFileSync(log, changed);
      const { intact, problem } = await verifyChain(log);
      expect(intact, `byte ${position}`).toBe(false);
      // Without its line break, a line runs into the next one but still starts where it did.
      expect(problem!.line, `byte ${position}`).toBe(starts.filter((start) => start <= position).length);
    }
  });

  it('also when the only entry is damaged, or one below older lines', async () => {
    rewrite(['x' + lines()[0]!.slice(1)]);
    writeFileSync(headPath(log), JSON.stringify({ seq: 1, hash: 'x' }));
    expect((await verifyChain(log)).problem).toMatchObject({ line: 1, problem: expect.stringContaining('changed or cut off') });

    rmSync(headPath(log));
    writeFileSync(log, '{"event":"older"}\n');
    write(3);
    rewrite(lines().map((line, index) => (index === 1 ? 'x' + line.slice(1) : line)));
    expect((await verifyChain(log)).problem).toMatchObject({ line: 2, problem: expect.stringContaining('changed or cut off') });
  });

  it.each([
    ['the first', 0, { line: 1, problem: '1 entry missing before this line (1 to 1)' }],
    ['one in the middle', 2, { line: 3, problem: '1 entry missing before this line (3 to 3)' }],
    ['the last', 5, { line: 6, problem: '1 entry missing from the end (6 to 6)' }],
  ])('when %s is deleted', async (_name, index, problem) => {
    rewrite(lines().filter((_line, at) => at !== index));
    expect(await verifyChain(log)).toMatchObject({ intact: false, problem });
  });

  it('when all are deleted', async () => {
    writeFileSync(log, '');
    expect(await verifyChain(log)).toMatchObject({ intact: false, problem: { line: 1, problem: '6 entries missing from the end (1 to 6)' } });
  });

  it('when the end is deleted and the log goes on', async () => {
    rewrite(lines().slice(0, 3));
    write(1);
    expect(await verifyChain(log)).toMatchObject({ intact: false, problem: { line: 4, problem: '3 entries missing before this line (4 to 6)' } });
  });

  it('when lines are swapped, repeated or made up', async () => {
    const [a, b, c, ...rest] = lines();
    rewrite([a!, c!, b!, ...rest]);
    expect((await verifyChain(log)).problem).toMatchObject({ line: 2 });
    rewrite([a!, b!, b!, c!, ...rest]);
    expect((await verifyChain(log)).problem).toEqual({ line: 3, problem: 'entry 2 is out of order: expected 3' });
    rewrite([a!, b!, '{"event":"call"}', c!, ...rest]);
    expect((await verifyChain(log)).problem).toMatchObject({ line: 3, problem: expect.stringContaining('inserted') });
    rewrite([a!, '', b!, c!, ...rest]);
    expect((await verifyChain(log)).problem).toMatchObject({ line: 2 });
  });

  it('when a repeated key or a space only looks different', async () => {
    const [first, ...rest] = lines();
    rewrite([first!.replace('{', '{"event":"nothing",'), ...rest]);
    expect((await verifyChain(log)).problem).toMatchObject({ line: 1 });
    rewrite([first!.replace(':', ': '), ...rest]);
    expect((await verifyChain(log)).problem).toMatchObject({ line: 1 });
  });

  it('when the changed entry got a new hash of its own', async () => {
    const other = join(mkdtempSync(join(tmpdir(), 'domveil-chain-')), 'audit.jsonl');
    write(3, other);
    const forged = readFileSync(other, 'utf8').split('\n')[2]!;
    rewrite(lines().map((line, index) => (index === 2 ? forged : line)));
    expect((await verifyChain(log)).problem).toEqual({ line: 3, problem: 'entry 3 does not follow from the line above' });
  });

  it('and says so in the report', async () => {
    rewrite(lines().map((line, index) => (index === 1 ? line.replace('tool_2', 'tool_9') : line)));
    expect(formatChain(await verifyChain(log))).toContain('TAMPERED   line 2: entry 2 was changed: its content does not match its hash');
  });
});

describe('what the chain cannot know', () => {
  it('a copy without its .head file verifies, but says that the end is not covered', async () => {
    write(3);
    const copy = `${log}.copy`;
    copyFileSync(log, copy);
    const report = await verifyChain(copy);
    expect(report).toMatchObject({ intact: true, endChecked: false });
    expect(formatChain(report)).toContain('missing from the end cannot be noticed');
  });

  it('entries from before the chain are only covered as a whole', async () => {
    writeFileSync(log, '{"event":"start"}\n{"event":"stop"}\n');
    write(2);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 2, unchained: 2 });
    rewrite(lines().map((line, index) => (index === 0 ? '{"event":"begin"}' : line)));
    expect((await verifyChain(log)).problem).toEqual({ line: 3, problem: 'the older entries above this line were changed' });
  });
});

describe('writing', () => {
  it('several processes share one chain', async () => {
    // Node cannot load the sources, which import each other as .js, and dist/ may be missing or stale.
    const outDir = join(dirname(log), 'bundle');
    const conditions = ['domveil-source', ...defaultServerConditions];
    await build({
      configFile: false,
      logLevel: 'warn',
      resolve: { conditions },
      ssr: { noExternal: true, resolve: { conditions } },
      build: { ssr: fileURLToPath(new URL('../src/audit.ts', import.meta.url)), outDir, emptyOutDir: true, rolldownOptions: { output: { entryFileNames: 'audit.mjs' } } },
    });
    const source = join(outDir, 'audit.mjs');
    const program = `import { openAuditLog } from ${JSON.stringify(source)}; const audit = openAuditLog(${JSON.stringify(log)}, String(process.pid)); for (let i = 0; i < 40; i += 1) audit('call', { i });`;
    const run = () =>
      new Promise((resolve) => {
        spawn(process.execPath, ['--input-type=module', '-e', program], { stdio: 'inherit' }).once('close', resolve);
      });
    expect(await Promise.all([run(), run(), run(), run()])).toEqual([0, 0, 0, 0]);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 160 });
    expect(new Set(lines().map((line) => (JSON.parse(line) as { session: string }).session)).size).toBe(4);
    expect(existsSync(`${log}.lock`)).toBe(false);
  });

  it('a lock left behind by a crash does not stop the log', async () => {
    write(1);
    writeFileSync(`${log}.lock`, '');
    const old = new Date(Date.now() - 60_000);
    utimesSync(`${log}.lock`, old, old);
    write(1);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 2 });
  });

  it('a line cut off by a crash shows, and does not swallow the next entry', async () => {
    write(2);
    appendFileSync(log, '{"ts":"2026-');
    write(1);
    expect(JSON.parse(lines().at(-1)!)).toMatchObject({ event: 'call', seq: 3 });
    expect((await verifyChain(log)).problem).toMatchObject({ line: 3, problem: expect.stringContaining('not valid JSON') });
  });

  it('a crash before the .head file was updated is not tampering', async () => {
    write(2);
    const head = readFileSync(headPath(log));
    write(1);
    writeFileSync(headPath(log), head);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 3 });
  });

  it('a lost .head file is made anew', async () => {
    write(2);
    rmSync(headPath(log));
    write(1);
    expect(await verifyChain(log)).toMatchObject({ intact: true, entries: 3, endChecked: true });
  });

  it('secrets and canaries are redacted first', async () => {
    const audit = openAuditLog(log, 's', ['blue-heron-4231']);
    audit('webmcp-blocked', { tool: `save_${TOKEN}`, nested: [{ origin: 'x blue-heron-4231 y' }] });
    const text = readFileSync(log, 'utf8');
    expect(text).not.toContain(TOKEN);
    expect(text).not.toContain('blue-heron-4231');
    expect(await verifyChain(log)).toMatchObject({ intact: true });
  });
});
