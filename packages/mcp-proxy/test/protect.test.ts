import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { applyChanges, undoChanges } from '../src/backup.js';
import { editJson } from '../src/jsonEdit.js';
import { parseProtectArgs, planProtection, runProtect } from '../src/protect.js';

const TOKEN = ['ghp', 'Zq7Lw2Xv9Rt4Ym6Kc1Bn8Hd3Jf5Gs0Pa1Qe'].join('_');

/** Everything happens in here. Nothing under test may look at the real home directory. */
let home: string;
let cwd: string;
let hookSource: string;
let output: string[];

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'domveil-home-'));
  cwd = mkdtempSync(join(tmpdir(), 'domveil-project-'));
  hookSource = join(cwd, 'built-hook.js');
  writeFileSync(hookSource, '// hook v1\n');
  output = [];
  vi.spyOn(console, 'log').mockImplementation((line: string) => void output.push(line));
});
afterEach(() => vi.restoreAllMocks());

const put = (path: string, content: string): string => {
  const full = join(home, path);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
  return full;
};
const protect = (...args: string[]): string => {
  output = [];
  runProtect(parseProtectArgs(args, home, cwd), { home, cwd }, hookSource);
  return output.join('\n');
};
const read = (path: string): string => readFileSync(join(home, path), 'utf8');
const parsed = (path: string): Record<string, any> => JSON.parse(read(path)) as Record<string, any>;
const everything = (directory = home): Record<string, string> =>
  Object.fromEntries(
    readdirSync(directory, { recursive: true, encoding: 'utf8' })
      .filter((path) => statSync(join(directory, path)).isFile())
      .sort()
      .map((path) => [path, readFileSync(join(directory, path), 'utf8')]),
  );

// Odd on purpose: tabs, a number that does not survive JSON.parse, escapes, unusual spacing.
const CLAUDE_JSON = `{
\t"numStartups": 41,
\t"bigId": 12345678901234567890,
\t"escaped": "\\u00e9\\/",
\t"mcpServers": {
\t\t"github": {
\t\t\t"type": "stdio",
\t\t\t"command": "npx",
\t\t\t"args": ["-y", "@modelcontextprotocol/server-github"],
\t\t\t"env": { "GITHUB_TOKEN": "${TOKEN}" }
\t\t},
\t\t"browser":   {"command":"npx","args":["@playwright/mcp@latest"]},
\t\t"bare": { "command": "my-server" },
\t\t"remote": { "type": "http", "url": "https://mcp.example.com/mcp" },
\t\t"safe": { "command": "npx", "args": ["-y", "domveil", "--", "npx", "x"] }
\t},
\t"projects": {
\t\t"/work/app": { "allowedTools": [], "mcpServers": { "db": { "command": "uvx", "args": ["db-mcp", "--password", "hunter2"] } } }
\t},
\t"last": null
}`;
const SETTINGS = `{
  "permissions": { "allow": ["Bash(ls:*)"] },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-guard.py" }] }
    ],
    "Stop": [{ "hooks": [{ "type": "command", "command": "say done" }] }]
  },
  "model": "opus"
}
`;
const CURSOR_HOOKS = `{ "version": 1, "hooks": { "preToolUse": [{ "command": "./audit.sh" }] } }`;

function fill(): void {
  put('.claude.json', CLAUDE_JSON);
  put('.claude/settings.json', SETTINGS);
  put('.cursor/mcp.json', '{"mcpServers":{"fs":{"command":"node","args":["fs.js"]}}}');
  put('.cursor/hooks.json', CURSOR_HOOKS);
}

describe('domveil protect', () => {
  it('shows what it would do, hides secrets, and changes nothing without --apply', () => {
    fill();
    const before = everything();
    const shown = protect();
    expect(everything()).toEqual(before);
    expect(shown).toContain('+ npx -y domveil -- npx -y @modelcontextprotocol/server-github');
    expect(shown).toContain('PreToolUse hook');
    expect(shown).toContain('server remote: remote;');
    expect(shown).toContain('server safe: already protected');
    expect(shown).toContain('Nothing was changed');
    expect(shown).not.toMatch(/hunter2|ghp_/);
  });

  it('wraps servers and adds the hook, and keeps everything else', () => {
    fill();
    protect('--apply');
    const claude = parsed('.claude.json');
    const original = JSON.parse(CLAUDE_JSON) as Record<string, any>;
    expect(claude['mcpServers']).toEqual({
      ...original['mcpServers'],
      github: { ...original['mcpServers'].github, args: ['-y', 'domveil', '--', 'npx', '-y', '@modelcontextprotocol/server-github'] },
      browser: { command: 'npx', args: ['-y', 'domveil', '--', 'npx', '@playwright/mcp@latest'] },
      bare: { command: 'npx', args: ['-y', 'domveil', '--', 'my-server'] },
    });
    expect(claude['projects']['/work/app']).toEqual({ allowedTools: [], mcpServers: { db: { command: 'npx', args: ['-y', 'domveil', '--', 'uvx', 'db-mcp', '--password', 'hunter2'] } } });

    const settings = parsed('.claude/settings.json');
    const program = join(home, '.domveil/bin/domveil-hook.mjs');
    expect(settings['hooks'].PreToolUse).toEqual([
      { matcher: 'Bash', hooks: [{ type: 'command', command: 'my-guard.py' }] },
      { matcher: expect.stringContaining('Bash|'), hooks: [{ type: 'command', command: `node ${program} --client claude`, timeout: 30 }] },
    ]);
    expect(settings).toMatchObject({ permissions: { allow: ['Bash(ls:*)'] }, model: 'opus', hooks: { Stop: [{ hooks: [{ command: 'say done' }] }], PostToolUse: [{}] } });
    expect(readFileSync(program, 'utf8')).toBe('// hook v1\n');
    expect(parsed('.cursor/hooks.json')).toEqual({
      version: 1,
      hooks: { preToolUse: [{ command: './audit.sh' }, { command: `node ${program} --client cursor`, timeout: 30 }], postToolUse: [{ command: `node ${program} --client cursor`, timeout: 30 }] },
    });
  });

  it('touches only the lines it has to', () => {
    fill();
    protect('--apply');
    const lines = read('.claude.json').split('\n');
    const changed = CLAUDE_JSON.split('\n').filter((line) => !lines.includes(line));
    expect(changed).toEqual([
      '\t\t\t"args": ["-y", "@modelcontextprotocol/server-github"],',
      '\t\t"browser":   {"command":"npx","args":["@playwright/mcp@latest"]},',
      '\t\t"bare": { "command": "my-server" },',
      expect.stringContaining('/work/app'),
    ]);
    expect(lines).toContain('\t"bigId": 12345678901234567890,');
    expect(lines).toContain('\t\t"bare": { "command": "npx", "args": ["-y", "domveil", "--", "my-server"] },');
  });

  it('does nothing the second time, not even a backup', () => {
    fill();
    protect('--apply');
    const once = everything();
    const again = protect('--apply');
    expect(again).toContain('There is nothing to do.');
    expect(everything()).toEqual(once);
  });

  it('brings the installed hook up to date', () => {
    fill();
    protect('--apply');
    writeFileSync(hookSource, '// hook v2\n');
    protect('--apply');
    expect(read('.domveil/bin/domveil-hook.mjs')).toBe('// hook v2\n');
  });

  it('puts everything back byte for byte', () => {
    fill();
    chmodSync(join(home, '.claude.json'), 0o640);
    const before = everything();
    protect('--apply');
    expect(everything()).not.toEqual(before);
    const undone = protect('--undo', 'latest');
    expect(undone.match(/restored, and its hash matches/g)).toHaveLength(4);
    expect(Object.fromEntries(Object.entries(everything()).filter(([path]) => !path.startsWith('.domveil/')))).toEqual(before);
    expect(statSync(join(home, '.claude.json')).mode & 0o777).toBe(0o640);
    expect(() => protect('--undo', 'latest')).toThrow('nothing to undo');
  });

  it('removes a file it created, and keeps what was added since', () => {
    mkdirSync(join(home, '.claude'));
    put('.claude.json', CLAUDE_JSON);
    protect('--apply');
    expect(parsed('.claude/settings.json')['hooks'].PreToolUse).toHaveLength(1);
    // Claude Code writes to this file all the time.
    const later = read('.claude.json').replace('41', '42');
    writeFileSync(join(home, '.claude.json'), later);
    const undone = protect('--undo', 'latest');
    expect(undone).toContain('removed');
    expect(existsSync(join(home, '.claude/settings.json'))).toBe(false);
    expect(read('.claude.json')).toBe(CLAUDE_JSON);
    const kept = /What it held is in (.*)/.exec(undone)?.[1];
    expect(readFileSync(kept!, 'utf8')).toBe(later);
  });

  it('refuses a damaged backup and changes nothing', () => {
    fill();
    const id = /--undo (\S+)/.exec(protect('--apply'))![1]!;
    const backup = join(home, '.domveil/backups', id);
    const copy = readdirSync(backup).find((name) => name.endsWith('claude.json'))!;
    chmodSync(join(backup, copy), 0o600);
    writeFileSync(join(backup, copy), 'x');
    const applied = everything();
    expect(() => protect('--undo', id)).toThrow('does not match');
    expect(everything()).toEqual(applied);
  });

  it.each(['../../etc', '..', 'nope'])('does not take %s for a backup', (id) => {
    expect(() => protect('--undo', id)).toThrow('there is no backup');
  });

  it.each<[string, string, string]>([
    ['malformed JSON', '.claude.json', `{ "mcpServers": { "a": { "command": "x", "env": { "K": "${TOKEN}" } }, } }`],
    ['a list', '.claude.json', '[]'],
    ['hooks of the wrong type', '.claude/settings.json', '{ "hooks": [] }'],
    ['a hook list of the wrong type', '.claude/settings.json', '{ "hooks": { "PreToolUse": {} } }'],
  ])('refuses %s, and then changes no file at all', (_, path, content) => {
    fill();
    put(path, content);
    const before = everything();
    for (const args of [[], ['--apply']]) {
      let message = '';
      try {
        protect(...args);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toContain('nothing was changed');
      expect(message).not.toContain(TOKEN);
    }
    expect(everything()).toEqual(before);
  });

  it('refuses text that is not UTF-8, and keeps a byte order mark and Windows line endings', () => {
    const path = put('.claude.json', '');
    writeFileSync(path, Buffer.from([0x7b, 0xff, 0x7d]));
    expect(() => protect('--apply')).toThrow('not UTF-8');
    writeFileSync(path, '\uFEFF{\r\n  "mcpServers": {\r\n    "a": {\r\n      "command": "x"\r\n    }\r\n  }\r\n}\r\n');
    protect('--apply');
    expect(read('.claude.json')).toBe('\uFEFF{\r\n  "mcpServers": {\r\n    "a": {\r\n      "command": "npx",\r\n      "args": [\r\n        "-y",\r\n        "domveil",\r\n        "--",\r\n        "x"\r\n      ]\r\n    }\r\n  }\r\n}\r\n');
  });

  it('writes through a link and leaves it a link', () => {
    const real = put('dotfiles/claude.json', CLAUDE_JSON);
    symlinkSync(real, join(home, '.claude.json'));
    protect('--apply');
    expect(lstatSync(join(home, '.claude.json')).isSymbolicLink()).toBe(true);
    expect(readFileSync(real, 'utf8')).toContain('domveil');
    protect('--undo', 'latest');
    expect(readFileSync(real, 'utf8')).toBe(CLAUDE_JSON);
  });

  it('leaves out a server that domveil would refuse to start', () => {
    put('.claude.json', JSON.stringify({ mcpServers: { a: { command: 'npx', args: ['@playwright/mcp', '--extension'] }, b: { command: 'npx', args: ['@playwright/mcp'], env: { PLAYWRIGHT_MCP_BROWSER: 'firefox' } } } }));
    const shown = protect('--client', 'claude');
    expect(shown.match(/domveil would not start it/g)).toHaveLength(2);
  });

  it('keeps the full path to npx, which clients without a PATH need', () => {
    put('.cursor/mcp.json', JSON.stringify({ mcpServers: { a: { command: '/opt/homebrew/bin/npx', args: ['x'] } } }));
    protect('--apply');
    expect(parsed('.cursor/mcp.json')['mcpServers'].a).toEqual({ command: '/opt/homebrew/bin/npx', args: ['-y', 'domveil', '--', '/opt/homebrew/bin/npx', 'x'] });
  });

  it('changes one client, or one file, if asked', () => {
    fill();
    protect('--client', 'cursor', '--apply');
    expect(read('.claude.json')).toBe(CLAUDE_JSON);
    expect(read('.claude/settings.json')).toBe(SETTINGS);
    expect(read('.cursor/mcp.json')).toContain('domveil');

    const project = join(cwd, '.mcp.json');
    writeFileSync(project, '{ "mcpServers": { "a": { "command": "x" } } }');
    expect(protect('--client', 'claude')).toContain(`--config ${project}`);
    protect('--config', project, '--apply', '--backup-dir', join(cwd, 'saved'));
    expect(readFileSync(project, 'utf8')).toBe('{ "mcpServers": { "a": { "command": "npx", "args": ["-y", "domveil", "--", "x"] } } }');
    expect(read('.claude.json')).toBe(CLAUDE_JSON);
    expect(protect('--undo', 'latest', '--backup-dir', join(cwd, 'saved'))).toContain('restored');
  });

  it('does not set up clients that are not there', () => {
    expect(protect('--apply')).toContain('No settings of');
    expect(everything()).toEqual({});
    protect('--client', 'cursor', '--apply');
    expect(existsSync(join(home, '.cursor/hooks.json'))).toBe(true);
  });

  it('recognises a hook that was installed by hand', () => {
    put('.claude/settings.json', JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: 'npx -y domveil@0.4 hook --client claude' }] }] } }));
    expect(planProtection({ action: 'show', client: 'claude', isClientNamed: true, backups: '' }, { home, cwd }).files.at(-1)?.steps[0]).toEqual({ what: 'PreToolUse hook', skipped: 'already installed' });
  });

  it('replaces a hook that goes through npx, and keeps its options', () => {
    const path = put('.claude/settings.json', '{\n  "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "npx -y domveil hook --client claude --domveil-policy /p.json"}]}]}\n}\n');
    protect('--client', 'claude', '--apply');
    const { hooks } = parsed('.claude/settings.json') as { hooks: Record<string, { matcher: string; hooks: { command: string }[] }[]> };
    expect(hooks['PreToolUse']).toHaveLength(1);
    expect(hooks['PreToolUse']![0]).toMatchObject({ matcher: 'Bash', hooks: [{ command: `node ${join(home, '.domveil/bin/domveil-hook.mjs')} --client claude --domveil-policy /p.json` }] });
    expect(readFileSync(path, 'utf8')).toContain('{\n  "hooks": {"PreToolUse": [{"matcher": "Bash"');
    expect(protect('--client', 'claude')).toContain('PreToolUse hook: already installed');
  });

  it('checks its options', () => {
    expect(() => parseProtectArgs(['--client', 'emacs'], home)).toThrow('--client must be');
    expect(() => parseProtectArgs(['--undo', 'latest', '--apply'], home)).toThrow('--undo');
    expect(() => parseProtectArgs(['--undo'], home)).toThrow('needs a value');
    expect(() => protect('--config', join(cwd, 'missing.json'))).toThrow('there is no file');
  });
});

describe('applyChanges', () => {
  it('changes no file if one of them was changed in the meantime, and leaves nothing behind', () => {
    const first = put('a.json', 'a');
    const second = put('b.json', 'b');
    const changes = [
      { path: first, before: Buffer.from('a'), after: Buffer.from('A') },
      { path: second, before: Buffer.from('older'), after: Buffer.from('B') },
    ];
    expect(() => applyChanges(changes, join(home, 'backups'))).toThrow('changed by another program');
    expect(everything()).toEqual({ 'a.json': 'a', 'b.json': 'b' });
  });

  it('keeps backups private', () => {
    const path = put('a.json', 'a');
    chmodSync(path, 0o644);
    const id = applyChanges([{ path, before: Buffer.from('a'), after: Buffer.from('A') }], join(home, 'backups'));
    expect(statSync(join(home, 'backups', id)).mode & 0o777).toBe(0o700);
    for (const name of readdirSync(join(home, 'backups', id))) expect(statSync(join(home, 'backups', id, name)).mode & 0o777).toBe(0o600);
    expect(statSync(path).mode & 0o777).toBe(0o644);
    undoChanges(id, join(home, 'backups'));
    expect(readFileSync(path, 'utf8')).toBe('a');
  });
});

describe('editJson', () => {
  it.each<[string, Parameters<typeof editJson>[1], string]>([
    ['{}', [{ set: ['a'], value: 1 }], '{\n  "a": 1\n}'],
    ['{"a":[]}', [{ append: ['a'], value: { b: 1 } }], '{"a":[{ "b": 1 }]}'],
    ['{\n    "a": [\n        1\n    ]\n}', [{ append: ['a'], value: [2] }], '{\n    "a": [\n        1,\n        [\n            2\n        ]\n    ]\n}'],
    // The last of two equal keys is the one that counts.
    ['{"a": 1, "a": 2}', [{ set: ['a'], value: 3 }], '{"a": 1, "a": 3}'],
    ['{"x": "}\\"]", "a": {"b": -1.5e3}}', [{ set: ['a', 'b'], value: 'c' }], '{"x": "}\\"]", "a": {"b": "c"}}'],
  ])('%s', (source, edits, expected) => {
    expect(editJson(source, edits)).toBe(expected);
  });

  it('refuses what it cannot find', () => {
    expect(() => editJson('{"a":1}', [{ append: ['b'], value: 1 }])).toThrow('no list');
    expect(() => editJson('{"a":1}', [{ set: ['a', 'b', 'c'], value: 1 }])).toThrow('nothing to add to');
  });
});
