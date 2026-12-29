import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseOptions } from '../src/options.js';

describe('parseOptions', () => {
  it('separates veil options from upstream ones', () => {
    const options = parseOptions(
      ['--headless', '--domveil-audit-log=/tmp/a.jsonl', '--viewport-size', '800x600', '--domveil-trusted-origins', 'https://a.test;https://b.test'],
      {},
    );
    expect(options).toMatchObject({
      auditLog: '/tmp/a.jsonl',
      allowUnsafeTools: false,
      trustedOrigins: ['https://a.test', 'https://b.test'],
      passthrough: ['--headless', '--viewport-size', '800x600'],
    });
    expect(options.server).toBeUndefined();
  });

  it.each([
    ['--port', '8080'], ['--host=0.0.0.0'], ['--extension'], ['--cdp-endpoint=http://127.0.0.1:9222'], ['--endpoint', 'x'],
    ['--browser', 'firefox'], ['--browser=webkit'], ['--browser=Firefox'], ['--bind'],
    ['--domveil-typo'], ['--domveil-allow-unsafe-tools=no'], ['--domveil-server'], ['--domveil-audit-log', '--headless'],
    ['--domveil-trusted-origins=not-an-origin'],
  ])('refuses %s %s', (...args) => {
    expect(() => parseOptions(args.filter((arg) => arg !== undefined), {})).toThrow();
  });

  describe('--config', () => {
    const file = (name: string, text: string): string => {
      const path = join(mkdtempSync(join(tmpdir(), 'domveil-config-')), name);
      writeFileSync(path, text);
      return path;
    };

    it.each([
      [{ browser: { browserName: 'firefox' } }, 'firefox'],
      [{ browser: { cdpEndpoint: 'http://127.0.0.1:9222' } }, 'browser.cdpEndpoint'],
      [{ browser: { remoteEndpoint: { endpoint: 'ws://127.0.0.1:1' } } }, 'browser.remoteEndpoint'],
      [{ browser: { bind: true } }, 'browser.bind'],
      [{ extension: true }, 'extension'],
      [{ server: { port: 0 } }, 'server.port'],
    ])('refuses %j', (config, message) => {
      const path = file('config.json', JSON.stringify(config));
      expect(() => parseOptions(['--config', path], {})).toThrow(message);
      expect(() => parseOptions([], { PLAYWRIGHT_MCP_CONFIG: path })).toThrow(message);
    });

    it('accepts a harmless file and refuses one it cannot check', () => {
      const harmless = file('config.json', '{"browser":{"browserName":"chromium","bind":false},"extension":false}');
      expect(parseOptions([`--config=${harmless}`], {}).passthrough).toEqual([`--config=${harmless}`]);
      expect(() => parseOptions(['--config', file('config.ini', '{}')], {})).toThrow('must be a JSON file');
      expect(() => parseOptions(['--config', file('config', 'extension = true')], {})).toThrow('must be a JSON file');
      expect(() => parseOptions(['--config', '/nonexistent.json'], {})).toThrow('ENOENT');
    });
  });

  it('refuses the same settings from the environment', () => {
    expect(() => parseOptions([], { PLAYWRIGHT_MCP_CDP_ENDPOINT: 'http://127.0.0.1:9222' })).toThrow('PLAYWRIGHT_MCP_CDP_ENDPOINT');
    expect(() => parseOptions([], { PLAYWRIGHT_MCP_EXTENSION: 'false', PLAYWRIGHT_MCP_BROWSER: 'chrome' })).not.toThrow();
  });
});
