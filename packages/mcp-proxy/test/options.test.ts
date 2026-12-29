import { describe, expect, it } from 'vitest';
import { parseOptions } from '../src/options.js';

describe('parseOptions', () => {
  it('separates veil options from upstream ones', () => {
    const options = parseOptions(
      ['--headless', '--veil-audit-log=/tmp/a.jsonl', '--viewport-size', '800x600', '--veil-trusted-origins', 'https://a.test;https://b.test'],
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
    ['--browser', 'firefox'], ['--browser=webkit'],
    ['--veil-typo'], ['--veil-allow-unsafe-tools=no'], ['--veil-server'], ['--veil-audit-log', '--headless'],
    ['--veil-trusted-origins=not-an-origin'],
  ])('refuses %s %s', (...args) => {
    expect(() => parseOptions(args.filter((arg) => arg !== undefined), {})).toThrow();
  });

  it('refuses the same settings from the environment', () => {
    expect(() => parseOptions([], { PLAYWRIGHT_MCP_CDP_ENDPOINT: 'http://127.0.0.1:9222' })).toThrow('PLAYWRIGHT_MCP_CDP_ENDPOINT');
    expect(() => parseOptions([], { PLAYWRIGHT_MCP_EXTENSION: 'false', PLAYWRIGHT_MCP_BROWSER: 'chrome' })).not.toThrow();
  });
});
