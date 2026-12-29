import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import playwrightConfig from '../../playwright.config.js';

const root = fileURLToPath(new URL('../../', import.meta.url));

const STRICT_FLAGS = [
  'strict',
  'noUncheckedIndexedAccess',
  'exactOptionalPropertyTypes',
  'noImplicitOverride',
  'noImplicitReturns',
  'verbatimModuleSyntax',
] as const;

function effectiveOptions(project: string): Record<string, unknown> {
  const stdout = execFileSync(`${root}node_modules/.bin/tsc`, ['--showConfig', '-p', project], {
    cwd: root,
    encoding: 'utf8',
  });
  return (JSON.parse(stdout) as { compilerOptions: Record<string, unknown> }).compilerOptions;
}

describe('workspace', () => {
  it('contains exactly the four architecture packages', () => {
    const packages = readdirSync(`${root}packages`, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();
    expect(packages).toEqual(['core', 'extension', 'honeypot', 'mcp-proxy']);
  });

  // Reads the resolved config, so a package-level override that loosens the base is caught.
  it.each([
    'tsconfig.json',
    ...['core', 'extension', 'honeypot', 'mcp-proxy'].flatMap((name) => [
      `packages/${name}/tsconfig.json`,
      `packages/${name}/tsconfig.build.json`,
    ]),
  ])('%s is effectively strict', (project) => {
    const options = effectiveOptions(project);
    for (const flag of STRICT_FLAGS) expect(options[flag], flag).toBe(true);
  });

  it('runs browser tests in headless Chromium only, without retries', () => {
    expect(playwrightConfig.projects?.map((project) => project.name)).toEqual(['chromium']);
    expect(playwrightConfig.projects?.[0]?.use?.defaultBrowserType).toBe('chromium');
    expect(playwrightConfig.use?.headless).toBe(true);
    expect(playwrightConfig.retries).toBe(0);
  });
});
