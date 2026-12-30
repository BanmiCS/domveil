import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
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
    ...['core', 'extension', 'honeypot', 'mcp-proxy'].map((name) => `packages/${name}/tsconfig.json`),
    // The CLI is bundled, so it has no separate build config.
    ...['core', 'extension', 'honeypot'].map((name) => `packages/${name}/tsconfig.build.json`),
  ])('%s is effectively strict', (project) => {
    const options = effectiveOptions(project);
    for (const flag of STRICT_FLAGS) expect(options[flag], flag).toBe(true);
  });

  it('publishes only the CLI, under MIT, without naming a private package', () => {
    const read = (path: string): string => readFileSync(`${root}${path}`, 'utf8');
    const manifests = ['core', 'extension', 'honeypot', 'mcp-proxy'].map(
      (name) => JSON.parse(read(`packages/${name}/package.json`)) as { name: string; private: boolean; version: string; license: string },
    );
    expect(manifests.filter((manifest) => !manifest.private).map(({ name }) => name)).toEqual(['domveil']);
    const extension = JSON.parse(read('packages/extension/static/manifest.json')) as { version: string };
    expect(new Set([...manifests, extension].map(({ version }) => version)).size, 'one version everywhere').toBe(1);
    expect(new Set(manifests.map(({ license }) => license))).toEqual(new Set(['MIT']));
    // npm publishes package.json as it is, development dependencies included.
    expect(read('packages/mcp-proxy/package.json')).not.toMatch(/workspace:|@domveil\//);
    expect(read('packages/mcp-proxy/LICENSE')).toBe(read('LICENSE'));
    // With a leading "./", npm publish warns that it removed the command.
    expect(JSON.parse(read('packages/mcp-proxy/package.json'))).toHaveProperty('bin', { domveil: 'dist/cli.js' });
  });

  it('runs browser tests in headless Chromium only, without retries', () => {
    expect(playwrightConfig.projects?.map((project) => project.name)).toEqual(['chromium']);
    expect(playwrightConfig.projects?.[0]?.use?.defaultBrowserType).toBe('chromium');
    expect(playwrightConfig.use?.headless).toBe(true);
    expect(playwrightConfig.retries).toBe(0);
  });
});
