// Writes dist/index.d.ts and what it needs. TypeScript makes one declaration file per source file; this keeps those that
// the public API reaches, and points what comes from the private @domveil/core at copies of its files.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';

const CORE = '@domveil/core';
const IMPORT = /(import|export) (type )?\{([^}]*)\} from '([^']+)';/g;
const DECLARATION = /^export (?:declare )?(?:type|interface|const|function|class) ([\w$]+)/gm;
/** Anything else that names a module, such as import("x"), "export *" or a reference to types. */
const OTHER = /\bimport\(|\bexport \*|\bimport [^{;]*from|\/\/\/ *<reference/;

export function buildTypes(root, dist) {
  const out = mkdtempSync(join(tmpdir(), 'domveil-types-'));
  try {
    const tsc = join(dirname(createRequire(import.meta.url).resolve('typescript/package.json')), 'bin/tsc');
    const declare = (project, to, ...rest) => execFileSync(process.execPath, [tsc, '-p', join(root, project), '--outDir', join(out, to), ...rest], { stdio: 'inherit' });
    declare('tsconfig.types.json', 'own');
    // Its own run, because to TypeScript a linked package is somebody else's.
    declare('../core/tsconfig.build.json', 'core', '--declaration', '--emitDeclarationOnly');
    const own = join(out, 'own/packages/mcp-proxy/src');
    const core = join(out, 'core');
    const coreFiles = readdirSync(core).filter((name) => name.endsWith('.d.ts'));

    const declared = new Map();
    for (const file of coreFiles) for (const [, name] of readFileSync(join(core, file), 'utf8').matchAll(DECLARATION)) declared.set(name, basename(file, '.d.ts'));
    const homeOf = (name) => {
      const home = declared.get(name);
      if (home === undefined) throw new Error(`no declaration of ${name} in ${CORE}`);
      return home;
    };

    const written = new Set();
    const queue = [{ from: join(own, 'sdk.d.ts'), to: 'types/sdk.d.ts' }];
    for (let next = queue.pop(); next; next = queue.pop()) {
      const { from, to } = next;
      if (written.has(to)) continue;
      written.add(to);
      const inCore = to.startsWith('types/core/');
      const follow = (name, isCore) => queue.push({ from: join(isCore ? core : own, `${name}.d.ts`), to: isCore ? `types/core/${name}.d.ts` : `types/${name}.d.ts` });
      const text = readFileSync(from, 'utf8').replace(IMPORT, (statement, verb, type = '', names, source) => {
        if (source.startsWith('./')) {
          follow(basename(source, '.js'), inCore);
          return statement;
        }
        if (source !== CORE) throw new Error(`${to} needs the types of ${source}, which users may not have`);
        const homes = new Map();
        for (const name of names.split(',').map((each) => each.trim()).filter(Boolean)) {
          const home = homeOf(name.replace(/^type /, '').split(' as ')[0]);
          homes.set(home, [...(homes.get(home) ?? []), name]);
        }
        for (const home of homes.keys()) follow(home, true);
        return [...homes].map(([home, those]) => `${verb} ${type}{ ${those.join(', ')} } from './core/${home}.js';`).join('\n');
      });
      if (OTHER.test(text) || text.includes(CORE)) throw new Error(`${to} names a module in a way that build-types.mjs does not follow`);
      const target = join(dist, to);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, text);
    }
    writeFileSync(join(dist, 'index.d.ts'), "export * from './types/sdk.js';\n");
  } finally {
    rmSync(out, { recursive: true });
  }
}
