import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** Runs the benchmark script of the repository. Resolves with its exit code. */
export async function runPublicBench(args: readonly string[]): Promise<number> {
  // The published package holds neither the attack pages nor a browser driver: they would weigh far more than domveil.
  const script = fileURLToPath(new URL('../../../scripts/bench-public.ts', import.meta.url));
  if (!existsSync(script)) {
    throw new Error('the benchmark needs the attack pages of the repository: clone https://github.com/BanmiCS/domveil, then run pnpm install && pnpm bench:public');
  }
  const child = spawn(process.execPath, [script, ...args], { stdio: 'inherit' });
  const [code] = (await once(child, 'close')) as [number | null];
  return code ?? 1;
}
