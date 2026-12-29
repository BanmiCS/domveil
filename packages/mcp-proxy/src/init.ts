import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DEFAULT_POLICY } from '@domveil/core';
import { POLICY_FILE } from './options.js';

/** Writes a policy that behaves exactly like having none. Returns its path. */
export function writeStarterPolicy(cwd: string, force: boolean): string {
  const path = resolve(cwd, POLICY_FILE);
  try {
    // "wx" fails if anything is there already, without a gap between checking and writing.
    writeFileSync(path, `${JSON.stringify(DEFAULT_POLICY, null, 2)}\n`, { flag: force ? 'w' : 'wx' });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    throw new Error(`${path} already exists; pass --force to overwrite it`, { cause: error });
  }
  return path;
}
