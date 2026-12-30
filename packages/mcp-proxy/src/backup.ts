// Replaces files so that it can be taken back: every byte is saved first, and nothing is half written.
import { createHash } from 'node:crypto';
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { VERSION } from './version.js';

export interface FileChange {
  /** Where the file really is, not a link to it. */
  readonly path: string;
  /** What the file held when the change was worked out. Null if there was none. */
  readonly before: Buffer | null;
  readonly after: Buffer;
}

interface SavedFile {
  readonly path: string;
  /** Name of the copy next to the manifest. Null if there was no file before. */
  readonly backup: string | null;
  readonly sha256Before: string | null;
  readonly sha256After: string;
  readonly mode: number;
}

interface Manifest {
  readonly version: 1;
  readonly createdAt: string;
  readonly domveil: string;
  readonly files: readonly SavedFile[];
  readonly undoneAt?: string;
}

const MANIFEST = 'manifest.json';
const PRIVATE = 0o600;

const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');
const readIfThere = (path: string): Buffer | null => (existsSync(path) ? readFileSync(path) : null);
const isSame = (first: Buffer | null, second: Buffer | null): boolean => (first === null || second === null ? first === second : first.equals(second));

/** Writes next to the target, so that taking its place is a single step. */
function stage(path: string, data: Buffer, mode: number): string {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = join(dirname(path), `.${basename(path)}.domveil-${process.pid}.tmp`);
  const file = openSync(temporary, 'wx', PRIVATE);
  try {
    writeFileSync(file, data);
    fsyncSync(file);
  } finally {
    closeSync(file);
  }
  chmodSync(temporary, mode);
  return temporary;
}

const modeOf = (path: string): number => (existsSync(path) ? statSync(path).mode & 0o7777 : PRIVATE);

export function replaceFile(path: string, data: Buffer): void {
  const temporary = stage(path, data, modeOf(path));
  try {
    renameSync(temporary, path);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
}

function saveManifest(directory: string, manifest: Manifest): void {
  replaceFile(join(directory, MANIFEST), Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`));
}

/** Saves the files, then changes all of them or none. Returns the name of the backup. */
export function applyChanges(changes: readonly FileChange[], backups: string, now = new Date()): string {
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  let id = stamp;
  mkdirSync(backups, { recursive: true, mode: 0o700 });
  for (let copy = 2; existsSync(join(backups, id)); copy += 1) id = `${stamp}-${copy}`;
  const directory = join(backups, id);
  mkdirSync(directory, { mode: 0o700 });

  const files = changes.map(({ path, before, after }, index): SavedFile => {
    const backup = before === null ? null : `${index}-${basename(path).replace(/^\.+/, '')}`;
    if (backup !== null) {
      writeFileSync(join(directory, backup), before!, { mode: PRIVATE, flag: 'wx' });
      if (!readFileSync(join(directory, backup)).equals(before!)) throw new Error(`the backup of ${path} came out different; nothing was changed`);
    }
    return { path, backup, sha256Before: before && sha256(before), sha256After: sha256(after), mode: modeOf(path) };
  });
  saveManifest(directory, { version: 1, createdAt: now.toISOString(), domveil: VERSION, files });

  const staged: string[] = [];
  const done: FileChange[] = [];
  try {
    for (const [index, { path, after }] of changes.entries()) staged.push(stage(path, after, files[index]!.mode));
    for (const [index, change] of changes.entries()) {
      // Clients write to these files as well.
      if (!isSame(readIfThere(change.path), change.before)) throw new Error(`${change.path} was changed by another program just now; close the client and try again`);
      renameSync(staged[index]!, change.path);
      done.push(change);
    }
  } catch (error) {
    for (const { path, before } of done.reverse()) {
      if (before) replaceFile(path, before);
      else rmSync(path);
    }
    for (const temporary of staged) rmSync(temporary, { force: true });
    // Nothing happened, so there is nothing to undo.
    rmSync(directory, { recursive: true });
    throw error;
  }
  return id;
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null;
const isHash = (value: unknown): boolean => typeof value === 'string' && /^[\da-f]{64}$/.test(value);

function readManifest(directory: string): Manifest | null {
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(join(directory, MANIFEST), 'utf8'));
  } catch {
    return null;
  }
  if (!isRecord(value) || value['version'] !== 1 || !Array.isArray(value['files'])) return null;
  const isValid = value['files'].every(
    (file) =>
      isRecord(file) &&
      typeof file['path'] === 'string' &&
      Number.isInteger(file['mode']) &&
      isHash(file['sha256After']) &&
      (file['backup'] === null ? file['sha256Before'] === null : typeof file['backup'] === 'string' && basename(file['backup']) === file['backup'] && isHash(file['sha256Before'])),
  );
  return isValid ? (value as unknown as Manifest) : null;
}

export interface Undone {
  readonly id: string;
  readonly files: readonly {
    readonly path: string;
    readonly action: 'restored' | 'removed' | 'unchanged';
    /** Copy of what was there, if anything had changed it since. */
    readonly kept?: string;
  }[];
}

/** Puts back what a backup holds, byte for byte. `latest` is the newest that has not been undone. */
export function undoChanges(asked: string, backups: string, now = new Date()): Undone {
  const names = existsSync(backups) ? readdirSync(backups).sort() : [];
  const isOpen = (name: string): boolean => {
    const manifest = readManifest(join(backups, name));
    return manifest !== null && manifest.undoneAt === undefined;
  };
  const id = asked === 'latest' ? names.reverse().find(isOpen) : names.find((name) => name === asked);
  if (id === undefined) throw new Error(asked === 'latest' ? `there is nothing to undo in ${backups}` : `there is no backup "${asked}" in ${backups}`);
  const directory = join(backups, id);
  const manifest = readManifest(directory);
  if (!manifest) throw new Error(`the backup ${directory} has no usable ${MANIFEST}`);

  // All of it is checked before any of it is used.
  const plan = manifest.files.map((file) => {
    const before = file.backup === null ? null : readIfThere(join(directory, file.backup));
    if (file.backup !== null && (before === null || sha256(before) !== file.sha256Before)) {
      throw new Error(`the backup of ${file.path} is ${before === null ? 'missing' : 'damaged: its hash does not match'}; nothing was changed`);
    }
    return { ...file, before, current: readIfThere(file.path) };
  });

  const files = plan.map(({ path, before, current, sha256After, mode }, index): Undone['files'][number] => {
    if (isSame(before, current)) return { path, action: 'unchanged' };
    let kept: string | undefined;
    if (current && sha256(current) !== sha256After) {
      kept = join(directory, `before-undo-${now.toISOString().replace(/[:.]/g, '-')}-${index}-${basename(path).replace(/^\.+/, '')}`);
      writeFileSync(kept, current, { mode: PRIVATE, flag: 'wx' });
    }
    if (before) {
      const temporary = stage(path, before, mode);
      renameSync(temporary, path);
      if (sha256(readFileSync(path)) !== sha256(before)) throw new Error(`${path} does not match its backup after restoring it; the original is in ${directory}`);
    } else rmSync(path);
    return { path, action: before ? 'restored' : 'removed', ...(kept === undefined ? {} : { kept }) };
  });
  saveManifest(directory, { ...manifest, undoneAt: now.toISOString() });
  return { id, files };
}
