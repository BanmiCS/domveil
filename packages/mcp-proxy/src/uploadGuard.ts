// Keeps local files from a page in a tainted session. Runs in the browser server, the only place that knows for sure
// which frame asks for them.
import type { TaintWall } from '@domveil/core';
import type { FileChooser, Frame, Locator, Page } from 'playwright-core';
import { documentUrl } from './egressWall.js';

export interface BlockedUpload {
  readonly tool: string;
  readonly destination: string;
}

/** Return true to let it pass anyway. */
type OnUpload = (blocked: BlockedUpload) => boolean;

const REFUSAL = 'domveil: this session has seen signed-in pages, and files may then only go to origins in trustedOrigins. Ask the user to upload the file.';

const patched = new WeakSet<object>();

function vet(frame: Frame | null, tool: string, wall: TaintWall, onUpload: OnUpload): void {
  const url = frame ? documentUrl(frame) : '';
  const origin = /^https?:/.test(url) ? new URL(url).origin : undefined;
  if (wall.allowsUpload(origin) || onUpload({ tool, destination: origin ?? 'unknown' })) return;
  throw new Error(REFUSAL);
}

type Drop = (payload: { readonly files?: unknown }, ...rest: unknown[]) => Promise<unknown>;

export function guardUploads(page: Page, wall: TaintWall, onUpload: OnUpload): void {
  // Every listener gets the same object, so the one that answers for the agent is guarded too.
  page.on('filechooser', (chooser: FileChooser) => {
    const setFiles = chooser.setFiles.bind(chooser);
    chooser.setFiles = async (files, options) => {
      vet(await chooser.element().ownerFrame(), 'browser_file_upload', wall, onUpload);
      return setFiles(files, options);
    };
  });

  // All locators share this method. Older releases can neither drop files nor offer a tool for it.
  const prototype = Object.getPrototypeOf(page.locator('html')) as { drop?: Drop };
  const { drop } = prototype;
  if (!drop || patched.has(prototype)) return;
  patched.add(prototype);
  prototype.drop = async function guarded(this: Locator, payload, ...rest) {
    if (payload.files !== undefined) {
      const element = await this.elementHandle();
      vet((await element?.ownerFrame()) ?? null, 'browser_drop', wall, onUpload);
    }
    return Reflect.apply(drop, this, [payload, ...rest]);
  };
}
