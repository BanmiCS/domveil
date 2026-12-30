// Keeps local files from a page in a tainted session. Runs in the browser server, the only place that knows for sure
// which frame asks for them.
import type { TaintWall } from '@domveil/core';
import type { BrowserContext, ElementHandle, FileChooser, Frame, Locator, Page } from 'playwright-core';
import { documentUrl } from './egressWall.js';

export interface BlockedUpload {
  readonly tool: string;
  readonly destination: string;
}

/** Return true to let it pass anyway. */
type OnUpload = (blocked: BlockedUpload) => boolean;

const REFUSAL = 'domveil: this session has seen signed-in pages, and files may then only go to origins in trustedOrigins. Ask the user to upload the file.';

const patched = new WeakSet<object>();

export function vet(frame: Frame | null, tool: string, wall: TaintWall, onUpload: OnUpload): void {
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

// --- For scripts, which hand over files without a file chooser ---

interface ContextUploads {
  readonly wall: TaintWall;
  readonly onUpload: OnUpload;
}

const guardedContexts = new WeakMap<BrowserContext, ContextUploads>();

type SetFrameFiles = (this: Frame, selector: string, files: unknown, options?: object) => Promise<void>;
type SetElementFiles = (this: ElementHandle, files: unknown, options?: object) => Promise<void>;

/**
 * Vets every way to upload a file in this context. All of them end in one of three methods that all pages share, and
 * listening for file choosers instead would take them away from the person in front of the browser. Returns what ends it.
 */
export async function guardContextUploads(page: Page, wall: TaintWall, onUpload: OnUpload): Promise<() => void> {
  const context = page.context();
  const own: ContextUploads = { wall, onUpload };
  guardedContexts.set(context, own);

  /** Unset while there is nothing to protect, so that scripts run as they always have. */
  const rulesFor = (owner: Page | undefined): ContextUploads | undefined => {
    const rules = owner && guardedContexts.get(owner.context());
    return rules && rules.wall.taintedOrigins().length > 0 ? rules : undefined;
  };
  const patch = <T extends object, K extends keyof T>(prototype: T, name: K, wrap: (original: T[K]) => T[K]): void => {
    if (patched.has(prototype)) return;
    patched.add(prototype);
    prototype[name] = wrap(prototype[name]);
  };

  patch(Object.getPrototypeOf(page.mainFrame()) as { setInputFiles: SetFrameFiles }, 'setInputFiles', (original) =>
    async function guarded(selector, files, options) {
      const rules = rulesFor(this.page());
      if (!rules) return Reflect.apply(original, this, [selector, files, options]);
      // The selector may lead into another frame, whose page would get the file.
      const element = await this.waitForSelector(selector, { ...options, state: 'attached' });
      vet(await element.ownerFrame(), 'setInputFiles', rules.wall, rules.onUpload);
      return Reflect.apply(original, this, [selector, files, options]);
    },
  );

  const root = await page.evaluateHandle(() => document.documentElement);
  patch(Object.getPrototypeOf(root.asElement()) as { setInputFiles: SetElementFiles }, 'setInputFiles', (original) =>
    async function guarded(files, options) {
      const frame = await this.ownerFrame();
      const rules = rulesFor(frame?.page());
      if (rules) vet(frame, 'setInputFiles', rules.wall, rules.onUpload);
      return Reflect.apply(original, this, [files, options]);
    },
  );
  await root.dispose();

  const locators = Object.getPrototypeOf(page.locator('html')) as { drop: Drop };
  if (typeof locators.drop === 'function') {
    patch(locators, 'drop', (original) =>
      async function guarded(this: Locator, payload, ...rest) {
        const rules = payload.files === undefined ? undefined : rulesFor(this.page());
        if (rules) vet((await (await this.elementHandle())?.ownerFrame()) ?? null, 'drop', rules.wall, rules.onUpload);
        return Reflect.apply(original, this, [payload, ...rest]);
      },
    );
  }
  return () => {
    // Someone may have protected it anew in the meantime.
    if (guardedContexts.get(context) === own) guardedContexts.delete(context);
  };
}
