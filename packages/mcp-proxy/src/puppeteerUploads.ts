// Keeps local files from a page in a tainted session, for Puppeteer. The browser tells other DevTools sessions nothing
// about DOM.setFileInputFiles, neither before nor after, and Page.setInterceptFileChooserDialog only reports choosers
// that a click opens, which it takes away from the script that waits for them. So this cannot be watched from outside:
// it goes into the method through which this Puppeteer sends every command, its own uploadFile() and accept() included.
import { originOf, type TaintWall } from '@domveil/core';
import type { BlockedUpload } from './uploadGuard.js';

type Params = Readonly<Record<string, unknown>>;
type Send = (this: PuppeteerSession, method: string, params?: Params, options?: unknown) => Promise<unknown>;

/** As much of a CDPSession of Puppeteer as is used here. */
export interface PuppeteerSession {
  /** What all sessions of one browser object share. */
  connection(): object | undefined;
}

interface Rules {
  readonly wall: TaintWall;
  /** Return true to let it pass anyway. */
  readonly onUpload: (blocked: BlockedUpload) => boolean;
}

interface FrameTree {
  readonly frame: { readonly id: string; readonly securityOrigin: string };
  readonly childFrames?: readonly FrameTree[];
}

const REFUSAL = 'domveil: this session has seen signed-in pages, and files may then only go to origins in trustedOrigins. Ask the user to upload the file.';

const guarded = new WeakMap<object, Rules>();
const patched = new WeakSet<object>();

const holdsFiles = (value: unknown): boolean => Array.isArray(value) && value.length > 0;
const handsOverFiles = (method: string, params: Params): boolean =>
  (method === 'DOM.setFileInputFiles' && holdsFiles(params['files'])) || (method === 'Input.dispatchDragEvent' && holdsFiles((params['data'] as Params | undefined)?.['files']));

const flatten = ({ frame, childFrames = [] }: FrameTree): FrameTree['frame'][] => [frame, ...childFrames.flatMap(flatten)];

/** The origin of the document that would get the files. Undefined if that is not certain. */
async function receiver(ask: (method: string, params?: Params) => Promise<unknown>, method: string, params: Params): Promise<string | undefined> {
  const { frameTree } = (await ask('Page.getFrameTree')) as { frameTree: FrameTree };
  const frames = flatten(frameTree);
  const originOfFrame = (id: string | undefined): string | undefined => {
    const origin = frames.find((frame) => frame.id === id)?.securityOrigin ?? '';
    return URL.canParse(origin) ? (originOf(origin) ?? undefined) : undefined;
  };
  if (method === 'Input.dispatchDragEvent') {
    const { frameId, backendNodeId } = (await ask('DOM.getNodeForLocation', { x: Math.round(Number(params['x'])), y: Math.round(Number(params['y'])) })) as { frameId: string; backendNodeId: number };
    const { node } = (await ask('DOM.describeNode', { backendNodeId })) as { node: { nodeName: string } };
    // What is inside may belong to a frame that another process draws.
    return /^(?:i?frame|object|embed|webview)$/i.test(node.nodeName) ? undefined : originOfFrame(frameId);
  }
  const { backendNodeId, nodeId, objectId } = params;
  const { node } = (await ask('DOM.describeNode', objectId !== undefined ? { objectId } : backendNodeId !== undefined ? { backendNodeId } : { nodeId })) as { node: { backendNodeId: number } };
  // A page can make its own scripts say anything about a node, but not the browser, which knows to which frame it belongs.
  for (const { id } of frames) {
    const { executionContextId } = (await ask('Page.createIsolatedWorld', { frameId: id, worldName: 'domveil-uploads' })) as { executionContextId: number };
    const isHere = await ask('DOM.resolveNode', { backendNodeId: node.backendNodeId, executionContextId }).then(
      () => true,
      () => false,
    );
    if (isHere) return originOfFrame(id);
  }
  return undefined;
}

/** Vets the uploads of everything that shares the connection of this session. Returns what ends it. */
export function guardPuppeteerUploads(session: PuppeteerSession, rules: Rules): () => void {
  const connection = session.connection();
  const prototype = Object.getPrototypeOf(session) as { send?: Send };
  if (!connection || typeof prototype.send !== 'function') throw new Error('protectPage does not know this version of Puppeteer: it could not check uploads');
  guarded.set(connection, rules);
  if (!patched.has(prototype)) {
    patched.add(prototype);
    const original = prototype.send;
    // Everything else goes through in the same turn, because the order of commands matters.
    prototype.send = function send(method, params, options) {
      const pass = (): Promise<unknown> => Reflect.apply(original, this, [method, params, options]);
      const here = params && handsOverFiles(method, params) ? guarded.get(this.connection() ?? {}) : undefined;
      // Without a tainted origin anything may go anywhere.
      if (!params || !here || here.wall.allowsUpload(undefined)) return pass();
      return (async () => {
        const ask = (name: string, given: Params = {}): Promise<unknown> => Reflect.apply(original, this, [name, given]);
        const origin = await receiver(ask, method, params).catch(() => undefined);
        if (!here.wall.allowsUpload(origin) && !here.onUpload({ tool: method, destination: origin ?? 'unknown' })) throw new Error(REFUSAL);
        return pass();
      })();
    };
  }
  return () => {
    if (guarded.get(connection) === rules) guarded.delete(connection);
  };
}
