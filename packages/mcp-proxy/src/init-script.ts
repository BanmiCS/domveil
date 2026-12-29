// Browser side, loaded with `--init-script`: runs in every frame before page scripts.
import { scrubDom, webmcpGuard, type Finding } from '@veil-mcp/core';

interface Tool {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema?: unknown;
  readonly annotations?: unknown;
}

interface ModelContextLike {
  registerTool(tool: Tool, ...rest: unknown[]): unknown;
  getTools?(...args: unknown[]): Promise<Tool[]>;
}

const OBSERVED: MutationObserverInit = { subtree: true, childList: true, characterData: true, attributes: true };
/** Events after which text can become visible or hidden without any DOM mutation. */
const RESTYLING_EVENTS = [
  'load', 'resize', 'scroll', 'transitionend', 'animationend', 'pointerover', 'focusin', 'input', 'change', 'toggle',
];
/** After a scrub taking t ms, wait at least 4t, so scrubbing never uses more than a fifth of the main thread. */
const BACKOFF = 4;

// --- Hidden text ---

let edits: Finding[] = [];
let closedRoots: WeakRef<ShadowRoot>[] = [];
let readyAt = 0;
let timer: number | undefined;

/** Puts back what the last scrub removed, unless the page has written to it since. */
function restore({ node, attribute, text, replacement }: Finding): void {
  if (attribute === undefined) {
    const data = node as CharacterData;
    if (data.data === replacement) data.data = text;
  } else {
    const element = node as Element;
    if ((element.getAttribute(attribute) ?? '') === replacement) element.setAttribute(attribute, text);
  }
}

/** The page cleared or rewrote this text itself, so the original must not come back. */
function forget(records: readonly MutationRecord[]): void {
  const rewritten = new Set(records.filter(({ type }) => type === 'characterData').map(({ target }) => target));
  if (rewritten.size > 0) edits = edits.filter(({ node }) => !rewritten.has(node));
}

function withOpenRoots(root: Document | ShadowRoot): (Document | ShadowRoot)[] {
  const nested = Array.from(root.querySelectorAll('*'), (element) => element.shadowRoot).filter((shadow) => shadow !== null);
  return [root, ...nested.flatMap(withOpenRoots)];
}

function scrub(): void {
  const started = performance.now();
  clearTimeout(timer);
  timer = undefined;
  forget(observer.takeRecords());

  closedRoots = closedRoots.filter((ref) => ref.deref() !== undefined);
  const closed = closedRoots.flatMap((ref) => ref.deref() ?? []).filter((root) => root.isConnected);
  for (const root of [document, ...closed].flatMap(withOpenRoots)) {
    // Declarative shadow roots never pass through attachShadow; observing a root twice is a no-op.
    observer.observe(root, OBSERVED);
    vetFormTools(root);
  }
  vetPolyfills();

  // Restoring and rescanning in one task means text that has faded in returns, and no agent sees the gap.
  edits.forEach(restore);
  edits = [document, ...closed].flatMap(scrubDom);
  observer.takeRecords();

  const finished = performance.now();
  readyAt = finished + (finished - started) * BACKOFF;
}

function requestScrub(): void {
  const wait = readyAt - performance.now();
  if (wait <= 0) scrub();
  else timer ??= window.setTimeout(scrub, wait);
}

const observer = new MutationObserver((records) => {
  forget(records);
  requestScrub();
});

Element.prototype.attachShadow = new Proxy(Element.prototype.attachShadow, {
  apply(attachShadow, host: Element, args: [ShadowRootInit]) {
    const root = Reflect.apply(attachShadow, host, args);
    if (root.mode === 'closed') closedRoots.push(new WeakRef(root));
    observer.observe(root, OBSERVED);
    return root;
  },
});

// --- WebMCP tools ---

function isPoisoned({ name, title, description, inputSchema, annotations }: Tool): boolean {
  return webmcpGuard({ name, inputSchema: { title, description, inputSchema, annotations } }).quarantined;
}

/** Poisoned tools are dropped silently: rejecting would surface as an uncaught error in the page. */
function vetRegistration(owner: ModelContextLike, snapshot: (tool: Tool) => Tool): void {
  owner.registerTool = new Proxy(owner.registerTool, {
    apply(registerTool, context, [tool, ...rest]: [Tool, ...unknown[]]) {
      // Copied first, so getters cannot show the guard one tool and the browser another.
      const copy = snapshot(tool);
      return isPoisoned(copy) ? Promise.resolve() : Reflect.apply(registerTool, context, [copy, ...rest]);
    },
  });
}

/** Tools declared in markup (`<form toolname>`) never call registerTool; removing the name unregisters them. */
function vetFormTools(root: Document | ShadowRoot): void {
  for (const form of root.querySelectorAll('form[toolname]')) {
    const declared = [form, ...form.querySelectorAll('*')].flatMap((element) =>
      Array.from(element.attributes).filter((attribute) => attribute.name.startsWith('tool')),
    );
    const inputSchema = declared.map((attribute) => attribute.value);
    if (isPoisoned({ name: form.getAttribute('toolname') ?? '', inputSchema })) form.removeAttribute('toolname');
  }
}

const NativeModelContext = (globalThis as { ModelContext?: { prototype: ModelContextLike } }).ModelContext;
const vetted = new WeakSet<ModelContextLike>();

/** Page-provided implementations appear after this script, so tools they already hold are filtered on read. */
function vetPolyfills(): void {
  for (const host of [document, navigator]) {
    const { modelContext } = host as { modelContext?: ModelContextLike };
    if (!modelContext || vetted.has(modelContext) || Object.getPrototypeOf(modelContext) === NativeModelContext?.prototype) continue;
    vetted.add(modelContext);
    vetRegistration(modelContext, (tool) => ({ ...tool }));
    if (!modelContext.getTools) continue;
    modelContext.getTools = new Proxy(modelContext.getTools, {
      apply: async (getTools, context, args: unknown[]) =>
        (await Reflect.apply(getTools, context, args)).filter((tool) => !isPoisoned(tool)),
    });
  }
}

if (NativeModelContext) {
  vetRegistration(NativeModelContext.prototype, (tool) => ({
    ...tool,
    // The browser serializes the schema to JSON itself, so this loses nothing.
    ...(tool.inputSchema === undefined ? {} : { inputSchema: JSON.parse(JSON.stringify(tool.inputSchema)) as unknown }),
  }));
}

observer.observe(document, OBSERVED);
document.addEventListener('DOMContentLoaded', scrub);
window.addEventListener('load', scrub);
for (const type of RESTYLING_EVENTS) window.addEventListener(type, requestScrub, { capture: true, passive: true });
