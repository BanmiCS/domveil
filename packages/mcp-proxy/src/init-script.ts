// Browser side, loaded with `--init-script`: runs in every frame before page scripts.
import { createLiveScrubber, webmcpGuard } from '@veil-mcp/core';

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

// --- Hidden text ---

let closedRoots: WeakRef<ShadowRoot>[] = [];

const scrubber = createLiveScrubber({
  closedRoots: () => {
    closedRoots = closedRoots.filter((ref) => ref.deref() !== undefined);
    return closedRoots.flatMap((ref) => ref.deref() ?? []).filter((root) => root.isConnected);
  },
  onRoot: (root) => {
    vetFormTools(root);
    if (root === document) vetPolyfills();
  },
});

Element.prototype.attachShadow = new Proxy(Element.prototype.attachShadow, {
  apply(attachShadow, host: Element, args: [ShadowRootInit]) {
    const root = Reflect.apply(attachShadow, host, args);
    if (root.mode === 'closed') closedRoots.push(new WeakRef(root));
    scrubber.observe(root);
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

scrubber.start();
