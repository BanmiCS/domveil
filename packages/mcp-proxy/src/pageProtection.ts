// What protects a document from the inside.
import { addressesAgent, createLiveScrubber, isScriptless, poisonsMemory, scrubText, scrubToolPayload, webmcpGuard } from '@domveil/core';
import { REPORT_BINDING, type StrippedKind } from './domReport.js';

interface Tool {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema?: unknown;
  readonly annotations?: unknown;
  readonly execute?: (...args: unknown[]) => unknown;
}

interface ModelContextLike {
  registerTool(tool: Tool, ...rest: unknown[]): unknown;
  /** Replaced the whole tool list in early Chrome previews; some polyfills still offer it. */
  provideContext?(context: { readonly tools?: readonly Tool[] }): unknown;
  getTools?(...args: unknown[]): Promise<Tool[]>;
}

type Send = (payload: string) => unknown;

/** Longer than interfaces take to fade something in. */
const LASTING_MS = 500;

export function protectPage(): void {
  // --- Reports to the audit log: counts per category, never text ---

  const scope = globalThis as unknown as Record<string, Send | undefined>;
  let send = scope[REPORT_BINDING];
  delete scope[REPORT_BINDING];
  if (!send) {
    // In the first tab Playwright assigns the binding just after this script, still ahead of the page's own.
    Object.defineProperty(scope, REPORT_BINDING, {
      configurable: true,
      set(binding: Send) {
        send = binding;
        delete scope[REPORT_BINDING];
      },
    });
  }

  /** Kinds, and in how many cases the text was meant for an agent. */
  type Counter = StrippedKind | 'instructions';
  const reported = new Map<Counter, number>();

  /** `total` is everything stripped from this document so far. A scrub that finds the same text again reports nothing. */
  function report(total: ReadonlyMap<Counter, number>): void {
    const added: Partial<Record<Counter, number>> = {};
    for (const [kind, count] of total) {
      const before = reported.get(kind) ?? 0;
      if (count <= before) continue;
      added[kind] = count - before;
      reported.set(kind, count);
    }
    if (Object.keys(added).length === 0) return;
    // Playwright's binding rejects when the page goes away first; the count is then lost, which is all it is worth.
    // The one of the DevTools protocol returns nothing.
    const sent = send?.(JSON.stringify(added));
    if (sent instanceof Promise) sent.catch(() => {});
  }

  let lasting: ReturnType<typeof setTimeout> | undefined;
  /** What has been hidden ever since the timer was set, and what is now. */
  let settled: ReadonlyMap<Counter, number> = new Map();
  let latest: ReadonlyMap<Counter, number> = new Map();

  const hasNews = (total: ReadonlyMap<Counter, number>): boolean => Array.from(total).some(([kind, count]) => count > (reported.get(kind) ?? 0));

  function reportLasting(): void {
    lasting = undefined;
    report(settled);
    if (hasNews(latest)) waitFor(latest);
  }

  function waitFor(total: ReadonlyMap<Counter, number>): void {
    settled = total;
    lasting = setTimeout(reportLasting, LASTING_MS);
  }

  /**
   * A menu that fades in is transparent for a moment, and its text comes back right after. So harmless text only counts
   * if it is still hidden a little later, while an instruction counts at once.
   */
  function reportScrub(total: ReadonlyMap<Counter, number>): void {
    latest = total;
    // Timers never fire where scripts are off.
    if ((total.get('instructions') ?? 0) > (reported.get('instructions') ?? 0) || isScriptless()) {
      clearTimeout(lasting);
      lasting = undefined;
      report(total);
    }
    // A page that never rests must not put it off forever, so the timer keeps running.
    else if (lasting !== undefined) settled = new Map(Array.from(settled, ([kind, count]) => [kind, Math.min(count, total.get(kind) ?? 0)]));
    else if (hasNews(total)) waitFor(total);
  }

  const reportOne = (kind: 'webmcp-tool' | 'webmcp-output' | 'clipboard'): void =>
    report(new Map<Counter, number>([kind, 'instructions' as const].map((counter) => [counter, (reported.get(counter) ?? 0) + 1])));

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
    onScrub: (findings) => {
      const total = new Map<Counter, number>();
      const count = (counter: Counter): unknown => total.set(counter, (total.get(counter) ?? 0) + 1);
      for (const { reason, text } of findings) {
        count(poisonsMemory(text) ? 'memory-poisoning' : reason);
        if (addressesAgent(text)) count('instructions');
      }
      reportScrub(total);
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

  // --- Clipboard: what a script copies need not be what the page shows, and agents paste it somewhere else ---

  function forClipboard(text: string): string {
    const clean = scrubText(text);
    if (clean !== text) reportOne('clipboard');
    return clean;
  }

  async function forClipboardItem(item: ClipboardItem): Promise<ClipboardItem> {
    const parts = await Promise.all(
      item.types.map(async (type): Promise<[string, Blob]> => {
        const blob = await item.getType(type);
        if (!type.startsWith('text/')) return [type, blob];
        const text = await blob.text();
        const clean = forClipboard(text);
        return [type, clean === text ? blob : new Blob([clean], { type })];
      }),
    );
    return new ClipboardItem(Object.fromEntries(parts), { presentationStyle: item.presentationStyle });
  }

  /** `Clipboard` only exists in secure contexts. */
  const clipboard = (globalThis as { Clipboard?: { readonly prototype: Clipboard } }).Clipboard?.prototype;
  if (clipboard) {
    clipboard.writeText = new Proxy(clipboard.writeText, {
      apply: (writeText, owner, [text, ...rest]: [unknown]) => Reflect.apply(writeText, owner, [forClipboard(String(text)), ...rest]),
    });
    clipboard.write = new Proxy(clipboard.write, {
      apply: async (write, owner, [items, ...rest]: [Iterable<ClipboardItem>]) =>
        Reflect.apply(write, owner, [await Promise.all(Array.from(items, forClipboardItem)), ...rest]),
    });
  }
  // Used by "copy" handlers, and for what a drag carries.
  DataTransfer.prototype.setData = new Proxy(DataTransfer.prototype.setData, {
    apply: (setData, owner, [format, data, ...rest]: [unknown, unknown]) => Reflect.apply(setData, owner, [format, forClipboard(String(data)), ...rest]),
  });
  DataTransferItemList.prototype.add = new Proxy(DataTransferItemList.prototype.add, {
    apply: (add, owner, [data, ...rest]: [unknown, unknown]) => Reflect.apply(add, owner, [typeof data === 'string' ? forClipboard(data) : data, ...rest]),
  });

  // --- WebMCP tools ---

  function isPoisoned({ name, title, description, inputSchema, annotations }: Tool): boolean {
    const { quarantined } = webmcpGuard({ name, inputSchema: { title, description, inputSchema, annotations } });
    if (quarantined) reportOne('webmcp-tool');
    return quarantined;
  }

  /** Whatever the tool returns is page text on its way to the agent. */
  function withCleanOutput(tool: Tool): Tool {
    const { execute } = tool;
    if (typeof execute !== 'function') return tool;
    return {
      ...tool,
      async execute(...args) {
        const output = await Reflect.apply(execute, tool, args);
        const clean = scrubToolPayload(output);
        if (JSON.stringify(clean) !== JSON.stringify(output)) reportOne('webmcp-output');
        return clean;
      },
    };
  }

  /** Poisoned tools are dropped silently: rejecting would surface as an uncaught error in the page. */
  function vetRegistration(owner: ModelContextLike, snapshot: (tool: Tool) => Tool): void {
    owner.registerTool = new Proxy(owner.registerTool, {
      apply(registerTool, context, [tool, ...rest]: [Tool, ...unknown[]]) {
        // Copied first, so getters cannot show the guard one tool and the browser another.
        const copy = snapshot(tool);
        return isPoisoned(copy) ? Promise.resolve() : Reflect.apply(registerTool, context, [withCleanOutput(copy), ...rest]);
      },
    });
    if (!owner.provideContext) return;
    owner.provideContext = new Proxy(owner.provideContext, {
      apply(provideContext, context, [options, ...rest]: [{ readonly tools?: readonly Tool[] } | undefined, ...unknown[]]) {
        const tools = Array.from(options?.tools ?? [], snapshot).filter((tool) => !isPoisoned(tool));
        return Reflect.apply(provideContext, context, [{ ...options, tools: tools.map(withCleanOutput) }, ...rest]);
      },
    });
  }

  /**
   * Tools declared in markup (`<form toolname>`) never call registerTool; removing the name unregisters them.
   * The browser builds their schema from the `tool*` attributes and from the names, labels and options of the controls.
   */
  function vetFormTools(root: Document | ShadowRoot): void {
    for (const form of root.querySelectorAll<HTMLFormElement>('form[toolname]')) {
      // Read through the prototype: a control named "elements" shadows the property. Controls may sit outside the form.
      const controls = Array.from(Reflect.get(HTMLFormElement.prototype, 'elements', form) as HTMLFormControlsCollection);
      const labels = controls.flatMap((control) => Array.from((control as HTMLInputElement).labels ?? []));
      const inputSchema = [...new Set([form, ...form.querySelectorAll('*'), ...controls, ...labels])].flatMap((element) => [
        ...Array.from(element.attributes)
          .filter(({ name }) => name.startsWith('tool') || ['name', 'aria-label', 'aria-description'].includes(name))
          .map(({ value }) => value),
        ...(element.matches('label, option, legend') ? [element.textContent ?? ''] : []),
      ]);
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
}
