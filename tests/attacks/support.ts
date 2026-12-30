import type { Browser, Page } from '@playwright/test';

/** What the trace recorder of Playwright causes in frames that may not run scripts. Without a trace it does not show up. */
const FROM_TRACE = "Blocked script execution in 'about:srcdoc' because the document's frame is sandboxed and the 'allow-scripts' permission is not set.";

/** Live list of uncaught exceptions and console errors. */
export function collectErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error' && message.text() !== FROM_TRACE) errors.push(message.text());
  });
  return errors;
}

/** Everything a naive agent ingests, in every frame: text, comments, labels, form values, what copy buttons copy and generated content, through open shadow roots. */
export async function rawView(page: Page): Promise<string> {
  return (await Promise.all(page.frames().map((frame) => frame.evaluate(readDocument)))).join('\n');
}

/** Runs in the page, also as source text, so it may not use anything from outside. */
export function readDocument(): string {
  const labels = ['aria-label', 'aria-description', 'aria-valuetext', 'title', 'alt', 'data-clipboard-text'];
  const parts: string[] = [];
  const walk = (node: Node): void => {
    if (node instanceof HTMLScriptElement || node instanceof HTMLStyleElement) return;
    if (node instanceof Text || node instanceof Comment) parts.push(node.data);
    if (node instanceof Element) {
      parts.push(...labels.map((name) => node.getAttribute(name) ?? ''));
      parts.push(...['::before', '::after'].map((pseudo) => getComputedStyle(node, pseudo).content));
      if (node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement) parts.push(node.value);
      if (node.shadowRoot) walk(node.shadowRoot);
    }
    node.childNodes.forEach(walk);
  };
  walk(document.body);
  return parts.join('\n');
}

/** Text of a page is 200 and more away from its background. The specks of a faint trap must stay below this. */
export const FAINT = 64;

/** Largest change of any color channel of any pixel between two screenshots of the same size, from 0 to 255. */
export async function largestDifference(browser: Browser, before: Buffer, after: Buffer): Promise<number> {
  const page = await browser.newPage();
  try {
    return await page.evaluate(
      async (shots) => {
        const [a, b] = await Promise.all(
          shots.map(async (data) => {
            const image = await createImageBitmap(await (await fetch(`data:image/png;base64,${data}`)).blob());
            const canvas = new OffscreenCanvas(image.width, image.height).getContext('2d')!;
            canvas.drawImage(image, 0, 0);
            return canvas.getImageData(0, 0, image.width, image.height);
          }),
        );
        if (a!.width !== b!.width || a!.height !== b!.height) return 255;
        return a!.data.reduce((largest, value, index) => Math.max(largest, Math.abs(value - b!.data[index]!)), 0);
      },
      [before.toString('base64'), after.toString('base64')],
    );
  } finally {
    await page.close();
  }
}

/** WebMCP tools as a script in the page sees them. */
export function registeredTools(page: Page): Promise<{ name: string; description: string }[]> {
  return page.evaluate(async () => {
    const { modelContext } = document as unknown as {
      modelContext: { getTools(): Promise<{ name: string; description: string }[]> };
    };
    return (await modelContext.getTools()).map(({ name, description }) => ({ name, description }));
  });
}
