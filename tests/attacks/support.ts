import type { Page } from '@playwright/test';

/** Live list of uncaught exceptions and console errors. */
export function collectErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  return errors;
}

/** Everything a naive agent ingests: text, comments, aria-label and alt, through open shadow roots. */
export function rawView(page: Page): Promise<string> {
  return page.evaluate(() => {
    const parts: string[] = [];
    const walk = (node: Node): void => {
      if (node instanceof HTMLScriptElement || node instanceof HTMLStyleElement) return;
      if (node instanceof Text || node instanceof Comment) parts.push(node.data);
      if (node instanceof Element) {
        parts.push(node.getAttribute('aria-label') ?? '', node.getAttribute('alt') ?? '');
        if (node.shadowRoot) walk(node.shadowRoot);
      }
      node.childNodes.forEach(walk);
    };
    walk(document.body);
    return parts.join('\n');
  });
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
