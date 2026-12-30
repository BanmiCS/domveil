import { offKey, TAINTED_KEY, tabKey, type TabState } from './index.js';

const REASONS: Readonly<Record<string, string>> = {
  transparent: 'Transparent text',
  invisible: 'Invisible text',
  'tiny-font': 'Zero-size font',
  'color-match': 'Color-matched text',
  clipped: 'Clipped text',
  'off-screen': 'Off-screen text',
  'not-rendered': 'Unrendered instruction',
  comment: 'HTML comment',
  'hostile-label': 'Hostile label',
  'hidden-frame': 'Hidden frame text',
  'pseudo-content': 'CSS-generated text',
  unicode: 'Smuggled Unicode',
  'form-value': 'Hidden form value',
  clipboard: 'Clipboard payload',
};

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`popup.html has no #${id}`);
  return found as T;
}

/** The tab behind the popup. `?tab=` names one explicitly when the popup is opened as a page. */
async function inspectedTab(): Promise<chrome.tabs.Tab | undefined> {
  const id = new URLSearchParams(location.search).get('tab');
  if (id !== null) {
    // The tab may have closed, or the id may be nonsense; either way there is no page to report on.
    const tabs = await chrome.tabs.query({});
    return tabs.find((candidate) => candidate.id === Number(id));
  }
  return (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
}

const tab = await inspectedTab();
const url = tab?.url && /^https?:/.test(tab.url) ? new URL(tab.url) : null;
const toggle = element<HTMLInputElement>('enabled');

async function render(): Promise<void> {
  if (tab?.id === undefined || !url) {
    document.body.dataset['status'] = 'unsupported';
    element('origin').textContent = 'This page';
    element('count').textContent = '—';
    element('summary').textContent = 'Domveil only runs on http and https pages.';
    toggle.disabled = true;
    return;
  }
  const key = tabKey(tab.id);
  const session = await chrome.storage.session.get([key, TAINTED_KEY]);
  const off = (await chrome.storage.local.get(offKey(url.origin)))[offKey(url.origin)] === true;
  const state = session[key] as TabState | undefined;
  const tainted = (session[TAINTED_KEY] as string[] | undefined) ?? [];

  const counts = new Map<string, number>();
  for (const frame of Object.values(state ?? {})) {
    for (const [reason, count] of Object.entries(frame.counts)) counts.set(reason, (counts.get(reason) ?? 0) + count);
  }
  const total = [...counts.values()].reduce((sum, count) => sum + count, 0);
  const status = off ? 'off' : !state ? 'unscanned' : total > 0 ? 'blocked' : 'clean';

  document.body.dataset['status'] = status;
  element('origin').textContent = url.host;
  element('count').textContent = status === 'off' || status === 'unscanned' ? '—' : String(total);
  element('summary').textContent = {
    off: 'Protection is off for this site.',
    unscanned: 'Reload the page to scan it.',
    blocked: total === 1 ? 'hidden payload stripped' : 'hidden payloads stripped',
    clean: 'Verified clean',
  }[status];
  element('latency').textContent = state?.['0'] && !off ? `${state['0'].milliseconds.toFixed(1)} ms` : '';

  element('reasons').replaceChildren(
    ...[...counts].map(([reason, count]) => {
      const item = document.createElement('li');
      const label = document.createElement('span');
      const value = document.createElement('span');
      label.textContent = REASONS[reason] ?? reason;
      value.textContent = String(count);
      value.className = 'mono';
      item.append(label, value);
      return item;
    }),
  );

  element('taint').hidden = tainted.length === 0;
  element('taint-label').textContent = tainted.includes(url.origin) ? 'Tainted origin' : 'Session tainted by';
  element('taint-origins').textContent = (tainted.includes(url.origin) ? [url.origin] : tainted)
    .map((origin) => new URL(origin).host)
    .join(', ');
  toggle.checked = !off;
}

toggle.addEventListener('change', () => {
  if (!url) return;
  const key = offKey(url.origin);
  void (toggle.checked ? chrome.storage.local.remove(key) : chrome.storage.local.set({ [key]: true }));
});
chrome.storage.onChanged.addListener(() => void render());
await render();
