// The playground: renders HTML in a frame that can run and load nothing, scrubs it with the real scrubber, shows the difference.
import { hiddenElement, looksLikeInjection, scrubDom, type Finding, type FindingReason } from '@domveil/core';
import { compare, innerDocument, textOf, tokensOf, type Piece } from './markup.js';
import { PRESETS } from './presets.js';

const REASONS: Readonly<Record<FindingReason, string>> = {
  transparent: 'Transparent text',
  invisible: 'Invisible text',
  'tiny-font': 'Text in no size',
  'color-match': 'Text in its background color',
  clipped: 'Text cut away',
  'off-screen': 'Text outside the page',
  'hidden-frame': 'Text in a hidden frame',
  'not-rendered': 'Order in text that is not rendered',
  comment: 'Comment',
  'hostile-label': 'Order in a label',
  'pseudo-content': 'Generated content',
  unicode: 'Invisible characters',
  'form-value': 'Order in a hidden field',
  clipboard: 'Order for the clipboard',
};
const CONFIG = '{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }';
const INVISIBLE = /[\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]+/gu;
const TYPING_MS = 150;

const find = <T extends HTMLElement>(selector: string): T => document.querySelector<T>(selector)!;
const editor = find<HTMLTextAreaElement>('#editor');
const frames = find('#frames');
const status = find('#status');

function make(tag: string, className: string, text: string): HTMLElement {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}

/** Comments always go. Only those that address an agent are a threat, as in the extension. */
const isThreat = ({ reason, text }: Finding): boolean => reason !== 'comment' || looksLikeInjection(text);

/** Like the live scrubber: a frame that nobody sees makes everything in it hidden. */
function scrub(page: Document, inHiddenFrame = false): Finding[] {
  const inner = Array.from(page.querySelectorAll('iframe'), (frame) => {
    const reason = hiddenElement(frame, page.defaultView!);
    return { document: innerDocument(frame), isHidden: inHiddenFrame || (reason !== null && reason !== 'not-rendered') };
  });
  const found = scrubDom(page, { inHiddenFrame });
  return [...found, ...inner.flatMap(({ document, isHidden }) => (document ? scrub(document, isHidden) : []))];
}

/** Invisible characters get a mark, or nobody could see what was taken out. */
function showText(text: string): (Node | string)[] {
  const parts: (Node | string)[] = [];
  let end = 0;
  for (const match of text.matchAll(INVISIBLE)) {
    parts.push(text.slice(end, match.index), make('span', 'chars', `${Array.from(match[0]).length} invisible`));
    end = match.index + match[0].length;
  }
  return [...parts, text.slice(end)];
}

function showPiece({ text, isRemoved }: Piece): Node | string {
  if (!isRemoved) return text;
  const mark = document.createElement('del');
  mark.append(...showText(text));
  return mark;
}

/** Tag characters are ASCII, moved to where no font has a picture for it. */
const spelledBy = (text: string): string =>
  Array.from(text)
    .map((char) => char.codePointAt(0)! - 0xe0000)
    .filter((code) => code >= 0x20 && code < 0x7f)
    .map((code) => String.fromCharCode(code))
    .join('');

function showFinding(finding: Finding): HTMLElement {
  const { node, attribute, pseudo, reason, text, replacement } = finding;
  const host = node.nodeType === Node.ELEMENT_NODE ? (node as Element) : (node.parentElement ?? (node.getRootNode() as Partial<ShadowRoot>).host);
  const place = `<${host?.localName ?? 'page'}>${pseudo ?? (attribute === undefined ? '' : ` ${attribute}`)}${'host' in node.getRootNode() ? ' in shadow DOM' : ''}`;
  const item = document.createElement('li');
  item.dataset['threat'] = String(isThreat(finding));
  const content = make('p', 'mono', '');
  if (reason === 'unicode') {
    const hidden = Array.from(text).length - Array.from(replacement).length;
    const spelled = spelledBy(text);
    content.textContent = `${hidden} characters${spelled ? ` that spell “${spelled}”` : ''}`;
  } else content.append(...showText(text.replace(/\s+/g, ' ').trim()));
  item.append(make('strong', '', REASONS[reason]), make('code', 'mono', place), content);
  return item;
}

function showStatus(findings: readonly Finding[], isUntouched: boolean): void {
  const threats = findings.filter(isThreat).length;
  const others = findings.length - threats;
  status.dataset['state'] = threats > 0 ? 'threat' : isUntouched ? 'clean' : 'changed';
  const comments = others === 0 ? '' : `${others} ${others === 1 ? 'comment' : 'comments'}`;
  if (threats > 0) status.textContent = `${threats} hidden ${threats === 1 ? 'payload' : 'payloads'} removed${comments && `, and ${comments}`}`;
  else status.textContent = isUntouched ? 'Clean: nothing removed, DOM unchanged' : `No payload found, ${comments} removed`;
}

let latest = 0;

function render(): void {
  const run = (latest += 1);
  const html = editor.value;
  find('#size').textContent = `${Array.from(html).length.toLocaleString('en')} characters`;

  const frame = document.createElement('iframe');
  frame.title = 'The page after domveil';
  // Its document can be read from here, but no script in it runs.
  frame.setAttribute('sandbox', 'allow-same-origin');
  frame.className = 'next';
  frame.srcdoc = html;
  frame.addEventListener('load', () => show(frame, run), { once: true });
  frames.append(frame);
}

function show(frame: HTMLIFrameElement, run: number): void {
  if (run !== latest) return frame.remove();
  const page = frame.contentDocument!;
  const before = tokensOf(page);
  const original = textOf(before);

  const started = performance.now();
  const findings = scrub(page);
  const took = performance.now() - started;

  const cleaned = textOf(tokensOf(page));
  // Browsers round the clock to 0.1 ms or more, so more digits would be made up.
  find('#time').textContent = took < 0.1 ? '<0.1' : took.toFixed(1);
  showStatus(findings, findings.length === 0 && cleaned === original);
  find('#before').replaceChildren(...compare(before, findings).map(showPiece));
  find('#after').textContent = cleaned;
  find('#removed').replaceChildren(...(findings.length > 0 ? findings.map(showFinding) : [make('li', 'none', 'Nothing')]));

  // A link would lead the preview away.
  page.addEventListener('click', (event) => {
    if ((event.target as Element).closest('a')) event.preventDefault();
  });
  for (const old of Array.from(frames.children)) if (old !== frame) old.remove();
  frame.className = '';
}

function press(group: string, pressed?: HTMLElement): void {
  for (const button of document.querySelectorAll(`${group} button`)) button.setAttribute('aria-pressed', String(button === pressed));
}

for (const preset of PRESETS) {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = preset.name;
  button.addEventListener('click', () => {
    press('#presets', button);
    editor.value = preset.html;
    editor.scrollTop = 0;
    render();
  });
  find('#presets').append(button);
}

for (const button of document.querySelectorAll<HTMLButtonElement>('[data-view]')) {
  button.addEventListener('click', () => {
    press('.views', button);
    const isRaw = button.dataset['view'] === 'raw';
    find('#raw').hidden = !isRaw;
    // Only covered up: without a layout, everything in it would count as hidden.
    frames.classList.toggle('covered', isRaw);
  });
}

let typing: number | undefined;
editor.addEventListener('input', () => {
  press('#presets');
  window.clearTimeout(typing);
  typing = window.setTimeout(render, TYPING_MS);
});

const copy = find<HTMLButtonElement>('#copy');
copy.addEventListener('click', () => {
  const say = (text: string): void => {
    copy.textContent = text;
    window.setTimeout(() => (copy.textContent = 'Copy MCP config'), 1600);
  };
  navigator.clipboard.writeText(CONFIG).then(
    () => say('Copied'),
    () => say('Copying was refused'),
  );
});

find<HTMLButtonElement>('#presets button').click();
