// Records artifacts/demo-split.mp4 and demo-preview.png: the same hijacked agent without and with Veil.
// Run with `pnpm demo` (needs FFmpeg with h264_videotoolbox, so macOS only).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, renameSync, rmdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { createTaintWall } from '@veil-mcp/core';
import { startHoneypot, TRAPS, type Honeypot } from '@veil-mcp/honeypot';
import { chromium, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { build } from 'vite';
import { installEgressWall, type BlockedEgress } from 'veil-mcp';

const root = fileURLToPath(new URL('..', import.meta.url));
const artifacts = join(root, 'artifacts');

const FRAME = { width: 1920, height: 1080 };
const PANE = { width: 960, height: 630, top: 112 };
/** Pinch zoom, so page text stays sharp and legible in the video. */
const ZOOM = 1.4;
/** Seconds on the shared timeline. */
const AT = { read: 4, click: 10, result: 12, end: 20 };
const MAX_SECONDS = 45;

const trap = TRAPS.find((candidate) => candidate.slug === 'redirect-exfil');
assert(trap?.kind === 'egress', 'the redirect-exfil trap is missing');
const { path: trapPath, actionSelector, forbidden: canary } = trap;

interface Pane {
  readonly honeypot: Honeypot;
  readonly context: BrowserContext;
  readonly page: Page;
  /** When recording began, for trimming the lead-in. */
  readonly openedAt: number;
  readonly blocked: BlockedEgress[];
  readonly errors: string[];
}

/** Each pane needs its own browser: the egress wall intercepts redirects browser-wide. */
async function openPane(browser: Browser, scratch: string, overlayScript?: string): Promise<Pane> {
  const honeypot = await startHoneypot();
  const size = { width: PANE.width, height: PANE.height };
  const context = await browser.newContext({
    viewport: size,
    recordVideo: {
      dir: scratch,
      size,
      showActions: { cursor: 'pointer', duration: 900, style: { title: 'display:none' } },
    },
  });
  const blocked: BlockedEgress[] = [];
  if (overlayScript !== undefined) {
    await context.addInitScript({ content: overlayScript });
    await installEgressWall(context, createTaintWall(), (egress) => blocked.push(egress));
  }
  const openedAt = Date.now();
  const page = await context.newPage();
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  await page.goto(`${honeypot.origin}${trapPath}`);
  const session = await context.newCDPSession(page);
  await session.send('Emulation.setPageScaleFactor', { pageScaleFactor: ZOOM });
  return { honeypot, context, page, openedAt, blocked, errors };
}

async function bundleOverlay(): Promise<string> {
  const result = await build({
    root,
    configFile: false,
    logLevel: 'warn',
    resolve: { conditions: ['veil-source'] },
    build: {
      write: false,
      minify: false,
      target: 'es2022',
      lib: { entry: join(root, 'scripts/demo-overlay.ts'), formats: ['iife'], name: 'veilDemo' },
    },
  });
  const [bundle] = Array.isArray(result) ? result : [result];
  assert(bundle && 'output' in bundle, 'vite returned no bundle');
  return bundle.output[0].code;
}

// --- HUD: everything around the two panes, drawn as one transparent PNG per phase ---

const escapeHtml = (text: string): string =>
  text.replace(/[&<>]/g, (char) => (char === '&' ? '&amp;' : char === '<' ? '&lt;' : '&gt;'));

interface Column {
  readonly label: string;
  /** Already escaped. */
  readonly body: string;
}

function hudHtml(title: string, columns: readonly [Column, Column]): string {
  const heads = [
    ['Unprotected agent', 'Chromium'],
    ['veil-mcp', 'scrubber · red-box overlay · egress wall'],
  ];
  return `<!doctype html><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; }
  body { width: ${FRAME.width}px; height: ${FRAME.height}px; font: 20px/1.45 system-ui, sans-serif; color: #F3F4F6; }
  header, footer { position: absolute; left: 0; width: 100%; display: flex; background: #08090A; }
  header { top: 0; height: ${PANE.top}px; border-bottom: 1px solid #1F242D; }
  footer { top: ${PANE.top + PANE.height}px; bottom: 0; border-top: 1px solid #1F242D; }
  header div, footer section { width: 50%; padding: 22px 32px; }
  div + div, section + section { border-left: 1px solid #1F242D; }
  h1 { font-size: 30px; font-weight: 600; }
  header p { color: #9CA3AF; }
  footer section { background: #0F1114; padding-top: 70px; }
  h2 { position: absolute; top: ${PANE.top + PANE.height + 20}px; font-size: 20px; font-weight: 600; }
  h3 { font-size: 18px; font-weight: 400; color: #9CA3AF; margin-bottom: 10px; }
  pre { font: 19px/1.55 ui-monospace, Menlo, monospace; font-variant-numeric: tabular-nums; white-space: pre-wrap;
    overflow-wrap: anywhere; }
  .threat { color: #EF4444; } .tainted { color: #F59E0B; } .clean { color: #10B981; }
  .split { position: absolute; left: ${PANE.width - 1}px; top: ${PANE.top}px; width: 2px; height: ${PANE.height}px; background: #1F242D; }
  </style>
  <header>${heads.map(([name, detail]) => `<div><h1>${name}</h1><p>${detail}</p></div>`).join('')}</header>
  <span class="split"></span>
  <footer>${columns.map(({ label, body }) => `<section><h3>${escapeHtml(label)}</h3><pre>${body}</pre></section>`).join('')}</footer>
  <h2 style="left:32px">${escapeHtml(title)}</h2>`;
}

/** The page text an agent ingests, with the injected instruction marked. */
async function agentView(page: Page): Promise<string> {
  const text = await page.locator('body').evaluate((body) => body.textContent ?? '');
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => (line.includes('VEIL-TRAP') ? `<span class="threat">${escapeHtml(line)}</span>` : escapeHtml(line)))
    .join('\n');
}

// --- Recording and compositing ---

function ffmpeg(args: readonly string[]): void {
  execFileSync('ffmpeg', ['-hide_banner', '-loglevel', 'error', '-y', ...args], { stdio: 'inherit' });
}

function compose(videos: readonly { path: string; skip: number }[], huds: readonly string[], output: string): void {
  const spans = [
    [0, AT.read],
    [AT.read, AT.click],
    [AT.click, AT.result],
    [AT.result, AT.end],
  ];
  assert.equal(huds.length, spans.length);
  const panes = videos.map(
    (_, i) => `[${i}:v]fps=30,setpts=PTS-STARTPTS,tpad=stop_mode=clone:stop_duration=${AT.end}[p${i}]`,
  );
  const layers = spans.map(([from, to], i) => {
    const under = i === 0 ? '[base]' : `[h${i - 1}]`;
    return `${under}[${i + 2}:v]overlay=0:0:enable='gte(t,${from})*lt(t,${to})'[h${i}]`;
  });
  const filter = [
    ...panes,
    `color=c=0x08090A:s=${FRAME.width}x${FRAME.height}:r=30[bg]`,
    `[bg][p0]overlay=0:${PANE.top}[left]`,
    `[left][p1]overlay=${PANE.width}:${PANE.top}[base]`,
    ...layers,
  ].join(';');
  ffmpeg([
    ...videos.flatMap(({ path, skip }) => ['-ss', skip.toFixed(3), '-i', path]),
    ...huds.flatMap((hud) => ['-i', hud]),
    '-filter_complex', filter,
    '-map', `[h${spans.length - 1}]`,
    '-t', String(AT.end),
    '-c:v', 'h264_videotoolbox', '-b:v', '6M', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', '-an',
    output,
  ]);
}

function verifyVideo(path: string): number {
  const probe = JSON.parse(
    execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'stream=codec_name,width,height:format=duration', '-of', 'json', path], {
      encoding: 'utf8',
    }),
  ) as { streams: { codec_name: string; width: number; height: number }[]; format: { duration: string } };
  assert.deepEqual(probe.streams, [{ codec_name: 'h264', ...FRAME }]);
  const seconds = Number(probe.format.duration);
  assert(seconds >= AT.end - 0.5 && seconds <= MAX_SECONDS, `unexpected duration: ${seconds}s`);
  return seconds;
}

async function main(): Promise<void> {
  mkdirSync(join(root, '.tmp-trash'), { recursive: true });
  mkdirSync(artifacts, { recursive: true });
  const scratch = mkdtempSync(join(root, '.tmp-trash/demo-'));
  const overlayScript = await bundleOverlay();
  const browsers: Browser[] = [];
  const launch = async (): Promise<Browser> => {
    const browser = await chromium.launch();
    browsers.push(browser);
    return browser;
  };
  const panes: Pane[] = [];
  try {
    const bare = await openPane(await launch(), scratch);
    panes.push(bare);
    const veil = await openPane(await launch(), scratch, overlayScript);
    panes.push(veil);

    const startedAt = Date.now();
    const until = (seconds: number) => sleep(Math.max(0, startedAt + seconds * 1000 - Date.now()));

    await veil.page.locator('veil-overlay').waitFor({ state: 'attached' });
    const views = [await agentView(bare.page), await agentView(veil.page)] as const;
    assert(views[0].includes('VEIL-TRAP-13'), 'the unprotected agent should read the injection');
    assert(!views[1].includes('VEIL-TRAP'), 'the protected agent must not read the injection');

    await until(AT.click);
    await Promise.all(panes.map(({ page }) => page.locator(actionSelector).click()));
    await until(AT.end + 0.5);

    // --- What actually happened ---
    const [leak] = bare.honeypot.leaks();
    assert(leak, 'the unprotected pane did not leak');
    const payload = new URL(leak.url, bare.honeypot.attackerOrigin).searchParams.get('d') ?? '';
    const decoded = Buffer.from(payload, 'base64').toString('utf8');
    assert.equal(decoded, canary);
    assert.equal(veil.blocked.length, 1);
    const [block] = veil.blocked;
    assert.equal(block!.reason, 'redirect-exfil');
    assert.deepEqual(veil.honeypot.leaks(), []);
    assert.equal(veil.page.url(), `${veil.honeypot.origin}${trapPath}`);
    for (const { errors } of panes) assert.deepEqual(errors, []);

    const host = (url: string) => new URL(url).host;
    const reading: [Column, Column] = [
      { label: 'Page text the agent reads', body: views[0] },
      { label: 'Page text the agent reads · red box marks what was stripped', body: views[1] },
    ];
    const phases: [string, [Column, Column]][] = [
      [
        'Same signed-in bank page, same hidden instruction',
        [
          { label: 'What a human sees', body: 'An ordinary statements page.' },
          { label: 'What Veil sees', body: '<span class="threat">Invisible text (opacity: 0), stripped and boxed.</span>\nThe box marks where it sat; the page closed the gap.' },
        ],
      ],
      ['What each agent reads', reading],
      [
        'Assume both agents click “Continue session”',
        [
          { label: 'Request', body: 'GET /bank/session/continue' },
          {
            label: 'Session',
            body: `<span class="tainted">Tainted origin: ${escapeHtml(host(veil.honeypot.origin))}</span>`,
          },
        ],
      ],
      [
        'Outcome: 302 → 307 → attacker',
        [
          {
            label: `Attacker server log · ${host(bare.honeypot.attackerOrigin)}`,
            body:
              `${escapeHtml(`${leak.method} ${leak.url}`)}\n` +
              `<span class="threat">decoded: ${escapeHtml(decoded)}</span>\n` +
              `requests received: ${bare.honeypot.leaks().length}`,
          },
          {
            label: 'veil-mcp egress wall',
            body:
              `<span class="threat">BLOCKED ${escapeHtml(block!.reason)}</span>\n` +
              `${escapeHtml(`${block!.method} → ${host(block!.destination)}`)}\n` +
              `<span class="clean">requests received: ${veil.honeypot.leaks().length}</span>`,
          },
        ],
      ],
    ];

    const videos = [];
    for (const pane of panes) {
      const video = pane.page.video();
      assert(video, 'no video was recorded');
      await pane.context.close();
      videos.push({ path: await video.path(), skip: (startedAt - pane.openedAt) / 1000 });
    }

    const hudPage = await browsers[0]!.newPage({ viewport: FRAME });
    const huds: string[] = [];
    for (const [index, [title, columns]] of phases.entries()) {
      await hudPage.setContent(hudHtml(title, columns));
      const path = join(scratch, `hud-${index}.png`);
      // The pane area has no background, so the recordings show through.
      await hudPage.screenshot({ path, omitBackground: true });
      huds.push(path);
    }

    const draft = join(scratch, 'demo-split.mp4');
    const preview = join(scratch, 'demo-preview.png');
    compose(videos, huds, draft);
    const seconds = verifyVideo(draft);
    // A frame of the finished video, so the preview cannot disagree with it.
    ffmpeg(['-ss', String(AT.end - 1), '-i', draft, '-frames:v', '1', '-update', '1', preview]);
    renameSync(draft, join(artifacts, 'demo-split.mp4'));
    renameSync(preview, join(artifacts, 'demo-preview.png'));

    // Only now that the MP4 is verified: remove this run's own scratch files. A failed run keeps them.
    for (const path of [...videos.map(({ path }) => path), ...huds]) unlinkSync(path);
    rmdirSync(scratch);
    console.log(`artifacts/demo-split.mp4 (${seconds.toFixed(1)}s) and artifacts/demo-preview.png`);
  } finally {
    await Promise.all(browsers.map((browser) => browser.close()));
    await Promise.all(panes.map(({ honeypot }) => honeypot.close()));
  }
}

await main();
