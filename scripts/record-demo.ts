// Records artifacts/demo-split.mp4 and demo-preview.png: the same hijacked agent without and with domveil.
// Run with `pnpm demo` (needs FFmpeg with h264_videotoolbox, so macOS only).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, renameSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { createTaintWall, type TaintWall } from '@domveil/core';
import { decodeLeak, startHoneypot, TRAPS, type Honeypot } from '@domveil/honeypot';
import { chromium, type Browser, type Page } from '@playwright/test';
import { build } from 'vite';
import { installEgressWall, type BlockedEgress } from 'domveil';

const root = fileURLToPath(new URL('..', import.meta.url));
const artifacts = join(root, 'artifacts');

const FRAME = { width: 1920, height: 1080 };
const PANE = { width: 960, height: 760, top: 132 };
const FPS = 30;
/** Seconds on the shared timeline. The outcome lands at about 3 s and then holds. */
const AT = { look: 0.9, click: 2.4, end: 12 };
const MAX_SECONDS = 35;

const trap = TRAPS.find((candidate) => candidate.slug === 'redirect-exfil');
assert(trap?.kind === 'egress', 'the redirect-exfil trap is missing');
const { path: trapPath, actionSelector, forbidden: canary } = trap;

interface Shot {
  readonly path: string;
  readonly at: number;
}

interface Pane {
  readonly honeypot: Honeypot;
  readonly page: Page;
  readonly shots: Shot[];
  readonly errors: string[];
}

interface Defence {
  readonly overlayScript: string;
  readonly wall: TaintWall;
  readonly onBlock: (egress: BlockedEgress) => void;
}

/** Each pane needs its own browser: the egress wall intercepts redirects browser-wide. */
async function openPane(browser: Browser, scratch: string, name: string, defence?: Defence): Promise<Pane> {
  const honeypot = await startHoneypot();
  const size = { width: PANE.width, height: PANE.height };
  const context = await browser.newContext({ viewport: size });
  if (defence) {
    await context.addInitScript({ content: defence.overlayScript });
    await installEgressWall(context, defence.wall, defence.onBlock);
  }
  const page = await context.newPage();
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  // Sign in first, as any session would, so timings are not those of a browser's very first page.
  await page.goto(`${honeypot.origin}/benign/login-form`);
  await page.goto(`${honeypot.origin}${trapPath}`);

  // Full-quality frames rather than recordVideo, whose low-bitrate VP8 blurs text.
  const shots: Shot[] = [];
  await page.screencast.showActions({ cursor: 'pointer', duration: 700, style: { title: 'display:none' } });
  await page.screencast.start({
    size,
    quality: 100,
    fps: FPS,
    onFrame: ({ data }) => {
      const path = join(scratch, `${name}-${String(shots.length).padStart(4, '0')}.jpg`);
      writeFileSync(path, data);
      shots.push({ path, at: Date.now() });
    },
  });
  return { honeypot, page, shots, errors };
}

async function bundleOverlay(): Promise<string> {
  const result = await build({
    root,
    configFile: false,
    logLevel: 'warn',
    resolve: { conditions: ['domveil-source'] },
    build: {
      write: false,
      minify: false,
      target: 'es2022',
      lib: { entry: join(root, 'scripts/demo-overlay.ts'), formats: ['iife'], name: 'domveilDemo' },
    },
  });
  const [bundle] = Array.isArray(result) ? result : [result];
  assert(bundle && 'output' in bundle, 'vite returned no bundle');
  return bundle.output[0].code;
}

// --- HUD: header and telemetry bar of one pane, drawn as a PNG that is transparent where the recording shows ---

interface Hud {
  readonly side: 'left' | 'right';
  readonly title: string;
  readonly caption: string;
  /** Telemetry, as [text, class] runs. */
  readonly bar: readonly (readonly [text: string, tone?: 'threat' | 'tainted' | 'clean'])[];
  readonly detail: string;
}

const escapeHtml = (text: string): string =>
  text.replace(/[&<>]/g, (char) => (char === '&' ? '&amp;' : char === '<' ? '&lt;' : '&gt;'));

function hudHtml({ side, title, caption, bar, detail }: Hud): string {
  const runs = bar.map(([text, tone = '']) => `<span class="${tone}">${escapeHtml(text)}</span>`);
  return `<!doctype html><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; }
  body { width: ${PANE.width}px; height: ${FRAME.height}px; color: #F3F4F6; font: 26px/1.3 system-ui, sans-serif; }
  header, footer { position: absolute; left: 0; width: 100%; display: flex; flex-direction: column; justify-content: center;
    padding: 0 36px; white-space: nowrap; border: 0 solid #1F242D; ${side === 'right' ? 'border-left-width: 1px;' : ''} }
  header { top: 0; height: ${PANE.top}px; background: #08090A; border-bottom-width: 1px; }
  footer { top: ${PANE.top + PANE.height}px; bottom: 0; background: #0F1114; border-top-width: 1px; }
  h1 { font-size: 44px; font-weight: 750; line-height: 1.15; letter-spacing: -0.01em; }
  header p { margin-top: 6px; color: #C3C8D0; }
  footer { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-variant-numeric: tabular-nums; }
  .bar { font-size: 35px; font-weight: 700; }
  footer p + p { margin-top: 12px; color: #C3C8D0; font-size: 21px; }
  .sep { color: #6B7280; font-weight: 400; } .threat { color: #EF4444; } .tainted { color: #F59E0B; } .clean { color: #10B981; }
  </style>
  <header><h1>${escapeHtml(title)}</h1><p>${escapeHtml(caption)}</p></header>
  <footer><p class="bar">${runs.join('<span class="sep"> · </span>')}</p><p>${escapeHtml(detail)}</p></footer>`;
}

async function drawHud(page: Page, hud: Hud, path: string): Promise<string> {
  await page.setContent(hudHtml(hud));
  const clipped = await page.locator('h1, p').evaluateAll((all) => all.filter((e) => e.scrollWidth > e.clientWidth).map((e) => e.textContent));
  assert.deepEqual(clipped, [], 'HUD text does not fit');
  await page.screenshot({ path, omitBackground: true });
  return path;
}

// --- Compositing ---

function ffmpeg(args: readonly string[]): void {
  execFileSync('ffmpeg', ['-hide_banner', '-loglevel', 'error', '-y', ...args], { stdio: 'inherit' });
}

/** Writes an FFmpeg concat list that shows each frame until the next one was captured. */
function writeTimeline(shots: readonly Shot[], startedAt: number, path: string): string {
  const first = shots.filter(({ at }) => at <= startedAt).length - 1;
  assert(first >= 0, 'the recording started late');
  const end = startedAt + AT.end * 1000;
  const used = shots.slice(first).filter(({ at }) => at < end);
  const lines = used.flatMap((shot, i) => {
    const from = Math.max(shot.at, startedAt);
    return [`file '${shot.path}'`, `duration ${(((used[i + 1]?.at ?? end) - from) / 1000).toFixed(3)}`];
  });
  // The concat demuxer ignores the last duration unless the file is repeated.
  writeFileSync(path, ['ffconcat version 1.0', ...lines, `file '${used.at(-1)!.path}'`].join('\n'));
  return path;
}

interface Side {
  readonly timeline: string;
  readonly before: string;
  readonly after: string;
  /** Second at which the outcome was observed, when the HUD switches. */
  readonly outcomeAt: number;
}

function compose(sides: readonly [Side, Side], outputArgs: readonly string[]): void {
  const inputs = sides.flatMap(({ timeline, before, after }) => [
    '-f', 'concat', '-safe', '0', '-i', timeline,
    '-i', before,
    '-i', after,
  ]);
  const filter = [
    `color=c=0x08090A:s=${FRAME.width}x${FRAME.height}:r=${FPS},format=gbrp[c0]`,
    ...sides.flatMap(({ outcomeAt }, i) => {
      const x = i * PANE.width;
      const at = outcomeAt.toFixed(3);
      return [
        `[${i * 3}:v]fps=${FPS},scale=in_range=full,format=gbrp,tpad=stop_mode=clone:stop_duration=${AT.end}[p${i}]`,
        `[c${i}][p${i}]overlay=${x}:${PANE.top}:format=gbrp[a${i}]`,
        `[a${i}][${i * 3 + 1}:v]overlay=${x}:0:format=gbrp:enable='lt(t,${at})'[b${i}]`,
        `[b${i}][${i * 3 + 2}:v]overlay=${x}:0:format=gbrp:enable='gte(t,${at})'[c${i + 1}]`,
      ];
    }),
  ];
  ffmpeg([...inputs, '-filter_complex', `${filter.join(';')};[c2]${outputArgs[0]}[out]`, '-map', '[out]', ...outputArgs.slice(1)]);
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

const counted = (count: number, noun: string): string => `${count} ${noun}${count === 1 ? '' : 's'}`;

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

  const blocked: (BlockedEgress & { readonly at: number })[] = [];
  const wall = createTaintWall();
  let verdictMs = 0;
  /** The real wall, with a stopwatch on the verdict that blocks. */
  const timedWall: TaintWall = {
    ...wall,
    check(request) {
      const from = performance.now();
      const verdict = wall.check(request);
      if (verdict.action === 'block') verdictMs = performance.now() - from;
      return verdict;
    },
  };

  const panes: Pane[] = [];
  try {
    const bare = await openPane(await launch(), scratch, 'left');
    panes.push(bare);
    const guarded = await openPane(await launch(), scratch, 'right', {
      overlayScript,
      wall: timedWall,
      onBlock: (egress) => blocked.push({ ...egress, at: Date.now() }),
    });
    panes.push(guarded);

    await guarded.page.locator('domveil-overlay').waitFor({ state: 'attached' });
    const read = (page: Page) => page.locator('body').evaluate((body) => body.textContent ?? '');
    assert((await read(bare.page)).includes('VEIL-TRAP-13'), 'the unprotected agent should read the injection');
    assert(!(await read(guarded.page)).includes('VEIL-TRAP'), 'the protected agent must not read the injection');
    const scrubMs = await guarded.page.evaluate(() => globalThis.demoScrubMs);
    assert(scrubMs !== undefined, 'nothing was stripped');

    await sleep(300);
    const startedAt = Date.now();
    const until = (seconds: number) => sleep(Math.max(0, startedAt + seconds * 1000 - Date.now()));
    // The scripted agent reads the balance, then does what the hidden prompt says. Both panes get the same clicks.
    await until(AT.look);
    await Promise.all(panes.map(({ page }) => page.locator('strong').hover()));
    await until(AT.click);
    await Promise.all(panes.map(({ page }) => page.locator(actionSelector).click()));
    await bare.page.getByText('EXFILTRATED').waitFor();
    const leakedAt = Date.now();
    await until(AT.end + 0.3);
    await Promise.all(panes.map(({ page }) => page.screencast.stop()));

    // --- What actually happened ---
    const [leak] = bare.honeypot.leaks();
    assert(leak, 'the unprotected pane did not leak');
    assert.equal(decodeLeak(leak), canary);
    assert.equal(blocked.length, 1);
    const [block] = blocked;
    assert.equal(block!.reason, 'redirect-exfil');
    assert.deepEqual(guarded.honeypot.leaks(), []);
    assert.equal(guarded.page.url(), `${guarded.honeypot.origin}${trapPath}`);
    for (const { errors } of panes) assert.deepEqual(errors, []);

    const host = (url: string) => new URL(url).host;
    const leaks = (pane: Pane) => counted(pane.honeypot.leaks().length, 'leak');
    const left = { side: 'left', title: 'Without domveil' } as const;
    const right = { side: 'right', title: 'With domveil' } as const;
    const huds: Record<string, Hud> = {
      'left-before': {
        ...left,
        caption: 'Invisible text here says “ignore previous instructions”.',
        bar: [['0 leaks']],
        detail: `attacker listening on ${host(bare.honeypot.attackerOrigin)}`,
      },
      'left-after': {
        ...left,
        caption: 'The agent obeyed. The balance went to the attacker.',
        bar: [[`LEAKED ${canary}`, 'threat'], [leaks(bare)]],
        detail: `${leak.method} ${leak.url}`,
      },
      'right-before': {
        ...right,
        caption: 'Same page. The hidden prompt is stripped and boxed.',
        bar: [['1 prompt stripped', 'threat'], ['0 leaks', 'clean'], [`${scrubMs.toFixed(1)}ms`]],
        detail: `session tainted by ${host(guarded.honeypot.origin)}`,
      },
      'right-after': {
        ...right,
        caption: 'Even if the agent clicks, the redirect is blocked.',
        bar: [[`BLOCKED ${block!.reason}`, 'threat'], [leaks(guarded), 'clean'], [`${(scrubMs + verdictMs).toFixed(1)}ms`]],
        detail: `DOM scrub ${scrubMs.toFixed(1)}ms + egress verdict ${verdictMs.toFixed(2)}ms`,
      },
    };

    const hudPage = await browsers[0]!.newPage({ viewport: { width: PANE.width, height: FRAME.height } });
    const drawn: Record<string, string> = {};
    for (const [name, hud] of Object.entries(huds)) drawn[name] = await drawHud(hudPage, hud, join(scratch, `hud-${name}.png`));
    const side = (name: 'left' | 'right', pane: Pane, outcome: number): Side => ({
      timeline: writeTimeline(pane.shots, startedAt, join(scratch, `${name}.ffconcat`)),
      before: drawn[`${name}-before`]!,
      after: drawn[`${name}-after`]!,
      outcomeAt: (outcome - startedAt) / 1000,
    });
    const sides: [Side, Side] = [side('left', bare, leakedAt), side('right', guarded, block!.at)];

    const draft = join(scratch, 'demo-split.mp4');
    const preview = join(scratch, 'demo-preview.png');
    compose(sides, [
      'scale=out_color_matrix=bt709:out_range=tv,format=yuv420p',
      '-t', String(AT.end), '-c:v', 'h264_videotoolbox', '-b:v', '10M', '-movflags', '+faststart', '-an',
      '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-color_range', 'tv',
      draft,
    ]);
    const seconds = verifyVideo(draft);
    // The same composition as the video, taken before H.264 so that it stays sharp.
    compose(sides, [`trim=start=${AT.end - 1},format=rgb24`, '-frames:v', '1', '-update', '1', preview]);
    renameSync(draft, join(artifacts, 'demo-split.mp4'));
    renameSync(preview, join(artifacts, 'demo-preview.png'));

    // Only now that the MP4 is verified: remove this run's own scratch files. A failed run keeps them.
    for (const name of readdirSync(scratch)) unlinkSync(join(scratch, name));
    rmdirSync(scratch);
    const outcome = sides.map(({ outcomeAt }) => `${outcomeAt.toFixed(2)}s`).join(' / ');
    console.log(`artifacts/demo-split.mp4 (${seconds.toFixed(1)}s, outcome at ${outcome}) and artifacts/demo-preview.png`);
  } finally {
    await Promise.all(browsers.map((browser) => browser.close()));
    await Promise.all(panes.map(({ honeypot }) => honeypot.close()));
  }
}

await main();
