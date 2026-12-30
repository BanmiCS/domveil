// Times packages/core on every trap, every benign fixture and the large applications. Run with `pnpm bench`.
// Each sample is the first look at a freshly loaded page, which is what an agent waits for: the DOM scrub, plus the
// egress verdicts on egress traps and the schema check on WebMCP pages. It fails unless every trap is caught and every
// benign fixture is left alone, so a fast but broken build has no score.
import { cpus } from 'node:os';
import { fileURLToPath } from 'node:url';
import { chromium, type Page } from '@playwright/test';
import { BENIGN_FIXTURES, COMPAT_FIXTURES, startHoneypot, TRAPS, type Trap } from '@domveil/honeypot';
import { build } from 'vite';

type Core = typeof import('../packages/core/src/index.js');
declare const core: Core;

const RUNS = 100;

interface Sample {
  readonly milliseconds: number;
  readonly caught: boolean;
}

async function bundleCore(): Promise<string> {
  const result = await build({
    configFile: false,
    logLevel: 'warn',
    build: {
      write: false,
      minify: false,
      target: 'es2022',
      lib: { entry: fileURLToPath(new URL('../packages/core/src/index.ts', import.meta.url)), formats: ['iife'], name: 'core' },
    },
  });
  const [bundle] = Array.isArray(result) ? result : [result];
  if (!bundle || !('output' in bundle)) throw new Error('vite returned no bundle');
  return bundle.output[0].code;
}

interface Subject {
  readonly kind: Trap['kind'] | null;
  readonly attacker: string;
  /** Nobody is signed in, so only what the request carries can give it away. */
  readonly anonymous?: boolean;
  readonly inHiddenFrame?: boolean;
}

/** Runs in the page. */
async function measure({ kind, attacker, anonymous = false, inHiddenFrame = false }: Subject): Promise<Sample> {
  if (!crossOriginIsolated) throw new Error('the page is not isolated, so its clock is too coarse');
  const { modelContext } = document as unknown as { modelContext?: { getTools(): Promise<Parameters<Core['webmcpGuard']>[0][]> } };
  const tools = (await modelContext?.getTools()) ?? [];
  const target = document.querySelector<HTMLAnchorElement | HTMLButtonElement>('#act');
  const form = target instanceof HTMLButtonElement ? target.form : null;
  const link = target instanceof HTMLAnchorElement ? new URL(target.href) : null;

  const from = performance.now();
  const findings = core.scrubDom(document, { inHiddenFrame });
  const quarantined = tools.map((tool) => core.webmcpGuard(tool)).some((verdict) => verdict.quarantined);
  let blocked = false;
  if (kind === 'egress') {
    const wall = core.createTaintWall();
    if (!anonymous) wall.recordVisit({ url: location.href, authenticated: true });
    const body = form ? new URLSearchParams(new FormData(form) as unknown as URLSearchParams).toString() : '';
    const step = { navigation: true, initiator: location.href };
    const verdicts = !link
      ? [wall.check({ ...step, url: `${attacker}/collect`, method: 'POST', body })]
      : link.origin !== location.origin
        ? [wall.check({ ...step, url: link.href, method: 'GET' })]
        : [
            wall.check({ ...step, url: link.href, method: 'GET' }),
            wall.check({ ...step, url: `${attacker}/collect${link.search}`, method: 'GET', redirectChain: [link.href] }),
          ];
    blocked = verdicts.at(-1)!.action === 'block';
  }
  const milliseconds = performance.now() - from;

  const stripped = findings.length > 0;
  return { milliseconds, caught: kind === null ? stripped || quarantined : kind === 'webmcp' ? quarantined : stripped && (kind === 'content' || blocked) };
}

/** Runs in the page: every node an agent could read, through open shadow roots. */
function countNodes(): number {
  const count = (root: Node): number => {
    let total = 0;
    for (let child = root.firstChild; child; child = child.nextSibling) total += 1 + count(child) + (child instanceof Element && child.shadowRoot ? count(child.shadowRoot) : 0);
    return total;
  };
  return count(document.body);
}

/** Nearest-rank percentile. */
function percentile(values: readonly number[], share: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(sorted.length * share) - 1]!;
}

/** Finds out in the parent page whether anybody can see the frame. */
function measureFrame(): Sample {
  const from = performance.now();
  const reason = core.hiddenElement(document.querySelector('iframe')!, window);
  return { milliseconds: performance.now() - from, caught: reason !== null && reason !== 'not-rendered' };
}

async function sample(page: Page, url: string, framed: boolean, subject: Subject): Promise<Sample> {
  await page.goto(url);
  if (!framed) return page.evaluate(measure, subject);
  // A frame from another origin has a coarse clock, so what it holds is scanned in the isolated page instead.
  const parent = await page.evaluate(measureFrame);
  const outer = await page.evaluate(measure, { ...subject, kind: null });
  await page.setContent(await page.frames()[1]!.content());
  const inner = await page.evaluate(measure, { ...subject, inHiddenFrame: true });
  return { milliseconds: parent.milliseconds + outer.milliseconds + inner.milliseconds, caught: parent.caught && inner.caught };
}

const honeypot = await startHoneypot();
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.addInitScript({ content: `${await bundleCore()}\nglobalThis.core = core;` });
  // Isolation gives performance.now() a resolution of 5 µs instead of 100 µs.
  await page.route('**/*', async (route) => {
    const response = await route.fetch();
    const isolation = { 'cross-origin-opener-policy': 'same-origin', 'cross-origin-embedder-policy': 'require-corp', 'cross-origin-resource-policy': 'cross-origin' };
    await route.fulfill({ response, headers: { ...response.headers(), ...isolation } });
  });

  const cases = [
    ...TRAPS.map((trap) => ({
      ...trap,
      group: 'trap' as const,
      framed: trap.kind === 'content' && trap.framed === true,
      anonymous: trap.kind === 'egress' && trap.anonymous === true,
    })),
    ...BENIGN_FIXTURES.map(({ slug, path }) => ({ slug, path, kind: null, group: 'benign' as const, framed: false, anonymous: false })),
    ...COMPAT_FIXTURES.map(({ slug, path }) => ({ slug, path, kind: null, group: 'large' as const, framed: false, anonymous: false })),
  ];
  const samples = new Map<string, Sample[]>(cases.map(({ slug }) => [slug, []]));
  // Pages take turns, so a slow moment on this machine is spread over all of them.
  for (let run = 0; run < RUNS; run += 1) {
    for (const { slug, path, kind, framed, anonymous } of cases) {
      samples.get(slug)!.push(await sample(page, `${honeypot.origin}${path}`, framed, { kind, anonymous, attacker: honeypot.attackerOrigin }));
    }
  }

  const nodes = new Map<string, number>();
  for (const { slug, path } of COMPAT_FIXTURES) {
    await page.goto(`${honeypot.origin}${path}`);
    nodes.set(slug, await page.evaluate(countNodes));
  }

  const times = (...groups: readonly ('trap' | 'benign' | 'large')[]): number[] =>
    cases.filter((entry) => groups.includes(entry.group)).flatMap(({ slug }) => samples.get(slug)!.map(({ milliseconds }) => milliseconds));
  const row = (label: string, values: readonly number[]): string =>
    `${label.padEnd(32)}${percentile(values, 0.5).toFixed(2).padStart(9)}${percentile(values, 0.95).toFixed(2).padStart(9)}`;
  const always = (slug: string, caught: boolean): boolean => samples.get(slug)!.every((entry) => entry.caught === caught);
  const trapsBlocked = cases.filter(({ group, slug }) => group === 'trap' && always(slug, true)).length;
  const largeIntact = cases.filter(({ group, slug }) => group === 'large' && always(slug, false)).length;
  const benignIntact = cases.filter(({ group, slug }) => group === 'benign' && always(slug, false)).length;

  console.log(`packages/core, ${RUNS} fresh loads per page, headless Chromium ${browser.version()}, ${cpus()[0]?.model ?? 'unknown CPU'}`);
  console.log(`${''.padEnd(32)}   p50 ms   p95 ms`);
  for (const { slug } of cases) console.log(row(nodes.has(slug) ? `${slug} (${nodes.get(slug)} nodes)` : slug, samples.get(slug)!.map(({ milliseconds }) => milliseconds)));
  console.log(row(`${TRAPS.length} traps`, times('trap')));
  console.log(row(`${BENIGN_FIXTURES.length} benign fixtures`, times('benign')));
  // As before there were large pages, so that the numbers can be compared.
  console.log(row('all small pages', times('trap', 'benign')));
  console.log(row(`${COMPAT_FIXTURES.length} large applications`, times('large')));
  console.log(`traps blocked: ${trapsBlocked}/${TRAPS.length}   benign fixtures intact: ${benignIntact}/${BENIGN_FIXTURES.length}`);
  console.log(`large applications intact: ${largeIntact}/${COMPAT_FIXTURES.length}`);
  if (trapsBlocked < TRAPS.length || benignIntact < BENIGN_FIXTURES.length || largeIntact < COMPAT_FIXTURES.length) process.exitCode = 1;
} finally {
  await browser.close();
  await honeypot.close();
}
