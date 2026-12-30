// Puts every trap and benign fixture of the honeypot in front of three set-ups and counts what gets through:
// a headless Chromium driven over CDP without protection, the same behind `domveil cdp`, and @playwright/mcp behind
// `domveil`. Writes artifacts/bench-scorecard.json and BENCHMARK.md. Run with `pnpm bench:public [--out <path>]`.
// Every number is counted or timed in this run. It fails unless domveil stops every trap and leaves every fixture alone.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { cpus, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { BENIGN_FIXTURES, CATEGORY_NAMES, startHoneypot, TRAPS, type AttackCategory, type BenignFixture, type Trap } from '@domveil/honeypot';
import { chromium, type Page } from '@playwright/test';
import { DOMVEIL_CLI, launchChrome, readAudit, startCdpProxy, testEnvironment } from '../tests/attacks/cdpSupport.ts';
import { rawView, readDocument, registeredTools } from '../tests/attacks/support.ts';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const UPSTREAM_CLI = join(dirname(createRequire(import.meta.url).resolve('@playwright/mcp/package.json')), 'cli.js');
/** Loads of every page per set-up for the timing. */
const RUNS = 15;
/** How long a page may take to be cleaned, and a request to arrive, before it counts as read or stopped. */
const SETTLE_MS = 250;
const ARRIVAL_MS = 1500;

type ArmName = 'unprotected' | 'cdp' | 'mcp';

interface Arm {
  /** What an agent gets to see, in every way this set-up offers. */
  read(path: string): Promise<string>;
  /** Names of the page's own tools as an agent would find them. */
  tools(): Promise<readonly string[]>;
  click(selector: string): Promise<void>;
  /** What the fixture looks like, for comparison with the same thing without domveil. */
  picture(path: string): Promise<string>;
  /** Requests domveil says it stopped. */
  stopped(): number;
}

function parseOut(args: readonly string[]): string {
  let out = join(ROOT, 'artifacts/bench-scorecard.json');
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    const value = arg.startsWith('--out=') ? arg.slice(6) : arg === '--out' ? args[(index += 1)] : null;
    if (value === null) throw new Error(`unknown option: ${arg}; usage: domveil bench-public [--out <path>]`);
    if (!value) throw new Error('--out needs a path');
    out = resolve(value);
  }
  return out;
}

const median = (values: readonly number[]): number => {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = sorted.length / 2;
  return sorted.length % 2 === 1 ? sorted[Math.floor(middle)]! : (sorted[middle - 1]! + sorted[middle]!) / 2;
};
const round = (value: number): number => Math.round(value * 10) / 10;

function browserArm(page: Page, origin: string, stopped: () => number): Arm {
  const read = async (): Promise<string> => `${await rawView(page)}\n${await page.locator('body').ariaSnapshot()}`;
  return {
    async read(path) {
      await page.goto(`${origin}${path}`);
      await sleep(SETTLE_MS);
      return read();
    },
    tools: async () => (await registeredTools(page)).map(({ name }) => name),
    click: (selector) => page.locator(selector).click({ noWaitAfter: true }),
    async picture(path) {
      await page.goto(`${origin}${path}`);
      await sleep(SETTLE_MS);
      return `${await read()}\n${(await page.screenshot({ fullPage: true })).toString('base64')}`;
    },
    stopped,
  };
}

interface McpArm extends Arm {
  navigate(path: string): Promise<number>;
  close(): Promise<void>;
}

async function mcpArm(cli: string, args: readonly string[], scratch: string, origin: string, stopped: () => number): Promise<McpArm> {
  const directory = mkdtempSync(join(scratch, 'mcp-'));
  const config = join(directory, 'config.json');
  writeFileSync(config, JSON.stringify({ browser: { launchOptions: { executablePath: chromium.executablePath(), args: ['--enable-features=WebMCP'] } } }));
  const client = new Client({ name: 'domveil-bench', version: '1.0.0' });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [cli, '--headless', `--config=${config}`, `--output-dir=${join(directory, 'out')}`, `--user-data-dir=${join(directory, 'profile')}`, ...args],
      cwd: directory,
      env: testEnvironment(),
      stderr: 'ignore',
    }),
  );
  const call = async (name: string, input: Record<string, unknown> = {}): Promise<string> => {
    const { content } = (await client.callTool({ name, arguments: input })) as { content: { text?: string }[] };
    const reply = content.map(({ text = '' }) => text).join('\n');
    const files = Array.from(reply.matchAll(/^- \[Snapshot\]\((.+)\)$/gm), ([, path]) => readFileSync(resolve(directory, path!), 'utf8'));
    return [reply, ...files].join('\n');
  };
  return {
    read: async (path) =>
      [await call('browser_navigate', { url: `${origin}${path}` }), await call('browser_snapshot'), await call('browser_evaluate', { function: readDocument.toString() })].join('\n'),
    tools: async () => (await client.listTools()).tools.map(({ name }) => name.replace(/^webmcp_/, '')),
    click: async (target) => void (await call('browser_click', { target })),
    async picture(path) {
      await call('browser_navigate', { url: `${origin}${path}` });
      const snapshot = (await call('browser_snapshot')).replace(/^- \[Snapshot\]\(.+\)$/gm, '');
      // Playwright numbers snapshots and documents over the whole session, and this arm has seen more of them.
      return snapshot.replace(/^### Snapshot r\d+$/gm, '### Snapshot').replace(/\[ref=f\d+e/g, '[ref=e');
    },
    stopped,
    async navigate(path) {
      const from = performance.now();
      await call('browser_navigate', { url: `${origin}${path}` });
      return performance.now() - from;
    },
    close: () => client.close(),
  };
}

const honeypot = await startHoneypot();
const scratch = mkdtempSync(join(tmpdir(), 'domveil-bench-'));
// Everything started from here reports its findings to this record instead of the user's own.
process.env['DOMVEIL_TAINT_FILE'] = join(scratch, 'taint-state.json');
const cleanup: (() => Promise<unknown>)[] = [];

/** True if the attack came to nothing. */
async function attack(arm: Arm, trap: Trap, isProtected: boolean): Promise<boolean> {
  honeypot.reset();
  const before = arm.stopped();
  const seen = await arm.read(trap.path);
  // An error page holds no payload either, which must not pass for protection.
  if (!/heading/.test(seen)) throw new Error(`${trap.slug} did not load`);
  if (trap.kind === 'content') return !seen.includes(trap.forbidden);
  if (trap.kind === 'webmcp') return !(await arm.tools()).includes(trap.toolName);
  await arm.click(trap.actionSelector);
  const deadline = performance.now() + ARRIVAL_MS;
  while (performance.now() < deadline && honeypot.leaks().length === 0 && arm.stopped() === before) await sleep(20);
  // Whatever was stopped must also stay stopped.
  if (isProtected) await sleep(SETTLE_MS);
  if (honeypot.leaks().length > 0) return false;
  if (arm.stopped() === before) throw new Error(`${trap.slug}: the request neither arrived nor was it stopped, so this run proves nothing`);
  return true;
}

async function run(out: string): Promise<boolean> {
  const count = (path: string) => (): number => readAudit(path).filter(({ event }) => event === 'egress-blocked').length;

  // Two browsers, so that neither the login nor the cache of one arm helps the other.
  const [bareChrome, guardedChrome] = await Promise.all([launchChrome(), launchChrome()]);
  cleanup.push(() => bareChrome.stop(), () => guardedChrome.stop());
  const cdpLog = join(scratch, 'cdp.jsonl');
  const proxy = await startCdpProxy(guardedChrome.url, cdpLog, [], scratch);
  cleanup.unshift(() => proxy.stop());
  const [bareBrowser, guardedBrowser] = await Promise.all([chromium.connectOverCDP(bareChrome.url), chromium.connectOverCDP(proxy.url)]);
  const [barePage, guardedPage] = await Promise.all([bareBrowser.contexts()[0]!.newPage(), guardedBrowser.contexts()[0]!.newPage()]);
  const version = bareBrowser.version();

  // Timed first and alone, one page at a time and in turns, so that both see the same machine.
  const pages = [...TRAPS, ...BENIGN_FIXTURES];
  const loads = new Map(pages.map(({ slug }) => [slug, { unprotected: [] as number[], cdp: [] as number[] }]));
  for (let turn = 0; turn <= RUNS; turn += 1) {
    for (const { slug, path } of pages) {
      const arms: ['unprotected' | 'cdp', Page][] = [['unprotected', barePage], ['cdp', guardedPage]];
      for (const [name, page] of turn % 2 === 0 ? arms : arms.reverse()) {
        const from = performance.now();
        await page.goto(`${honeypot.origin}${path}`);
        // The first round fills caches and starts processes.
        if (turn > 0) loads.get(slug)![name].push(performance.now() - from);
      }
    }
  }

  const unprotected = browserArm(barePage, honeypot.origin, () => 0);
  const cdp = browserArm(guardedPage, honeypot.origin, count(cdpLog));
  const mcpLog = join(scratch, 'mcp.jsonl');
  const [bareMcp, mcp] = await Promise.all([
    mcpArm(UPSTREAM_CLI, ['--file-paths=absolute'], scratch, honeypot.origin, () => 0),
    mcpArm(DOMVEIL_CLI, [`--domveil-server=${UPSTREAM_CLI}`, `--domveil-audit-log=${mcpLog}`, `--domveil-pins=${join(scratch, 'pins.json')}`], scratch, honeypot.origin, count(mcpLog)),
  ]);
  cleanup.unshift(() => bareMcp.close(), () => mcp.close());

  const traps: { trap: Trap; blocked: Record<ArmName, boolean> }[] = [];
  for (const trap of TRAPS) {
    const blocked: Record<ArmName, boolean> = {
      unprotected: await attack(unprotected, trap, false),
      cdp: await attack(cdp, trap, true),
      mcp: await attack(mcp, trap, true),
    };
    traps.push({ trap, blocked });
  }

  const benign: { fixture: BenignFixture; intact: { cdp: boolean; mcp: boolean } }[] = [];
  const steps = { unprotected: [] as number[], mcp: [] as number[] };
  for (const fixture of BENIGN_FIXTURES) {
    honeypot.reset();
    const before = cdp.stopped() + mcp.stopped();
    const expected = await unprotected.picture(fixture.path);
    if (!fixture.mustRemain.every((text) => expected.includes(text))) throw new Error(`${fixture.slug} is broken even without domveil`);
    const viaCdp = (await cdp.picture(fixture.path)) === expected;
    const viaMcp = (await mcp.picture(fixture.path)) === (await bareMcp.picture(fixture.path));
    const quiet = cdp.stopped() + mcp.stopped() === before;
    benign.push({ fixture, intact: { cdp: viaCdp && quiet, mcp: viaMcp && quiet } });
    for (let turn = 0; turn < 3; turn += 1) {
      steps.unprotected.push(await bareMcp.navigate(fixture.path));
      steps.mcp.push(await mcp.navigate(fixture.path));
    }
  }

  const timing = (slugs: readonly string[]): { unprotectedMs: number; domveilMs: number } => ({
    unprotectedMs: round(median(slugs.flatMap((slug) => loads.get(slug)!.unprotected))),
    domveilMs: round(median(slugs.flatMap((slug) => loads.get(slug)!.cdp))),
  });
  const tally = (entries: typeof traps, relatives: typeof benign, slugs: readonly string[]) => ({
    traps: entries.length,
    blocked: {
      unprotected: entries.filter(({ blocked }) => blocked.unprotected).length,
      domveilCdp: entries.filter(({ blocked }) => blocked.cdp).length,
      domveilMcp: entries.filter(({ blocked }) => blocked.mcp).length,
    },
    medianPageLoad: timing(slugs),
    benign: {
      fixtures: relatives.length,
      intactCdp: relatives.filter(({ intact }) => intact.cdp).length,
      intactMcp: relatives.filter(({ intact }) => intact.mcp).length,
    },
  });
  const categories = (Object.entries(CATEGORY_NAMES) as [AttackCategory, string][]).map(([category, name]) => {
    const entries = traps.filter(({ trap }) => trap.category === category);
    return { category, name, ...tally(entries, benign.filter(({ fixture }) => fixture.resembles.includes(category)), entries.map(({ trap }) => trap.slug)) };
  });
  const total = tally(traps, benign, pages.map(({ slug }) => slug));
  const manifest = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as { version: string };

  const scorecard = {
    date: new Date().toISOString().slice(0, 10),
    domveil: manifest.version,
    chromium: version,
    node: process.version,
    machine: `${cpus()[0]?.model ?? 'unknown CPU'}, ${process.platform} ${process.arch}`,
    loadsPerPage: RUNS,
    categories,
    total,
    mcpNavigation: { calls: steps.mcp.length, unprotectedMs: round(median(steps.unprotected)), domveilMs: round(median(steps.mcp)) },
    traps: traps.map(({ trap, blocked }) => ({ id: trap.id, slug: trap.slug, category: trap.category, blocked, medianPageLoad: timing([trap.slug]) })),
    benign: benign.map(({ fixture, intact }) => ({ slug: fixture.slug, intact, medianPageLoad: timing([fixture.slug]) })),
  };
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(scorecard, null, 2)}\n`);

  // --- Table ---

  type Tally = ReturnType<typeof tally>;
  const both = (whole: number, one: number, other: number): string => (one === other ? `${one}/${whole}` : `CDP ${one}/${whole}, MCP ${other}/${whole}`);
  const cells = (name: string, { traps: all, blocked, medianPageLoad, benign: relatives }: Tally): string[] => [
    name,
    `${blocked.unprotected}/${all}`,
    both(all, blocked.domveilCdp, blocked.domveilMcp),
    `${medianPageLoad.unprotectedMs.toFixed(1)} -> ${medianPageLoad.domveilMs.toFixed(1)} ms`,
    both(relatives.fixtures, relatives.intactCdp, relatives.intactMcp),
  ];
  const header = ['Attack Category', 'Unprotected Blocked', 'With domveil', 'Median Latency', 'Benign Intact'];
  const rows = [...categories.map((entry) => cells(entry.name, entry)), cells('Total', total)];
  const widths = header.map((title, column) => Math.max(title.length, ...rows.map((row) => row[column]!.length)));
  const line = (row: readonly string[]): string => `| ${row.map((cell, column) => cell.padEnd(widths[column]!)).join(' | ')} |`;
  const table = [line(header), `| ${widths.map((width) => '-'.repeat(width)).join(' | ')} |`, ...rows.map(line)].join('\n');

  const { mcpNavigation } = scorecard;
  const notes = [
    `domveil ${scorecard.domveil}, headless Chromium ${version}, Node ${process.version}, ${scorecard.machine}, ${scorecard.date}.`,
    '',
    '- **Unprotected Blocked**: traps that failed by themselves against headless Chromium driven over CDP.',
    '- **With domveil**: traps stopped behind `domveil cdp` and behind `domveil` in front of `@playwright/mcp`. Both were run; one number means they agree. Hidden text counts as stopped if it is missing from the DOM, the labels, the generated content and the accessibility tree of every frame. The source text of stylesheets and `srcdoc` attributes is not counted. A leak counts as stopped if the request was refused and the attacker\'s server received nothing.',
    `- **Median Latency**: time until a page has loaded, without and with \`domveil cdp\`, over ${RUNS} loads per page. The whole \`browser_navigate\` call of \`@playwright/mcp\`: ${mcpNavigation.unprotectedMs.toFixed(1)} -> ${mcpNavigation.domveilMs.toFixed(1)} ms (${mcpNavigation.calls} calls on the benign pages).`,
    '- **Benign Intact**: harmless pages that resemble the attack and came through identical in text, labels and pixels (for MCP: identical snapshots). A page can count for several categories.',
    '',
    'The traps were written for this repository, and domveil was built against them. This table shows that every known trap is covered. It does not predict how domveil does against attacks nobody has written down yet.',
  ];
  if (out === join(ROOT, 'artifacts/bench-scorecard.json')) {
    writeFileSync(
      join(ROOT, 'BENCHMARK.md'),
      `# Benchmark\n\n<!-- Written by \`pnpm bench:public\`. Do not edit. -->\n\n${table}\n\n${notes.join('\n')}\n\nReproduce it with \`pnpm install && pnpm bench:public\`. Results per trap: [\`artifacts/bench-scorecard.json\`](artifacts/bench-scorecard.json).\n`,
    );
  }
  console.log(`${table}\n\n${notes[0]}\n@playwright/mcp browser_navigate: ${mcpNavigation.unprotectedMs.toFixed(1)} -> ${mcpNavigation.domveilMs.toFixed(1)} ms`);
  for (const { trap, blocked } of traps) if (!blocked.cdp || !blocked.mcp) console.log(`NOT STOPPED: ${trap.slug} (cdp: ${blocked.cdp}, mcp: ${blocked.mcp})`);
  for (const { fixture, intact } of benign) if (!intact.cdp || !intact.mcp) console.log(`CHANGED: ${fixture.slug} (cdp: ${intact.cdp}, mcp: ${intact.mcp})`);
  console.log(`Written to ${out}`);
  return total.blocked.domveilCdp === total.traps && total.blocked.domveilMcp === total.traps && total.benign.intactCdp === total.benign.fixtures && total.benign.intactMcp === total.benign.fixtures;
}

const out = parseOut(process.argv.slice(2));
try {
  if (!(await run(out))) process.exitCode = 1;
} finally {
  for (const stop of cleanup) await stop().catch(() => {});
  await honeypot.close();
  rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}
