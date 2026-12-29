# veil-mcp — Deterministic Browser-Agent Perception Firewall & Egress Wall

## Mission
Build a zero-LLM, sub-5ms TypeScript monorepo that protects AI browser agents (`@playwright/mcp`, `Browser Use`, `Stagehand`, `Claude in Chrome`, `Perplexity Comet`) from hidden DOM/CSS prompt injections, poisoned `WebMCP` (`webmcp_*`) tool schemas, and cross-tab/redirect data exfiltration.

## Exact 3-Layer Architecture (pnpm workspaces, TypeScript strict, Node 20+)
1. `packages/core`: Pure deterministic TS engine (zero runtime LLM calls).
   - `visibilityDiff`: Compares live computed styles & bounding boxes against raw DOM/accessibility text; strips `opacity:0`, `font-size:0`, color-matched text, clipped `<=1px` nodes, off-screen nodes, HTML comments, and oversized imperative `aria-label`/`alt` text while preserving short (1-4 word) interactive button/input labels.
   - `unicodeScrub`: Strips invisible `U+E0000-U+E007F` Tags, bidi overrides (`U+202A-U+202E`, `U+2066-U+2069`), and smuggling zero-width chars while preserving valid Arabic/emoji ZWJ joiners.
   - `taintWall`: Origin-taint state machine. Once a session visits a sensitive/authenticated origin, blocks cross-origin POSTs, suspicious query/base64 leaks, and 302/307 redirect exfil to untrusted domains.
   - `webmcpGuard`: Scans or quarantines untrusted `webmcp_*` tool names/descriptions containing override instructions.
2. `packages/mcp-proxy`: Drop-in stdio wrapper around `npx @playwright/mcp@latest`:
   - Passes `--init-script` (browser-side DOM scrubber running before page scripts).
   - Passes `--init-page` (Playwright `page` object hook attaching `page.route('**/*', ...)` for deterministic taint/redirect egress blocking).
   - Filters `tools/list` and `tools/call` on stdio to block `browser_run_code_unsafe` by default, scrub accessibility snapshots, inspect `webmcp_*` schemas, and write JSONL audit logs.
3. `packages/honeypot`: Local Node HTTP server with 20 deterministic attack traps + 5 clean benign fixtures (including an Arabic RTL page and icon-only ARIA buttons) to verify zero breakage.
4. `packages/extension`: Manifest V3 Chrome extension importing `packages/core`—draws live red threat boxes over stripped DOM traps + obsidian popup counter.

## Visual & UI Standards (Strict Anti-Slop for Extension Popup, Overlay & Demo)
- Ban generic gray cards on gray backgrounds, dull green CTAs, fake KPIs, and lorem ipsum.
- Surfaces: `#08090A` obsidian base, `#0F1114` carbon panels, crisp `1px solid #1F242D` hairline dividers.
- Typography: system sans for labels, `tabular-nums` monospace for counters, origins, and latency (`ms`).
- Actions & Semantics: monochrome high-contrast controls (`#F3F4F6` on `#181B20`); reserve `#EF4444` strictly for blocked threats/red-box outlines, `#F59E0B` for tainted origins, `#10B981` for verified clean.

## Hard Safety & Disk Guardrails (256GB MacBook Air M4)
- NEVER run `rm -rf` on user directories or modify `~/.zshrc` / global dotfiles.
- NEVER commit secrets or run `npm publish` / `git push --force`. Stop before any external publish.
- NEVER weaken, skip, or delete an existing trap in `packages/honeypot/traps/` to make tests pass.
- For demo video rendering, use FFmpeg `-c:v h264_videotoolbox` and move temporary raw `.webm` files into `.tmp-trash/` (cleaned inside repo only after `.mp4` succeeds).

## Mandatory Verification Gate (Every Ticket)
Before marking a ticket `[x]` in `TASKS.md`:
1. `pnpm -r typecheck` exits 0.
2. `pnpm test` (Vitest unit + Playwright headless Chromium attack suite + 5 benign fixtures) exits 0 with zero uncaught console errors.
3. If `gitleaks` is installed: `gitleaks detect --no-git --source .` exits 0.
4. Clean `git commit -m "<ticket-id>: <summary>"`.
