# T10: domveil v0.1.0

- **Rename** `veil-mcp`/`@veil-mcp/*` to `domveil`/`@domveil/*`, including `--domveil-*` flags, `DOMVEIL_CONFIG` and `~/.domveil/`. Nothing was ever published, so no aliases. Trap payloads (`VEIL-TRAP-*`, `VEIL-CANARY-*`) keep their text.
- **Standalone CLI**: `packages/mcp-proxy/build.mjs` bundles core with the Vite already in the repo (no tsup/esbuild dependency) and fails the build if any import other than a Node builtin is left. Core resolves through the root workspace link, so the published manifest names no private package.
- **QA review**: fix what is a real bug. Not taken as proposed: blocking self-posts of every cookie-tainted origin (HIGH 1), since a logged-in bank and an attacker with a cookie look the same and every second login would break. Unknown initiators become strict instead, and the rest is documented.
- **Fixture** 13 becomes a realistic bank dashboard with the same payload, hiding technique and redirect chain. The attacker sink renders what it captured, from its own log.
- **Demo**: JPEG frames at quality 100 through `page.screencast`, not VP8 `.webm`, which blurs text. Phase changes follow the recorded event times; every value on screen comes from the run. The payload snippet is drawn by the demo only: the shipped extension must not paint hostile text back onto a page that a vision agent may screenshot.
- **Bench**: first scrub of a freshly loaded page, 100 loads of each of the 25 pages, in a cross-origin-isolated page so the clock resolves 5 µs. It also fails unless 20/20 traps are caught and 5/5 fixtures are clean.
- **Verify**: typecheck, build, unit, attacks, bench, `npm pack` installed into an empty directory and driven over MCP, zip loaded in headless Chromium, gitleaks, and both PNGs by eye.
