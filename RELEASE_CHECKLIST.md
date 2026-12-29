# Release checklist (human-gated)

Nothing here is automated. CI never publishes, and no agent may run `npm publish`, `git push`, upload to the Chrome Web Store or post. Each **GATE** needs a person to say yes.

State on 2026-12-29: no git remote, no `LICENSE`, every package `private: true`, versions `0.0.0` (extension manifest `0.1.0`).

## 0. Decide first

- [ ] **New npm name.** `veil-mcp` is taken by an unrelated project (v0.7.1). Check a candidate with `npm view <name>`; an E404 means no package is published there, though npm can still reject look-alike names.
- [ ] Confirm the product name "Veil" is usable for the store and launch.
- [ ] Choose a license and add `LICENSE`, plus a `license` field in each published `package.json`.

## 1. Pre-flight (every release)

- [ ] Clean tree on `main`: `git status --porcelain` prints nothing.
- [ ] `pnpm install --frozen-lockfile`
- [ ] `pnpm -r typecheck && pnpm typecheck`
- [ ] `pnpm test`
- [ ] `gitleaks detect --source . --redact` (full history)
- [ ] Re-measure the README benchmark table and update its date.
- [ ] **GATE:** create the public GitHub repo, review what the history exposes (author email, `docs/plans/`, `scripts/autopilot.sh`, `CLAUDE.md`, `TASKS.md`), then push.
- [ ] CI is green on GitHub. It has never run there.

## 2. npm

Blockers to fix in a normal commit:

- [ ] Rename the CLI package and its `bin`.
- [ ] `@veil-mcp/core` is a private workspace dependency. Either publish it (needs the `@veil-mcp` npm scope) or bundle it into the CLI package.
- [ ] Remove `private: true` from what you publish, and set a real version.
- [ ] Add `repository`, `license` and a package-level `README.md`.
- [ ] Decide whether to pin the default `@playwright/mcp` version instead of `@latest`.

Then:

- [ ] `pnpm build`, then `pnpm --filter <name> pack`. Use pnpm, not `npm`: it rewrites `workspace:*`.
- [ ] Inspect the tarball file list (`tar -tzf <file>.tgz`).
- [ ] Install the tarball in an empty directory and run `--help` and one real MCP session. If core is published separately, pack and install both.
- [ ] npm account has 2FA.
- [ ] **GATE:** `pnpm --filter <name> publish --access public` (core first, if published). A published version number can never be reused.
- [ ] Verify from a clean directory with `npx -y <name> --help`.
- [ ] Update the README install line and remove the "Not on npm" warning.

## 3. Chrome Web Store

- [ ] Developer account registered (one-time fee: your purchase decision), 2-Step Verification on.
- [ ] Add 16, 48 and 128 px icons to `static/` and `manifest.json`. There are none today.
- [ ] Set the manifest `version`, then `pnpm build` → `dist/veil-extension.zip`.
- [ ] Load `packages/extension/dist/unpacked` in your own Chrome and test on real sites, including logged-in ones.
- [ ] Screenshots at 1280×800 and a 440×280 promo tile.
- [ ] Privacy tab: single purpose, and a justification for `storage`, `cookies` and `http/https` host access. Broad host access usually means a slower review.
- [ ] Publish a privacy policy. State what the code does: it reads page content and checks for `HttpOnly` cookies locally, stores counts and tainted origins in session storage and per-site off switches in local storage, and sends nothing. Re-verify before claiming it.
- [ ] Listing says plainly that the extension strips hidden text and does **not** block network requests.
- [ ] **GATE:** upload the zip and submit for review. Choose deferred publishing so approval does not auto-launch.

## 4. Show HN and X

Only after the repo is public and the install line works for a stranger.

- [ ] Someone else follows the README on a clean machine.
- [ ] Every claim is backed: no latency figure (none measured), no "stops all prompt injection", no claim of protecting Claude in Chrome, Comet or other agents that do not go through the proxy.
- [ ] **Show HN:** write the title (`Show HN: ...`) and first comment yourself; HN does not want generated text. Cover: the problem, how it works, the 20-trap suite and that you wrote both sides of it, the limitations, and what feedback you want.
- [ ] **X:** attach `artifacts/demo-split.mp4`. Watch it once more for anything private. Draft to edit:

  > Web pages can hide instructions that your browser agent reads and you never see. I built a deterministic firewall for Playwright MCP: it strips hidden text and blocks exfiltration after the session touches a logged-in site. No LLM in the loop. Repo: `<url>`

- [ ] **GATE:** post. Be around for a few hours to answer.
- [ ] Do not ask anyone for upvotes.

## If something goes wrong

- [ ] npm: `npm deprecate <name>@<version> "<reason>"` and release a fix. Do not rely on unpublish.
- [ ] Store: unpublish the item from the dashboard, then submit a fixed version with a higher number.
- [ ] Leaked secret: revoke it first; rewriting history is not enough.
- [ ] Reported bypass: add it as a new trap, never weaken an existing one. Consider adding `SECURITY.md` with a private contact before launch.
