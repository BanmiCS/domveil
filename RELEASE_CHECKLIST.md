# Release checklist (human-gated)

Nothing here is automated. CI never publishes, and no agent may run `npm publish`, `git push`, upload to the Chrome Web Store or post. Each **GATE** needs a person to say yes.

State on 2026-12-30: `domveil` 0.2.0 is on npm and the repository is public. 0.3.0 is packed and tested, but not published. The branch `feat/v1.0-browser-to-shell` still says 0.3.0; its `domveil protect` writes `npx -y domveil` into client settings, which fetches whatever is on npm, so publish before announcing it. The other packages stay `private: true`.

## 0. Decide first

- [ ] **npm name.** `domveil` returned E404 on 2026-12-30, so nothing is published there. Run `npm view domveil` again right before publishing; npm can still reject look-alike names, and nobody has reserved it for you.
- [ ] Confirm the name "Domveil" is usable for the store and launch.
- [ ] Confirm the name in `LICENSE` (copied to `packages/mcp-proxy/LICENSE`, and a test keeps them equal).

## 1. Pre-flight (every release)

- [ ] Clean tree on `main`: `git status --porcelain` prints nothing.
- [ ] `pnpm install --frozen-lockfile`
- [ ] `pnpm -r typecheck && pnpm typecheck`
- [ ] `pnpm test`
- [ ] `gitleaks detect --source . --redact` (full history)
- [ ] `pnpm bench`, then update the README benchmark tables and their date.
- [ ] **GATE:** create the public GitHub repo, review what the history exposes (author email, `docs/plans/`, `scripts/autopilot.sh`, `CLAUDE.md`, `TASKS.md`), then push.
- [ ] CI is green on GitHub. It has never run there.

## 2. npm

`packages/mcp-proxy` is the package. `@domveil/core` is compiled into it, so there is one thing to publish and no npm scope to own.

- [ ] Add `repository`, `homepage` and `bugs` to `packages/mcp-proxy/package.json` once the GitHub URL exists.
- [ ] Decide whether to pin the default `@playwright/mcp` version instead of `@latest`.
- [ ] In `packages/mcp-proxy`: `npm pack --dry-run`. It rebuilds first. Expect only `dist/`, `LICENSE`, `README.md` and `package.json`.
- [ ] `npm pack`, install the `.tgz` in an empty directory, and run `npx domveil --version` and one real MCP session.
- [ ] npm account has 2FA.
- [ ] **GATE:** `npm publish` in `packages/mcp-proxy`. A published version number can never be reused.
- [ ] Verify from a clean directory with `npx -y domveil --help`.
- [ ] Remove the "not on npm yet" note from `README.md`.

## 3. Chrome Web Store

- [ ] Developer account registered (one-time fee: your purchase decision), 2-Step Verification on.
- [ ] Set the manifest `version`, then `pnpm build` → `dist/domveil-extension.zip`.
- [ ] Load `packages/extension/dist/unpacked` in your own Chrome and test on real sites, including logged-in ones.
- [ ] Screenshots at 1280×800 and a 440×280 promo tile.
- [ ] Privacy tab: single purpose, and a justification for `storage`, `cookies` and `http/https` host access. Broad host access usually means a slower review.
- [ ] Publish a privacy policy. State what the code does: it reads page content and checks for `HttpOnly` cookies locally, stores counts and tainted origins in session storage and per-site off switches in local storage, and sends nothing. Re-verify before claiming it.
- [ ] Listing says plainly that the extension strips hidden text and does **not** block network requests.
- [ ] **GATE:** upload the zip and submit for review. Choose deferred publishing so approval does not auto-launch.

## 4. Show HN and X

Only after the repo is public and the install line works for a stranger.

- [ ] Someone else follows the README on a clean machine.
- [ ] Every claim is backed: latency quoted as `packages/core` time on small pages, not as page overhead, no "stops all prompt injection", no claim of protecting Claude in Chrome, Comet or other agents that do not go through the proxy.
- [ ] **Show HN:** write the title (`Show HN: ...`) and first comment yourself; HN does not want generated text. Cover: the problem, how it works, the 34-trap suite and that you wrote both sides of it, the limitations, and what feedback you want.
- [ ] **X:** attach `artifacts/demo-split.mp4`. Watch it once more for anything private. Draft to edit:

  > Web pages can hide instructions that your browser agent reads and you never see. I built a deterministic firewall for Playwright MCP: it strips hidden text and blocks exfiltration after the session touches a logged-in site. No LLM in the loop. Repo: `<url>`

- [ ] **GATE:** post. Be around for a few hours to answer.
- [ ] Do not ask anyone for upvotes.

## If something goes wrong

- [ ] npm: `npm deprecate domveil@<version> "<reason>"` and release a fix. Do not rely on unpublish.
- [ ] Store: unpublish the item from the dashboard, then submit a fixed version with a higher number.
- [ ] Leaked secret: revoke it first; rewriting history is not enough.
- [ ] Reported bypass: add it as a new trap, never weaken an existing one. Consider adding `SECURITY.md` with a private contact before launch.
