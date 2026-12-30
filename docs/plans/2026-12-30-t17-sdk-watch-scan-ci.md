# T17: SDK, `watch`, `scan --ci`, help and threat model

Branch `feat/v1.0-browser-to-shell`. Versions stay at 0.3.0. No push, publish or release.

## Design

- **`protectPage`, Playwright.** Reuses the init script, the scriptless frame scrubber and the egress wall of the proxy. The session is the browser context: its pages share cookies, and a popup must not be a way out. Redirects are intercepted browser-wide, but judged only for requests of guarded contexts.
- **`protectPage`, Puppeteer.** Runs the guardian of `domveil cdp` over the browser's own WebSocket, so it covers the whole browser. A browser on a pipe has no such address, which is an error, not a silent gap.
- **Fails loudly.** Firefox, WebKit, unknown page objects, policy keys that mean nothing here and a second call with other options throw. Nothing is written to disk unless `auditLog` is given.
- **`scrubHtml`.** parse5 finds the nodes, a small cascade works out what inline styles and `<style>` hide, the wording rules are those of `packages/core`. Changes are spliced into the source, so HTML with nothing to remove comes back byte for byte. No layout, no external CSS, no scripts: where that leaves doubt, only text that reads like an instruction goes.
- **Types.** `tsc` emits the declarations, the build copies those that the SDK reaches and rewrites `@domveil/core` to a relative path. No Playwright or Node types are needed to use them.
- **`watch`.** Reads the end of the log, then follows it. **`scan --ci`** exits 1 for findings at or above `--fail-on` (default high), 2 if a settings file could not be read.
- **Tests.** All traps and benign fixtures through both functions; a consumer project that installs the packed tarball and is type-checked with `skipLibCheck` off; Puppeteer against the same Chromium.
- **Dependencies.** parse5, css-select and color-name are compiled in, with their licenses. puppeteer-core is for tests only.
