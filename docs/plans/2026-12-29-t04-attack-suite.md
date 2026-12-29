# T04: attack suite

- `tests/attacks/honeypot.spec.ts` is the unprotected baseline; `protected.spec.ts` runs the same traps and fixtures against the built `packages/mcp-proxy/dist`.
- `init-script.ts` is bundled into one file for `--init-script`. It scrubs on every mutation, plus events that restyle without one. Each pass first restores what the last one removed, so faded-in text comes back.
- WebMCP tools are vetted in `registerTool`, in `<form toolname>` markup, and on read for page-provided polyfills.
- `egressWall.ts` uses `context.route()`, because `page.route()` misses a popup's first request.
- Redirect hops are judged over a browser-level CDP `Fetch` session. Playwright never routes them, and replaying them with `route.fetch()` would spend one-time login codes or serve content under the wrong origin.
- An origin counts as authenticated when a top-level page there has an HttpOnly cookie or sends an `Authorization` header.
- A tainted origin may no longer receive another tainted origin's data: any site can set itself a cookie. Identity providers therefore belong in `trustedOrigins`.

## For T05
- Call `installEgressWall(page.context(), wall, onBlock)` once per context, not per page: `--init-page` runs for every tab. `onBlock` feeds the audit log and omits the URL.
- It needs `context.browser()`, so attaching to a user's own running browser is unsupported.

## Known limits
- The init script shares the page's JavaScript world, so a page that knows about it can tamper with the DOM APIs it uses. Scrubbing snapshots on stdio (T05) is the backstop.
- An origin that sets its own session cookie can still post to itself, including text the agent typed there.
- WebRTC and DNS prefetching are not intercepted.
- A scrub scans the whole document: about 0.1 ms (median) on honeypot pages, 17 ms for 500 added paragraphs, 154 ms for 5,000. Passes are spaced to use at most a fifth of the main thread, so on large pages a new mutation can stay unscrubbed for several times that long.
