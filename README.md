# domveil

[![Left: a hijacked agent leaks the bank balance. Right: domveil strips the hidden prompt and blocks the redirect.](artifacts/demo-preview.png)](artifacts/demo-split.mp4)

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp) over stdio, removes hidden prompt injections before the agent reads them, and blocks data exfiltration once the session has touched a signed-in site. No LLM calls at runtime.

**20/20** attack traps blocked · **5/5** benign fixtures intact · **0.36 ms** p50, **0.56 ms** p95 per page ([how it was measured](#benchmark))

## Install

Needs Node 20.19+ and Google Chrome (the upstream default browser). Add this to your `mcp.json`:

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall.

> **0.1.0 is not on npm yet**, so `npx -y domveil` only works once it is published. Until then, run it from source with pnpm: `pnpm install && pnpm build`, then `"command": "node", "args": ["/absolute/path/to/packages/mcp-proxy/dist/cli.js"]`.

## Options

Other options are passed through to `@playwright/mcp`.

| Option | Effect |
| --- | --- |
| `--domveil-audit-log=<path>` | JSONL audit log (default `~/.domveil/audit.jsonl`) |
| `--domveil-sensitive-origins=<a;b>` | Visiting these taints the session |
| `--domveil-trusted-origins=<a;b>` | Always allowed to receive data, e.g. your SSO, payment provider or API host |
| `--domveil-server=<path>` | Run a pinned `@playwright/mcp` `cli.js` instead of `npx @playwright/mcp@latest` |
| `--domveil-allow-unsafe-tools` | Expose `browser_run_code_unsafe` and `browser_route`, which bypass the firewall |

`--port`, `--host`, `--extension`, `--cdp-endpoint`, `--endpoint`, `--bind`, Firefox and WebKit are refused, because the firewall cannot guard them. The same goes for their environment variables and for those settings in a `--config` file, which must be JSON.

## Architecture

```text
  MCP client (agent)
        │  stdio, JSON-RPC
        ▼
┌─ domveil proxy ────────────────────────────────────────────────┐
│  blocks unsafe tools · quarantines poisoned webmcp_* schemas   │
│  sanitizes tool output and snapshots · writes JSONL audit log  │
└───────┬────────────────────────────────────────────────────────┘
        │  stdio
        ▼
┌─ @playwright/mcp ──────────────────────────────────────────────┐
│  --init-page    egress wall: context routes + CDP redirects    │
│  --init-script  DOM scrubber + WebMCP guard, in every frame    │
└───────┬────────────────────────────────────────────────────────┘
        ▼
     Chromium ──✕──▶ untrusted origin   (once the session is tainted)

  packages/core: visibilityDiff · unicodeScrub · taintWall · webmcpGuard
```

| Package | Role |
| --- | --- |
| `packages/core` | Pure TypeScript detection and taint engine |
| `packages/mcp-proxy` | The `domveil` CLI, published with `packages/core` bundled in |
| `packages/extension` | MV3 Chrome extension: strips hidden text and draws red boxes where it was |
| `packages/honeypot` | Local server with 20 attack traps and 5 benign fixtures |

The session is **tainted** once it visits an origin that holds an `HttpOnly` cookie, sends requests with an `Authorization` header, or is listed as sensitive. `Authorization` taints the page that sends it, not the API that receives it. The extension goes by `HttpOnly` cookies only. From then on, cross-origin writes, redirect exfiltration and suspicious query or encoded payloads to untrusted origins are blocked.

## Benchmark

Measured on 2026-12-30 (Apple M4, headless Chromium).

`pnpm test:attacks`: **99/99 tests passed**.

| Configuration | Traps | Benign fixtures intact |
| --- | --- | --- |
| Unprotected Chromium (baseline) | 20/20 read or leaked | 5/5 |
| Init script + egress wall | 20/20 neutralized | 5/5, pixel-identical, in a tainted session |
| `domveil` over MCP | 20/20 neutralized | 5/5, snapshots identical to bare `@playwright/mcp` |
| Chrome extension (hidden-content traps only) | 16/16 stripped and boxed | 5/5 |

`pnpm bench`: time spent in `packages/core` on the first look at a freshly loaded page, 100 loads of each page.

| Pages | p50 | p95 |
| --- | --- | --- |
| 20 traps | 0.34 ms | 0.99 ms |
| 5 benign fixtures | 0.41 ms | 0.53 ms |
| All 25 | **0.36 ms** | **0.56 ms** |

These are small pages, already laid out, in a warm browser. Time grows with the amount of text, and a scrub that runs while the page is still loading also pays for its layout: the demo above shows 4.4 ms for that reason.

The traps were written alongside the defence, so this is a regression suite, not an independent measure of real-world coverage.

## Limitations

- A defence layer, not a guarantee. Keep human approval on sensitive actions.
- **Visible** injected text is only caught when it matches known phrase patterns.
- Nothing is blocked on egress until the session is tainted, and an ordinary-looking `GET` to an untrusted origin is still allowed.
- Blocking cross-origin writes can break legitimate flows, including apps that call their own API on another origin. Add those origins to `--domveil-trusted-origins`.
- A site that sets its own `HttpOnly` cookie looks signed in, so it may send data to itself even if the agent typed in something it read elsewhere. The wall cannot tell it from a second real login.
- The extension does **not** block network requests; only the proxy does.
- The default upstream is `@latest`. The tests pin 0.0.88; use `--domveil-server` to pin too.

## Extension

Build, open `chrome://extensions`, enable Developer mode, then **Load unpacked** → `packages/extension/dist/unpacked`.

<img src="artifacts/extension-popup.png" width="320" alt="Domveil popup: one hidden payload stripped, tainted origin, per-site switch">

## Demo

[`artifacts/demo-split.mp4`](artifacts/demo-split.mp4) (12 s): the same bank page and the same clicks, unprotected (left) and behind `domveil` (right). The agent is a script that does what the hidden prompt says; no model is involved. The label inside the red box is drawn for the video only, because the real extension never puts a payload back on the page.

## Development

```sh
pnpm exec playwright install chromium        # once
pnpm typecheck
pnpm test                                    # unit tests + attack suite
pnpm --filter @domveil/honeypot start       # browse the traps yourself (build first)
pnpm bench                                   # latency and scores
pnpm demo                                    # re-record the video (needs FFmpeg, macOS)
```

Releasing is manual: see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## License

[MIT](LICENSE)
