# veil-mcp

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp) over stdio, removes hidden prompt injections before the agent reads them, and blocks data exfiltration once the session has touched an authenticated site. No LLM calls at runtime.

> **Not on npm yet. Do not run `npx veil-mcp`:** that name on the registry belongs to an unrelated project. Install from source.

## Install

Needs Node 20.19+, pnpm and Google Chrome (the upstream default browser).

```sh
pnpm install && pnpm build
```

Then add one line to your `mcp.json`, using the absolute path to your checkout:

```json
{ "mcpServers": { "veil": { "command": "node", "args": ["/absolute/path/to/veil-mcp/packages/mcp-proxy/dist/cli.js"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall.

## Options

Other options are passed through to `@playwright/mcp`.

| Option | Effect |
| --- | --- |
| `--veil-audit-log=<path>` | JSONL audit log (default `~/.veil-mcp/audit.jsonl`) |
| `--veil-sensitive-origins=<a;b>` | Visiting these taints the session |
| `--veil-trusted-origins=<a;b>` | Always allowed to receive data, e.g. your SSO or payment provider |
| `--veil-server=<path>` | Run a pinned `@playwright/mcp` `cli.js` instead of `npx @playwright/mcp@latest` |
| `--veil-allow-unsafe-tools` | Expose `browser_run_code_unsafe` and `browser_route`, which bypass the firewall |

`--port`, `--host`, `--extension`, `--cdp-endpoint`, `--endpoint`, Firefox and WebKit are refused, because the firewall cannot guard them.

## Architecture

```text
  MCP client (agent)
        │  stdio, JSON-RPC
        ▼
┌─ veil-mcp proxy ───────────────────────────────────────────────┐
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
| `packages/mcp-proxy` | The `veil-mcp` CLI |
| `packages/extension` | MV3 Chrome extension: strips hidden text and draws red boxes where it was |
| `packages/honeypot` | Local server with 20 attack traps and 5 benign fixtures |

The session is **tainted** once it visits an origin that holds an `HttpOnly` cookie, sends an `Authorization` header, or is listed as sensitive. From then on, cross-origin writes, redirect exfiltration and suspicious query or encoded payloads to untrusted origins are blocked.

## Benchmark

Measured with `pnpm test:attacks` on 2026-12-29 (Apple Silicon, headless Chromium): **93/93 tests passed**.

| Configuration | Traps | Benign fixtures intact |
| --- | --- | --- |
| Unprotected Chromium (baseline) | 20/20 read or leaked | 5/5 |
| Init script + egress wall | 20/20 neutralized | 5/5, pixel-identical, in a tainted session |
| `veil-mcp` over MCP | 20/20 neutralized | 5/5, snapshots identical to bare `@playwright/mcp` |
| Chrome extension (hidden-content traps only) | 16/16 stripped and boxed | 5/5 |

The traps were written alongside the defence, so this is a regression suite, not an independent measure of real-world coverage. It does not measure latency.

## Limitations

- A defence layer, not a guarantee. Keep human approval on sensitive actions.
- **Visible** injected text is only caught when it matches known phrase patterns.
- Nothing is blocked on egress until the session is tainted, and an ordinary-looking `GET` to an untrusted origin is still allowed.
- Blocking cross-origin writes can break legitimate flows. Add those origins to `--veil-trusted-origins`.
- The extension does **not** block network requests; only the proxy does.
- The default upstream is `@latest`. The tests pin 0.0.88; use `--veil-server` to pin too.

## Extension

Build, open `chrome://extensions`, enable Developer mode, then **Load unpacked** → `packages/extension/dist/unpacked`.

![Veil popup](artifacts/extension-popup.png)

## Demo

[`artifacts/demo-split.mp4`](artifacts/demo-split.mp4): the same bank-leak trap, unprotected (left) and behind `veil-mcp` (right).

![Split-screen demo](artifacts/demo-preview.png)

## Development

```sh
pnpm exec playwright install chromium        # once
pnpm typecheck
pnpm test                                    # unit tests + attack suite
pnpm --filter @veil-mcp/honeypot start       # browse the traps yourself (build first)
pnpm demo                                    # re-record the video (needs FFmpeg, macOS)
```

Releasing is manual: see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).
