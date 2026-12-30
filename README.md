# domveil

[![Left: a hijacked agent leaks the bank balance. Right: domveil strips the hidden prompt and blocks the redirect.](artifacts/demo-preview.png)](artifacts/demo-split.mp4)

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp), any other MCP server, local or remote, or a running Chrome over its DevTools port. It removes hidden prompt injections before the agent reads them, blocks data exfiltration once the session has touched a signed-in site, and stops credentials from leaving at any time. No LLM calls at runtime.

**34/34** attack traps blocked · **7/7** benign fixtures intact · **0.41 ms** p50, **0.64 ms** p95 per page ([how it was measured](#benchmark))

## Install

Needs Node 20.19+ and Google Chrome (the upstream default browser). Add this to your `mcp.json`:

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall.

## Find unprotected servers

`domveil scan` reads the settings of Claude Desktop, Claude Code, Cursor and Windsurf, and lists every MCP server in them. It changes nothing, and never shows the values of `env` and `headers`.

```text
$ domveil scan --config tests/fixtures/scan-config.json
CLIENT  SERVER      TRANSPORT  RUNS                                     KIND        WRAPPED  RISK    FLAGS
custom  playwright  stdio      @playwright/mcp                          browser     NO       high    unwrapped-browser, no-sandbox, unpinned-tools
custom  files       stdio      @modelcontextprotocol/server-filesystem  filesystem  NO       medium  unwrapped-filesystem, unpinned-tools
custom  tickets     http       mcp.tickets.test                         other       NO       medium  remote-without-proxy, unpinned-tools
custom  browser     stdio      chrome-devtools-mcp                      browser     yes      low     unpinned-tools
custom  clock       stdio      mcp-server-time                          other       NO       low     unpinned-tools
```

Below the table it prints a wrapped entry for the riskiest server, ready to paste. Without `--config` it looks in the usual places; `--json` prints the result as JSON. Secrets in a server's arguments are recognised by the option's name and by their shape, so look over the output before you share it.

## Other MCP servers

Put the server's own command after `--`:

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil", "--domveil-sensitive-origins=https://bank.example", "--", "npx", "-y", "chrome-devtools-mcp@latest"] } } }
```

`domveil -- node ./custom-server.js` works the same way. How much domveil can do depends on what it can see:

| | `playwright` | `chrome-devtools`, `generic` |
| --- | --- | --- |
| Tool lists, results, resources and snapshots scrubbed, output size capped | yes | yes |
| Code-running tools blocked | yes | yes |
| Text hidden by CSS removed | yes | **no**, only known phrases and invisible characters |
| Session tainted by | logins and `sensitiveOrigins` | `sensitiveOrigins` only |
| Egress judged on | every request and redirect | URLs in tool arguments |

`@playwright/mcp` and `chrome-devtools-mcp` are recognised in the command. `--domveil-preset=<playwright|chrome-devtools|generic>` overrides that, and without a command it picks the server to fetch.

## Remote MCP servers

`domveil http` stands between a client and a server that speaks Streamable HTTP or the older HTTP+SSE transport:

```sh
domveil http --upstream https://mcp.example.com/mcp      # listens on 127.0.0.1:8787
```

Point the client at `http://127.0.0.1:8787/mcp` and keep its headers as they are. They are passed on, `Authorization` included, and never logged. JSON replies and event streams get the same treatment as over stdio: tools are scrubbed, pinned and blocked, output is capped, credentials in arguments are stopped, and everything goes to the same audit log.

- `--listen` takes loopback addresses only, and requests from web pages are refused.
- Redirects are not followed, so that your token stays with the server you named.
- Signing in with OAuth does not work through the proxy. Give the client a token in a header.

## Tools that change

A server can show harmless tools at first and change them once you trust it. domveil pins the SHA-256 of every tool's name, description and input schema when it first sees it, in `~/.domveil/tool-pins.json`. If one is different later, in the same session or weeks after, the change is logged as `tool-rug-pull` and sent to the webhook, and in `enforce` the tool disappears from the list and calls to it are refused.

```sh
domveil pins list                        # what is pinned, and what changed
domveil pins approve <server> [tool]     # accept the change
domveil pins reset <server>              # forget the server and trust what it offers next
```

- The first look is trusted. Pinning notices a change; it does not judge the first version.
- A real update changes descriptions too. With `@latest`, expect to approve now and then.
- Tools that web pages register (`webmcp_*`) are not pinned, because they differ from page to page. The WebMCP rules below cover them.

## Any DevTools client

Agents that drive Chrome directly, such as Browser Use, Stagehand, Puppeteer, `connectOverCDP` or `chrome-devtools-mcp --browser-url`, can go through a DevTools proxy instead:

```sh
chrome --remote-debugging-port=9222 --user-data-dir=/tmp/agent-profile
domveil cdp --upstream http://127.0.0.1:9222      # listens on 127.0.0.1:9223
```

Then point the client at `http://127.0.0.1:9223`. `/json/version`, `/json/list` and `/json/new` answer as Chrome does, with every `webSocketDebuggerUrl` rewritten to the proxy. Behind it, domveil scrubs every page and frame, judges every request and redirect, and refuses commands that would type a secret into a page that may not have it.

- `--listen` takes loopback addresses only, because whoever can connect controls the browser. Requests from web pages are refused.
- It takes `--domveil-policy`, `--domveil-audit-log`, `--domveil-sensitive-origins`, `--domveil-trusted-origins` and `--domveil-webhook`, as below.
- `"blockedCdpMethods": ["Runtime.evaluate"]` in the policy refuses commands by name, or by domain with `"Debugger.*"`. Nothing is blocked by default: Playwright and Puppeteer read pages with `Runtime.evaluate` and stop working without it.
- Chrome's own port stays open. An agent that knows it can go around the proxy.

## Credentials

Tool arguments, URLs, form posts, request bodies and WebSocket messages are searched for credentials, whether or not the session is tainted: Anthropic, OpenAI, GitHub, AWS and Stripe keys, JWTs, `Bearer` tokens, private keys, and your own `canaries`. Percent, base64 and hex encoding are undone, two layers deep. `enforce` blocks the request, `audit` reports it, and neither writes the secret down.

A key may go to the service that issued it, and to `trustedOrigins`. JWTs and `Bearer` tokens may also move within their own site, and a JWT may go to the host it names. If an app sends its token to an API elsewhere, trust that API or list the kind in `allowedSecrets`.

## Risky actions

Once the session is tainted, files may only go to origins in `trustedOrigins`. That covers `browser_file_upload`, `browser_drop` and `upload_file` over MCP, and over DevTools `DOM.setFileInputFiles`, dropped files and Playwright's `setInputFiles`. Cross-origin form posts and `POST`, `PUT` or `DELETE` requests to untrusted origins are blocked as well.

Two lists in the policy stop actions by what they do, tainted or not and on trusted origins too:

```json
{
  "blockedActions": ["/delete account/i", "/^DELETE /"],
  "requireApprovalPatterns": ["/transfer|payout/i", "admin/billing"]
}
```

`/…/i` is a regular expression, anything else is text to look for. Each pattern is compared with page loads and state-changing requests, as `METHOD url`, with the name of the tool, and with what a click or submit aims at: the agent's description and the label that the page itself gives the button. Text that is only typed is not compared. Domveil has nobody to ask, so an action that needs approval is refused with an explanation, and the user can do it themselves or change the policy.

## Policy

`domveil init` writes a starter `domveil.policy.json`. Name it with `--domveil-policy=domveil.policy.json` and all of it applies.

Without that option, a `domveil.policy.json` in the working directory is still found, but **it can only tighten protection**, because it may have come with a repository you cloned. It can add `sensitiveOrigins`, `blockedOrigins`, `blockedTools`, `blockedActions`, `requireApprovalPatterns`, `canaries` and `blockedCdpMethods`, and lower `maxToolOutputBytes`. `"mode": "audit"`, `trustedOrigins`, `allowedUnsafeTools`, `allowedSecrets`, a higher limit and any `webhook` are ignored with a warning. Listing an origin as sensitive also trusts it to receive data, but not from such a file.

```json
{
  "mode": "enforce",
  "sensitiveOrigins": ["*.bank.example"],
  "trustedOrigins": ["https://sso.example"],
  "blockedOrigins": ["pastebin.com"],
  "blockedTools": ["browser_file_upload"],
  "allowedUnsafeTools": [],
  "allowedSecrets": [],
  "canaries": ["a string planted on a sensitive page"],
  "blockedCdpMethods": [],
  "maxToolOutputBytes": 262144,
  "webhook": { "url": "https://siem.example/ingest", "headers": { "Authorization": "Bearer ..." }, "minSeverity": "warn" }
}
```

- `"mode": "audit"` logs every verdict and changes nothing. It gives **no protection**; use it to see what `enforce` would do.
- An origin is `https://bank.example` (exact), `bank.example` (any scheme and port), `*.bank.example` (subdomains only) or `http://localhost:*`. `blockedOrigins` beats `trustedOrigins`.
- `blockedTools` beats `allowedUnsafeTools`, which lifts the built-in block on single tools such as `evaluate_script`.
- Longer tool output is cut. Images do not count.
- Unknown keys and wrong types stop domveil from starting. Command-line options override a file you name. The file in use is printed at startup and logged.

## WebMCP

Pages can offer tools to agents through `document.modelContext.registerTool` and `<form toolname>`. Behind the Playwright preset, domveil:

- withholds tools with instructions or invisible characters in their name, description, schema, labels or options, and scrubs what tools return
- withholds tools from a cross-origin frame unless that origin is trusted
- withholds tools without `readOnlyHint` once another site has tainted the session; on the signed-in site itself they stay, and are logged

`readOnlyHint` is the page's own claim, so the egress rules still apply. With `chrome-devtools-mcp`, poisoned tools are refused and the taint rule applies, but that server does not say which frame a tool came from.

## Audit log

Every verdict is one JSON line in `~/.domveil/audit.jsonl`, without URLs, arguments or page text.

```text
$ domveil report
Audit log  /Users/you/.domveil/audit.jsonl
Period     2026-12-29 23:30 to 2026-12-29 23:30 UTC

  Sessions                        1
  Tool calls                     43
  Traps stripped                 22
  Exfiltration attempts blocked   3
  Tools blocked                   1

Traps stripped
  transparent                     4
  clipped                         3
  unicode                         3
  hostile-label                   2
  off-screen                      2
  tiny-font                       2
  tool-text-injection             2
  color-match                     1
  comment                         1
  invisible                       1
  and 1 more (see --json)

Exfiltration blocked
  cross-origin-write              1
  query-leak                      1
  redirect-exfil                  1

Blocked tools
  webmcp_get_order_status         1

Tainted origins (sessions)
  http://127.0.0.1:4790           1
```

That is one session of 0.2.0 through the first 20 traps of the test suite. `--log <path>` reads another file and `--json` prints everything. Text hidden by CSS is counted with the Playwright preset only.

Each entry carries `seq`, `prevHash` and `hash`, the SHA-256 of its canonical JSON, which links it to the entry before. `domveil report --verify` checks the chain and exits with 1 at the first line that was changed, removed, inserted or moved:

```text
$ domveil report --verify --log copy.jsonl
Audit log  /Users/you/copy.jsonl
TAMPERED   line 3: entry 3 was changed: its content does not match its hash
```

`audit.jsonl.head` next to the log remembers the last entry. Without it, for example for a copy, entries cut off the end cannot be noticed, and the report says so. This is **tamper-evident, not tamper-proof**: there is no key, so whoever can write the log can also rebuild all of it. Send it to a webhook if that matters.

A webhook (`--domveil-webhook=<url>` or the policy) gets the same events as JSON `POST`s, with URLs cut to their origin and anything token-like removed. Delivery has a 2 s timeout and a bounded queue, and never delays the agent. If the collector is down, events are dropped there but stay in the local log.

## Options

All other options are passed to the wrapped server.

| Option | Effect |
| --- | --- |
| `--domveil-preset=<name>` | `playwright` (default), `chrome-devtools` or `generic` |
| `--domveil-policy=<path>` | Policy file, applied in full. A `./domveil.policy.json` found without this can only tighten |
| `--domveil-webhook=<url>` | Also `POST` audit events here |
| `--domveil-audit-log=<path>` | JSONL audit log (default `~/.domveil/audit.jsonl`) |
| `--domveil-sensitive-origins=<a;b>` | Visiting these taints the session |
| `--domveil-trusted-origins=<a;b>` | Always allowed to receive data, e.g. your SSO, payment provider or API host |
| `--domveil-pins=<path>` | Where tools are pinned (default `~/.domveil/tool-pins.json`) |
| `--domveil-no-pin` | Do not pin tools |
| `--domveil-server=<path>` | Run a pinned `cli.js` instead of fetching the latest release with `npx` |
| `--domveil-allow-unsafe-tools` | Expose tools that run arbitrary code and bypass the firewall, such as `browser_run_code_unsafe` and `evaluate_script` |

With Playwright, `--port`, `--host`, `--extension`, `--cdp-endpoint`, `--endpoint`, `--bind`, Firefox and WebKit are refused, because the firewall cannot guard them. The same goes for their environment variables and for those settings in a `--config` file, which must be JSON.

## Architecture

With the Playwright preset:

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
                 actionGuard · dlp · policy
```

Other servers get the top box, with URL checks added to it, and `domveil http` is that box for remote ones. `domveil cdp` sits between the client and Chromium instead, and does the work of the lower two boxes over the DevTools protocol.

| Package | Role |
| --- | --- |
| `packages/core` | Pure TypeScript detection and taint engine |
| `packages/mcp-proxy` | The `domveil` CLI, published with `packages/core` bundled in |
| `packages/extension` | MV3 Chrome extension: strips hidden text and draws red boxes where it was |
| `packages/honeypot` | Local server with 34 attack traps and 7 benign fixtures |

The session is **tainted** once it visits an origin that holds an `HttpOnly` cookie, sends requests with an `Authorization` header, or is listed as sensitive. `Authorization` taints the page that sends it, not the API that receives it. The extension goes by `HttpOnly` cookies only. From then on, cross-origin writes, redirect exfiltration and suspicious query or encoded payloads to untrusted origins are blocked.

## Benchmark

Measured on 2026-12-30 (Apple M4, headless Chromium).

`pnpm test`: **673/673 unit tests** and **207/207 attack tests** passed.

| Configuration | Traps | Benign fixtures intact |
| --- | --- | --- |
| Unprotected Chromium (baseline) | 34/34 read or leaked | 7/7 |
| Init script + egress wall | 34/34 neutralized | 7/7, pixel-identical, in a tainted session |
| `domveil` over MCP | 34/34 neutralized | 7/7, snapshots identical to bare `@playwright/mcp` |
| `domveil cdp` | 34/34 neutralized | 7/7, pixel-identical, in a tainted session |
| Chrome extension (hidden-content traps only) | 28/28 stripped | 7/7 |

`pnpm bench:public` runs all of them before and after and writes the table by attack category to [BENCHMARK.md](BENCHMARK.md). There, `domveil cdp` took the median page load from 13.1 to 15.3 ms.

`pnpm bench`: time spent in `packages/core` on the first look at a freshly loaded page, 100 loads of each page.

| Pages | p50 | p95 |
| --- | --- | --- |
| 34 traps | 0.41 ms | 0.66 ms |
| 7 benign fixtures | 0.41 ms | 0.55 ms |
| All 41 | **0.41 ms** | **0.64 ms** |

The slowest page, a bank statement with 54 elements, takes 0.98 ms at p50 and 1.09 ms at p95.

These are small pages, already laid out, in a warm browser. Time grows with the amount of text, and a scrub that runs while the page is still loading also pays for its layout: the demo above shows 4.4 ms for that reason.

The traps were written alongside the defence, so this is a regression suite, not an independent measure of real-world coverage.

## Limitations

- A defence layer, not a guarantee. Keep human approval on sensitive actions.
- **Visible** injected text is only caught when it matches known phrase patterns.
- Apart from credentials and `blockedOrigins`, nothing is blocked on egress until the session is tainted, and an ordinary-looking `GET` to an untrusted origin is still allowed.
- Blocking cross-origin writes can break legitimate flows, including apps that call their own API on another origin. Add those origins to `--domveil-trusted-origins`.
- A site that sets its own `HttpOnly` cookie looks signed in, so it may send data to itself even if the agent typed in something it read elsewhere. The wall cannot tell it from a second real login.
- Credentials are found by their shape. A script in a hostile page can disguise one in a way no pattern knows, and passwords have no shape at all.
- The scrubber runs in the page's own world, so a hostile page script can interfere with it. It removes what is rendered or labelled; the source text of stylesheets, scripts and `srcdoc` attributes stays readable to an agent that asks for raw HTML.
- Hidden text inside a **visible** frame that may not run scripts (`<iframe sandbox>`) is removed a few milliseconds after the frame has loaded. In a hidden frame it is never exposed.
- `domveil cdp` stops WebSockets with a content security policy once the session is tainted. Sockets that were open before, WebTransport and WebRTC are not covered, and neither is `blockedOrigins` for sockets before that. Raw response bodies (`Network.getResponseBody`) are not scrubbed, secrets typed key by key are only caught when the page sends them, and the WebMCP rules about cross-origin and tainted-session tools do not apply.
- Action patterns see button labels only over MCP. A DevTools client clicks at coordinates, so there they apply to requests alone, and a button that sends nothing is not caught.
- With servers other than Playwright, uploads are judged by the page the server last listed or opened.
- With `isLocal`, Playwright repeats a refused upload over DevTools until its own timeout, so the agent sees a timeout instead of the reason.
- Clipboard text is scrubbed when a page writes it through the clipboard API or a `copy` event. The extension does not do this; it only cleans what a copy button holds.
- Pinning does not cover a tool's title, annotations or output schema.
- The extension does **not** block network requests; only the proxy does.
- The default upstream is `@latest`. The tests pin 0.0.88; use `--domveil-server` to pin too. `chrome-devtools-mcp` was tried by hand at 1.17.0 and is not part of the test suite.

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
pnpm bench                                   # latency of the core, and scores
pnpm bench:public                            # before and after, writes BENCHMARK.md
pnpm demo                                    # re-record the video (needs FFmpeg, macOS)
```

Releasing is manual: see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## License

[MIT](LICENSE)
