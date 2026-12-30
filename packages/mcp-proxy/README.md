# domveil

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp), any other MCP server, local or remote, or a running Chrome over its DevTools port. It removes hidden prompt injections before the agent reads them, blocks data exfiltration once the session has touched a signed-in site, and stops credentials from leaving at any time. A hook for Claude Code and Cursor carries that over to the shell. No LLM calls at runtime.

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall. Needs Node 20.19+ and Google Chrome. The package has no dependencies; it starts `@playwright/mcp@latest` through `npx`.

In your own scripts, for Playwright or Puppeteer pages and for HTML without a browser:

```js
import { protectPage, scrubHtml } from 'domveil';
const guard = await protectPage(page);
const { html, tainted } = scrubHtml(await response.text());
```

`guard` has `getStats()`, `isTainted()` and `dispose()`. `protectPage` needs Chromium and covers the whole browser context, or with Puppeteer the whole browser. `scrubHtml` reads markup and inline or `<style>` CSS only, and is no protection against XSS.

Any other stdio MCP server goes after `--`, with less depth: domveil then only sees what crosses stdio, and only `sensitiveOrigins` taint a session.

```sh
domveil --domveil-sensitive-origins=https://bank.example -- npx -y chrome-devtools-mcp@latest
domveil scan      # list unprotected MCP servers in your client settings; changes nothing
domveil scan --ci    # exit 1 if one of high risk is among them; --fail-on medium is stricter
domveil protect   # show how to wrap them all and install the hook; --apply does it, --undo latest reverts it
domveil doctor    # check that all of it works, and how fast the hook answers
domveil init      # write a starter domveil.policy.json
domveil report    # summarize the audit log
domveil watch     # follow the audit log; --once prints the last 20 events
domveil report --verify    # check its hash chain; exits with 1 if a line was changed or removed
```

Agents that drive Chrome directly (Browser Use, Stagehand, Puppeteer, `connectOverCDP`) connect to `http://127.0.0.1:9223` after:

```sh
domveil cdp --upstream http://127.0.0.1:9222 [--listen 127.0.0.1:9223]
```

Remote MCP servers (Streamable HTTP or HTTP+SSE) go through `http://127.0.0.1:8787/mcp`, with the client's own headers passed on and never logged:

```sh
domveil http --upstream https://mcp.example.com/mcp [--listen 127.0.0.1:8787]
```

Tools that name a credential file such as `~/.ssh/id_rsa` are cut or withheld. All others are pinned when they are first seen. One that changes later is withheld until you accept it:

```sh
domveil pins list
domveil pins diff [server] [tool]
domveil pins approve <server> [tool]
domveil pins reset <server>
```

After a page with hidden instructions or a signed-in site, `domveil hook --client <claude|cursor>` keeps coding agents from sending data out, reading credentials, installing packages they name, running scripts or tests they have just written, changing shell or agent settings, and using tools of other MCP servers that send, change or run something, until 15 minutes after the last browser activity:

```sh
domveil taint status
domveil taint clear
domveil trust add https://api.example    # this origin may always receive data
```

The hook reads commands, not what they start. For that, run the agent behind a network proxy that lets a tainted session reach trusted origins only:

```sh
domveil egress --exec -- claude               # sets HTTPS_PROXY and the like; a program can ignore them
domveil egress --sandbox --exec -- claude     # macOS: it cannot
```

Your own policy for all projects is `~/.domveil/policy.json`. `domveil policy preset <default|strict|enterprise|sovereign-ksa>` writes one, `--print` only shows it.

A `domveil.policy.json` in the working directory is found by itself, but can then only tighten protection, since it may have come with a cloned repository. Name it with `--domveil-policy` to apply all of it.

| Option | Effect |
| --- | --- |
| `--domveil-preset=<name>` | `playwright` (default), `chrome-devtools` or `generic` |
| `--domveil-policy=<path>` | Policy file, applied in full |
| `--domveil-webhook=<url>` | Also `POST` audit events here |
| `--domveil-otlp=<url>` | Also send them as OpenTelemetry logs to this OTLP/HTTP collector |
| `--domveil-taint-file=<path>` | Taint record for the hook (default `~/.domveil/taint-state.json`) |
| `--domveil-audit-log=<path>` | JSONL audit log (default `~/.domveil/audit.jsonl`) |
| `--domveil-sensitive-origins=<a;b>` | Visiting these taints the session |
| `--domveil-trusted-origins=<a;b>` | Always allowed to receive data, e.g. your SSO, payment provider or API host |
| `--domveil-pins=<path>` | Where tools are pinned (default `~/.domveil/tool-pins.json`) |
| `--domveil-no-pin` | Do not pin tools |
| `--domveil-server=<path>` | Run a pinned `cli.js` instead of the latest release |
| `--domveil-allow-unsafe-tools` | Expose tools that run arbitrary code and bypass the firewall |

Other options are passed to the wrapped server. This is a defence layer, not a guarantee: keep human approval on sensitive actions. It does not stop visible text that talks an agent into something, data in ordinary-looking `GET`s, or, without `domveil egress`, what a script started by an allowed command does; the [threat model](https://github.com/BanmiCS/domveil#threat-model) has the whole list.

MIT
