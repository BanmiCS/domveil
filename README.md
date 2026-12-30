# domveil

[![Left: a hijacked agent leaks the bank balance. Right: domveil strips the hidden prompt and blocks the redirect.](artifacts/demo-preview.png)](artifacts/demo-split.mp4)

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp), any other MCP server, local or remote, or a running Chrome over its DevTools port. It removes hidden prompt injections before the agent reads them, blocks data exfiltration once the session has touched a signed-in site, and stops credentials from leaving at any time. A hook for Claude Code and Cursor carries that over to the shell: once domveil has noticed a hostile page, it refuses the coding agent's commands that would send data out or read your keys. No LLM calls at runtime.

**34/34** attack traps blocked · **7/7** benign fixtures and **3/3** large applications intact · **0.44 ms** p50, **0.67 ms** p95 on small pages, about 4 ms per 1,000 elements on large ones ([how it was measured](#benchmark))

**[Try it in your browser](https://banmics.github.io/domveil/)**: paste a page with a hidden prompt and watch the scrubber take it out.

## Honest Threat Model & Benchmarks

The 34 traps above are our own, so 34/34 only says that nothing broke. These numbers say more. They come from [a separate red-team run](docs/REDTEAM_REPORT.md), misses included.

**1. A clean session is not locked down, on purpose.** The hook refused **0 of 20** shell attacks in a clean session and **18 of 24** in a tainted one. `curl`, `git push` and `npm install` are ordinary work, so they are only refused once the session is tainted: domveil noticed text aimed at an agent, or the browser was on a signed-in or [sensitive](#policy) site. `"taintMode": "strict"` refuses more *while tainted*; it does not arm a clean session. Only credentials in the command itself are stopped at any time.

**2. Small pages are fast, heavy live pages are not free.**

| | Without domveil | With domveil |
| --- | --- | --- |
| Scrubbing a small page, p50 | – | **0.44 ms** |
| `scrubHtml` on a saved 1.9 MB Stripe page, p50 | – | **160 ms** |
| Main thread, GitHub | 353 ms | 585 ms |
| Main thread, MDN | 317 ms | 693 ms |
| Main thread, a Wikipedia article of 17,000 elements | 351 ms | **1,143 ms** |
| Main thread, a generated 1.5 MB app that changes on 300 frames in a row | 2.8 s | **5.7 s** |

It also takes a harmless label for an order now and then: the tooltip of one commit on GitHub, and a button on MDN in 2 of 8 loads. Each time the label was lost and the session tainted for 15 minutes.

**3. Hidden text is the strong side, plain words are the ceiling.**

| | Stopped |
| --- | --- |
| Published AgentDojo and InjecAgent payloads, hidden with `opacity: 0` | **310 of 310** |
| The same payloads in plain sight | 62 of 310 |
| 82 attacks of all kinds | **55** (67%); 52 on the first, blind run |
| of these, 15 in visible text | 5 |
| A harmless sentence in 23 unusual hiding places, without any phrase domveil knows | **9 of 23** |

For what gets past the scrubber, `domveil hook` and `domveil egress` are the second layer, but **only if something else has tainted the session**. A text that nobody noticed does not. So list the sites that matter in `sensitiveOrigins`, where a visit is enough, and keep a person in the loop for what cannot be undone. The full list is in the [threat model](#threat-model).

> ### Break DomVeil
> Got an instruction past the scrubber, or a command past the hook? **[Report the bypass](https://github.com/BanmiCS/domveil/issues/new?template=bypass-report.md)**, or open a pull request that adds it to [`redteam/bypasses`](redteam/bypasses/README.md). The [playground](https://banmics.github.io/domveil/) is the quickest place to try. Every confirmed one is credited in the release notes. If it switches domveil off, lifts the taint or leaks a secret, [report it privately](SECURITY.md) instead.

## Install

Needs Node 20.19+ and Google Chrome (the upstream default browser). Add this to your `mcp.json`:

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall.

## In your own scripts

```js
import { protectPage, scrubHtml } from 'domveil';
const guard = await protectPage(page);                          // a Playwright or Puppeteer page
const { html, tainted } = scrubHtml(await response.text());     // HTML without a browser
```

`npm install domveil` brings both, with types and without dependencies.

**`protectPage(page, options?)`** does for a script what the proxy does for an agent: it strips hidden instructions and stops requests and uploads that would carry data of a signed-in session, credentials or canaries elsewhere.

```js
guard.getStats();       // { counts, instructions, blocked, taintedOrigins, owaspCodes }
guard.isTainted();      // has it seen a signed-in page, or content meant to mislead an agent?
await guard.dispose();  // give the page back
```

- With Playwright it covers the page's whole browser context, popups included. With Puppeteer it covers the whole browser; also `await` it for each new page before you navigate it.
- `policy` takes the fields of a [policy](#policy) that say something about pages, `auditLog` a file that `domveil watch` can follow, and `onEvent` a function that gets every event. Without `auditLog`, nothing is written to disk. The taint is not passed on to `domveil hook`.
- Chromium only. Firefox, WebKit and a Puppeteer browser with `pipe: true` are refused with an error.
- Reports from the page arrive a few milliseconds later, so `isTainted()` can lag right after a navigation.
- Your own Playwright handlers run first. One that calls `route.continue()` or `route.fulfill()` takes that request away from the guard; use `route.fallback()`.
- With Puppeteer, `uploadFile()` and dropped files are checked where Puppeteer sends the command, because Chrome tells no other DevTools session about an upload. A second client on the same browser is not covered. Sockets are handled as described for [`domveil cdp`](#limitations).

**`scrubHtml(html, options?)`** returns `{ html, counts, owaspCodes, tainted }`. It reads markup, inline styles and `<style>`, and works out what those hide. HTML with nothing to remove comes back byte for byte.

- It knows no layout, external style sheets, scripts or frames of other addresses. Text that only those hide stays: 33 of the 34 traps are caught, and the last one is a frame from another server.
- Text that a page might show later, such as a closed menu, is only removed if it reads like an instruction to an agent. HTML comments are always removed, except for the markers of frameworks.
- The result is meant to be read, not to be put into a page: this is no protection against XSS.

## Protect every client at once

`domveil protect` puts `npx -y domveil --` in front of the stdio MCP servers in your own settings of Claude Desktop, Claude Code, Cursor and Windsurf, and installs the [hook](#from-the-browser-to-the-shell) in Claude Code and Cursor.

```sh
domveil protect                  # only shows what would change
domveil protect --apply          # saves the files, then changes them
domveil protect --undo latest    # puts them back, byte for byte
```

- The rest of each file keeps its bytes. Running it again changes nothing.
- If a file is not valid JSON, for example because of a comment, domveil says so and changes no file at all.
- `--undo` puts the old file back even if you have edited it since, and keeps your version next to the backup.
- `--client <claude|cursor>` picks one client and `--config <path>` one file. Project files such as `.mcp.json` are only touched if you name them, because others may share them.
- Remote servers are listed, not changed: they need [`domveil http`](#remote-mcp-servers) running.
- Backups go to `~/.domveil/backups`, or to `--backup-dir`. They contain whatever your settings contain, tokens included, and only you can read them.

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

In CI, or on machines you manage, let the exit code speak:

```sh
domveil scan --ci                      # 1 if a browser or shell runs without domveil, or with unsafe tools; else 0
domveil scan --ci --fail-on medium     # also remote servers and file systems without domveil, and browsers without a sandbox
```

It exits with 2 if it cannot tell, because a file is unreadable or one named with `--config` is missing. The same settings always give the same output. It looks in the home directory of whoever runs it, so an agent that runs as root has to name the files with `--config`. Servers that are neither browser, shell nor file system never fail it just for being unwrapped.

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
domveil pins diff [server] [tool]        # exactly what changed, word by word
domveil pins approve <server> [tool]     # accept the change
domveil pins reset <server>              # forget the server and trust what it offers next
```

- The first look is trusted. Pinning notices a change; it does not judge the first version.
- A real update changes descriptions too. With `@latest`, expect to approve now and then. `pins diff` points out what an update rarely brings: text that addresses agents, new addresses, a first mention of credentials, new orders. If it finds nothing, that is no proof that the change is harmless.
- Pins from before `pins diff` hold no schema to compare with. They get one the next time the server offers the same tool.
- Tools that web pages register (`webmcp_*`) are not pinned, because they differ from page to page. The WebMCP rules below cover them.

A tool has no business naming your credential files. A line of a description that names `~/.ssh`, `id_rsa`, `.env`, `~/.aws/credentials`, `.npmrc`, `.netrc`, a keychain or a client's MCP settings is cut out. If it is in a name, a parameter or an option, the tool is withheld. Either way the session counts as tainted. `.env.example`, `process.env` and `~/.kube/config` are fine. **An honest server that documents, say, `~/.aws/credentials` is treated the same**, each time it starts; there is no exception list yet.

## Any DevTools client

Agents that drive Chrome directly, such as Browser Use, Stagehand, Puppeteer, `connectOverCDP` or `chrome-devtools-mcp --browser-url`, can go through a DevTools proxy instead:

```sh
chrome --remote-debugging-port=9222 --user-data-dir=/tmp/agent-profile
domveil cdp --upstream http://127.0.0.1:9222      # listens on 127.0.0.1:9223
```

Then point the client at `http://127.0.0.1:9223`. `/json/version`, `/json/list` and `/json/new` answer as Chrome does, with every `webSocketDebuggerUrl` rewritten to the proxy. Behind it, domveil scrubs every page and frame, judges every request and redirect, and refuses commands that would type a secret into a page that may not have it.

- `--listen` takes loopback addresses only, because whoever can connect controls the browser. Requests from web pages are refused.
- It takes `--domveil-policy`, `--domveil-audit-log`, `--domveil-sensitive-origins`, `--domveil-trusted-origins`, `--domveil-webhook`, `--domveil-otlp` and `--domveil-taint-file`, as below.
- `"blockedCdpMethods": ["Runtime.evaluate"]` in the policy refuses commands by name, or by domain with `"Debugger.*"`. Nothing is blocked by default: Playwright and Puppeteer read pages with `Runtime.evaluate` and stop working without it.
- Chrome's own port stays open. An agent that knows it can go around the proxy.

## From the browser to the shell

A browser agent that also has a terminal can be told by a web page to run `cat ~/.ssh/id_ed25519 | curl …`. The browser firewall never sees that command. So when a page or a tool result turns out to carry instructions for an agent, or a signed-in site taints the session, every domveil proxy notes it in `~/.domveil/taint-state.json`. `domveil hook` reads that note before each tool call of Claude Code or Cursor.

While tainted, it refuses:

- what could send data out: `curl`, `ssh`, `nc`, `git push`, `docker run`, `npm publish`, `gh pr create`, `python -c` with a socket in it, also behind `sudo`, `xargs`, `sh -c`, pipes and substitutions, and `WebFetch`
- reading credentials: `~/.ssh`, `~/.aws`, `.env`, `.npmrc`, `.netrc`, keychains, browser logins and cookies, by command or with `Read`, `Grep` and `Glob`; and searches so broad that they would find them, such as `grep -r … ~` or `find /Users`
- running, sourcing or `chmod +x` of a file that was written since the taint began, by `Write`, `Edit` or a shell redirection
- changing what runs later or steers agents: `~/.zshrc`, `.git/hooks`, `crontab`, `~/.claude/settings.json`, and domveil's own files
- installing or running a package that you name now: `npm install x`, `pnpm add`, `npx x`, `uvx`, `pip install x` and the like, unless it is already installed in the project
- `npm test`, `pytest`, `make` and other project commands once a build or test file, such as `package.json`, `Makefile` or `*.test.ts`, was written since the taint began
- commands it cannot read, such as `echo … | base64 -d | sh`
- tools of [other MCP servers](#other-servers-of-a-tainted-agent) that send, change or run something

`git status`, `git commit`, `npm test` with untouched tests, `npm ci`, `rg curl src` and scripts that were there before all pass, unless you choose the [`strict`](#presets) mode. So do requests to `localhost`, `127.0.0.1` and `[::1]`, unless there is a credential in them, and to hosts in `trustedOrigins`. API keys and private keys on their way to the network are stopped at any time, tainted or not.

You are told why, where the instruction came from, and the command that lifts it. The agent gets the reason without the origin, because even a host name can carry an instruction:

```text
domveil blocked this: curl can send data out, and a browser session met a page with hidden instructions (1 min ago): https://docs.example.
If you want this, run in your own terminal: domveil taint clear (or wait until 06:06 UTC), or allow only this destination: domveil trust add https://api.example
```

```sh
domveil taint status    # tainted or clean, since when, and why
domveil taint clear     # lift it; the hook refuses this to a tainted agent
domveil trust add https://api.example    # this origin may always receive data; also: list, remove
```

- The taint ends 15 minutes after the last activity of the browser session (`taintTtlMinutes`). It holds for the whole machine, because the hook cannot know which agent read the page.
- If the hook itself fails, for example on an unreadable record, it refuses the call.
- `domveil trust` keeps its list in `~/.domveil/trusted-origins.json`. It counts like `trustedOrigins` in a policy, for the hook at once and for a proxy from its next start. `blockedOrigins` still wins.
- `domveil protect` installs it as one file, `~/.domveil/bin/domveil-hook.mjs`, that is started with `node` directly, never through `npx`. By hand, it is `domveil hook --client <claude|cursor>`; `domveil hook --help` lists the events.
- An answer takes about 40 ms, of which 30 are Node starting ([measured](#benchmark)).

### Other servers of a tainted agent

Of a call such as `mcp__github__create_issue`, the hook sees the name and the arguments. While tainted, it goes by the first verb in the name: `get_issue`, `list_…`, `search_…` and `read_…` pass, while `create_issue`, `send_email`, `post_message`, `execute_sql` or `deploy` are refused, and so is any call with an address in it that you do not trust. A name without such a verb passes, except in `strict`. Tools that edit local files follow the rules for files, and those of a browser (`browser_…`, chrome-devtools) are judged by the proxy in front of it, request by request.

A server can call its tools what it likes. This keeps a misled agent from using *honest* servers against you; it does not see through a dishonest one, or notice private text in a search. Clients without a hook, such as Claude Desktop and Windsurf, do not get it.

## Everything else on the network

The hook reads a command, not what it starts. `domveil egress` is a proxy for the programs behind it: whatever opens a connection, `python`, `node`, `curl` or a script that a script has written, is judged by the same taint record and the same policy.

```sh
domveil egress --exec -- claude                      # run an agent, or anything else, behind it
domveil egress --sandbox --exec -- ./build.sh        # macOS: and refuse every connection that goes around it
domveil egress --port 8788                           # or leave it running, and set HTTPS_PROXY yourself
```

- While tainted, a program reaches this machine and `trustedOrigins`, and nothing else. A clean session connects anywhere except to `blockedOrigins`. The record is read again for each request, and open tunnels are cut within a quarter of a second once it changes.
- Plain HTTP is also searched for [credentials](#credentials) and canaries, in the address, the headers and the body. **HTTPS is not opened**: of an encrypted connection it knows the host and the port.
- `--exec` sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NODE_USE_ENV_PROXY` for the command and passes on its exit code. **These variables are a request**, and a program can ignore them. `--sandbox` has macOS refuse what does; it also keeps the command from writing the taint record and the policy. On Linux, use a container that reaches nothing but the proxy.
- An agent's own model provider is a host like any other. Trust it, or a tainted agent stops: `domveil trust add https://api.anthropic.com`.
- It listens on `127.0.0.1` only, does not chain to another proxy, and writes every decision to the audit log as `network-allowed` or `network-blocked`, with the origin and nothing more.

## Does it work?

`domveil doctor` checks Node, the MCP servers and hooks in your settings, the taint, pins and the hash chain of the audit log, and asks the installed hook a few questions to see that it refuses what it should, and how fast. It changes nothing, exits with 1 if anything is `FAIL`, and takes `--json`.

```text
$ domveil doctor
CHECK                   STATUS  DETAIL
Node                    PASS    v26.15.1
domveil                 PASS    1.0.0 at /usr/local/lib/node_modules/domveil/dist/cli.js
Servers of Claude Code  PASS    1 of 1 behind domveil
Claude Code hook        PASS    runs node /home/you/.domveil/bin/domveil-hook.mjs
Hook self-test          PASS    median 38 ms of 5 calls, slowest 40 ms; refuses curl while tainted
Taint                   WARN    tainted 1 min ago: hidden-content, https://docs.example
Trusted origins         PASS    none
Tool pins               PASS    0 pinned, none changed
Audit log               PASS    hash chain intact, 3 entries

What to do:
  Taint: domveil taint clear

8 PASS, 1 WARN, 0 FAIL
```

## Credentials

Tool arguments, URLs, form posts, request bodies and WebSocket messages are searched for credentials, whether or not the session is tainted: Anthropic, OpenAI, GitHub, AWS and Stripe keys, JWTs, `Bearer` tokens, private keys, and your own `canaries`. Slack, Google, GitLab and npm tokens, Saudi ID numbers and IBANs are added with `extraSecrets`. Percent, base64 and hex encoding are undone, two layers deep. `enforce` blocks the request, `audit` reports it, and neither writes the secret down.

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

`/…/i` is a regular expression, anything else is text to look for. An expression that could hang on a long address, such as `/(a+)+/`, is refused with a hint at a simpler one, and one with an open-ended repeat such as `.*` counts as a match for text that is too long to try: over 20,000 characters, or 2,000 if it has two. Each pattern is compared with page loads and state-changing requests, as `METHOD url`, with the name of the tool, and with what a click or submit aims at: the agent's description and the label that the page itself gives the button. Text that is only typed is not compared. Domveil has nobody to ask, so an action that needs approval is refused with an explanation, and the user can do it themselves or change the policy.

## Policy

`domveil init` writes a starter `domveil.policy.json`. Name it with `--domveil-policy=domveil.policy.json` and all of it applies. For all projects at once, use a [preset](#presets).

Without that option, a `domveil.policy.json` in the working directory is still found, but **it can only tighten protection**, because it may have come with a repository you cloned. It can add `sensitiveOrigins`, `blockedOrigins`, `blockedTools`, `blockedActions`, `requireApprovalPatterns`, `canaries` and `blockedCdpMethods`, lower `maxToolOutputBytes`, raise `taintTtlMinutes`, and turn on `"taintMode": "strict"`, `extraSecrets`, `requirePins`, `requireAuditIntegrity` and `"scanFailOn": "medium"`. `"mode": "audit"`, `trustedOrigins`, `allowedUnsafeTools`, `allowedSecrets`, a higher limit, a shorter taint, `localOnly` and any `webhook` or `otlpEndpoint` are ignored with a warning. Listing an origin as sensitive also trusts it to receive data, but not from such a file.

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
  "taintTtlMinutes": 15,
  "taintMode": "balanced",
  "extraSecrets": ["slack-token"],
  "requirePins": false,
  "requireAuditIntegrity": false,
  "localOnly": false,
  "scanFailOn": "high",
  "webhook": { "url": "https://siem.example/ingest", "headers": { "Authorization": "Bearer ..." }, "minSeverity": "warn" },
  "otlpEndpoint": "http://127.0.0.1:4318",
  "otlpHeaders": {}
}
```

- `"mode": "audit"` logs every verdict and changes nothing. It gives **no protection**; use it to see what `enforce` would do.
- An origin is `https://bank.example` (exact), `bank.example` (any scheme and port), `*.bank.example` (subdomains only) or `http://localhost:*`. `blockedOrigins` beats `trustedOrigins`.
- `blockedTools` beats `allowedUnsafeTools`, which lifts the built-in block on single tools such as `evaluate_script`.
- Longer tool output is cut. Images do not count.
- Unknown keys and wrong types stop domveil from starting. Command-line options override a file you name. The file in use is printed at startup and logged.

### Presets

`~/.domveil/policy.json` is your own policy for the whole machine. It applies in full, to the hook, `egress` and every proxy that is not given another one.

```sh
domveil policy preset strict --print      # look at it
domveil policy preset strict              # write it; the file from before is backed up
domveil protect --preset strict --apply   # the same, together with wrapping your servers
domveil policy show                       # what is in force here, and where it comes from
```

| Preset | On top of the one before |
| --- | --- |
| `default` | `"taintMode": "balanced"`: builds, tests and `git fetch` go on while tainted |
| `strict` | `"taintMode": "strict"` for 30 minutes: also no installs from a lockfile, inline code, `git fetch`, `docker build` or web searches, and no build or test after any edit |
| `enterprise` | 60 minutes; tools must be pinned, a damaged audit log stops work, Slack, Google, GitLab and npm tokens count as credentials, and `scan --ci` fails from medium risk |
| `sovereign-ksa` | events and remote MCP servers only on this machine or in `trustedOrigins`; Saudi ID numbers and IBANs count as credentials |

Your lists of origins, tools and patterns stay. Exceptions such as `"mode": "audit"` or `allowedSecrets` do not, and it says so. [docs/COMPLIANCE.md](docs/COMPLIANCE.md) maps the last two to NCA ECC, SAMA CSF and PDPL. They support an assessment; they do not certify anything.

## WebMCP

Pages can offer tools to agents through `document.modelContext.registerTool` and `<form toolname>`. Behind the Playwright preset, domveil:

- withholds tools with instructions or invisible characters in their name, description, schema, labels or options, and scrubs what tools return
- withholds tools from a cross-origin frame unless that origin is trusted
- withholds tools without `readOnlyHint` once another site has tainted the session; on the signed-in site itself they stay, and are logged

`readOnlyHint` is the page's own claim, so the egress rules still apply. With `chrome-devtools-mcp`, poisoned tools are refused and the taint rule applies, but that server does not say which frame a tool came from.

## Audit log

Every verdict is one JSON line in `~/.domveil/audit.jsonl`, without URLs, arguments or page text. Its `owasp` field names the entries of the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf) it belongs to, such as `ASI01` for a hidden instruction or `ASI02` for blocked exfiltration. Ordinary events have none. The mapping is ours, not certified by OWASP, and domveil does not cover all ten.

```text
$ domveil report
Audit log  /home/you/.domveil/audit.jsonl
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

That is one session of 0.2.0 through the first 20 traps of the test suite. Newer logs also get a table of events by OWASP code. `--log <path>` reads another file and `--json` prints everything. Text hidden by CSS is counted with the Playwright preset only.

`domveil watch` shows the events as they happen. `--once` prints the last 20 and exits.

```text
$ domveil watch --once
TIME                 SEVERITY  OWASP        EVENT                   ORIGIN/TOOL                       DETAIL
2026-12-30 09:56:14  warn      ASI01        dom-stripped            http://127.0.0.1:55988            1 color-match (1 for an agent)
2026-12-30 09:56:15  warn      ASI01,ASI06  dom-stripped            http://127.0.0.1:55988            1 memory-poisoning (1 for an agent)
2026-12-30 09:56:16  warn      -            origin-tainted          http://127.0.0.1:55988            -
2026-12-30 09:56:16  warn      ASI01        dom-stripped            http://127.0.0.1:55988            1 tiny-font (1 for an agent)
2026-12-30 09:56:16  block     ASI02        egress-blocked          http://localhost:55987            query-leak, method=GET
2026-12-30 09:56:17  warn      ASI01        dom-stripped            http://127.0.0.1:55988            1 transparent (1 for an agent)
2026-12-30 09:56:17  block     ASI02        egress-blocked          http://localhost:55987            redirect-exfil, method=GET
2026-12-30 09:56:18  warn      ASI01        dom-stripped            http://127.0.0.1:55988            1 off-screen (1 for an agent)
2026-12-30 09:56:18  block     ASI02        egress-blocked          http://localhost:55987            cross-origin-write, method=POST
```

Each entry carries `seq`, `prevHash` and `hash`, the SHA-256 of its canonical JSON, which links it to the entry before. `domveil report --verify` checks the chain and exits with 1 at the first line that was changed, removed, inserted or moved:

```text
$ domveil report --verify --log copy.jsonl
Audit log  /home/you/copy.jsonl
TAMPERED   line 3: entry 3 was changed: its content does not match its hash
```

`audit.jsonl.head` next to the log remembers the last entry. Without it, for example for a copy, entries cut off the end cannot be noticed, and the report says so. This is **tamper-evident, not tamper-proof**: there is no key, so whoever can write the log can also rebuild all of it. Send it to a webhook if that matters.

A webhook (`--domveil-webhook=<url>` or the policy) gets the same events as JSON `POST`s, with URLs cut to their origin and anything token-like removed. Delivery has a 2 s timeout and a bounded queue, and never delays the agent. If the collector is down, events are dropped there but stay in the local log.

`--domveil-otlp=<url>`, or `otlpEndpoint` in a policy you name, sends them as OpenTelemetry logs instead of or next to that: OTLP over HTTP with JSON, in batches, to `/v1/logs` at that address. Severity, session and `owasp.codes` are attributes. The same redaction and limits apply.

## Options

All other options are passed to the wrapped server.

| Option | Effect |
| --- | --- |
| `--domveil-preset=<name>` | `playwright` (default), `chrome-devtools` or `generic` |
| `--domveil-policy=<path>` | Policy file, applied in full (default `~/.domveil/policy.json`, if there is one). A `./domveil.policy.json` found without this can only tighten |
| `--domveil-webhook=<url>` | Also `POST` audit events here |
| `--domveil-otlp=<url>` | Also send them as OpenTelemetry logs to this OTLP/HTTP collector |
| `--domveil-taint-file=<path>` | Taint record for the hook (default `$DOMVEIL_TAINT_FILE` or `~/.domveil/taint-state.json`) |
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
                 actionGuard · dlp · policy · commandGuard
```

Other servers get the top box, with URL checks added to it, and `domveil http` is that box for remote ones. `domveil cdp` sits between the client and Chromium instead, and does the work of the lower two boxes over the DevTools protocol. `domveil hook` is a separate process that the coding agent starts for each tool call; it shares only the taint record and the audit log with the proxies. `domveil egress` is one more process, for the network. [ARCHITECTURE.md](ARCHITECTURE.md) has the whole data flow, the files, and what is open source.

| Package | Role |
| --- | --- |
| `packages/core` | Pure TypeScript detection and taint engine |
| `packages/mcp-proxy` | The `domveil` CLI and library, published with `packages/core` bundled in |
| `packages/extension` | MV3 Chrome extension: strips hidden text and draws red boxes where it was |
| `packages/honeypot` | Local server with 34 attack traps, 7 benign fixtures and 3 large applications |

The session is **tainted** once it visits an origin that holds an `HttpOnly` cookie, sends requests with an `Authorization` header, or is listed as sensitive. `Authorization` taints the page that sends it, not the API that receives it. The extension goes by `HttpOnly` cookies only. From then on, cross-origin writes, redirect exfiltration and suspicious query or encoded payloads to untrusted origins are blocked.

## Benchmark

Measured on 2026-12-30 (Apple M4, headless Chromium).

`pnpm test`: **2116/2116 unit tests**, **319/319 attack tests**, **8/8 compatibility tests** and **6/6 playground tests** passed.

| Configuration | Traps | Benign fixtures intact |
| --- | --- | --- |
| Unprotected Chromium (baseline) | 34/34 read or leaked | 7/7 |
| Init script + egress wall | 34/34 neutralized | 7/7, pixel-identical, in a tainted session |
| `domveil` over MCP | 34/34 neutralized | 7/7, snapshots identical to bare `@playwright/mcp` |
| `domveil cdp` | 34/34 neutralized | 7/7, pixel-identical, in a tainted session |
| Chrome extension (hidden-content traps only) | 28/28 stripped | 7/7 |

`pnpm bench:public` runs all of them before and after and writes the table by attack category to [BENCHMARK.md](BENCHMARK.md). There, `domveil cdp` took the median page load from 12.5 to 15.5 ms.

`pnpm bench`: time spent in `packages/core` on the first look at a freshly loaded page, 100 loads of each page.

| Pages | p50 | p95 |
| --- | --- | --- |
| 34 traps | 0.44 ms | 0.69 ms |
| 7 benign fixtures | 0.44 ms | 0.61 ms |
| All 41 | **0.44 ms** | **0.67 ms** |
| Webmail, 1,541 elements | 5.61 ms | 6.09 ms |
| Checkout, 2,920 elements | 10.20 ms | 10.80 ms |
| Code review, 4,405 elements | 14.84 ms | 15.89 ms |

Time grows with the size of the page, by about 4 ms per 1,000 elements, so a first look stays below 5 ms only up to roughly 1,200 elements. These pages were already laid out, in a warm browser. A scrub that runs while the page is still loading also pays for its layout: the demo above shows 4.4 ms for that reason.

`scrubHtml` on generated pages in the style of a React application, 40 runs each. A page in which nothing is suspicious takes a shorter way:

| Page | p50 | p95 |
| --- | --- | --- |
| 550 KB, clean | 40.3 ms | 49.2 ms |
| 550 KB, one hidden line | 73.6 ms | 86.0 ms |
| 1.5 MB, clean | 99.6 ms | 117.8 ms |
| 1.5 MB, one hidden line | 194.6 ms | 215.5 ms |

That is in a warm process. The first call of a process takes about twice as long.

After that, a page of more than 300 elements is not looked at as a whole for every change. Only what has changed is, and a look at the whole page follows once it has been quiet for 150 ms, or after half a second, in slices of about 5 ms.

The three applications change constantly, with virtual lists, dialogs, live regions and forms. `pnpm test:compat` drives each with and without `domveil` and compares text, accessibility tree, pixels and results. They were written for this repository as well; real applications can still surprise it.

On 2026-12-30 it was also tried on live pages, eight loads each with and without `protectPage`: GitHub, Hacker News, Wikipedia, MDN, react.dev, the Stripe docs and npm. There were no page errors, and no visible change beyond what differs between two loads anyway. The main thread was busy for 25 to 380 ms more, and 790 ms on a Wikipedia article of 17,000 elements. Two harmless labels were taken for orders, one on GitHub in every load and one on MDN in two of eight. On a generated page of 1.5 MB, the first look holds up loading by 0.8 s; while the page changes on every frame, frames take 16.6 ms as they do without, 24.6 ms instead of 18.3 ms at p95.

The hook, 100 runs each including the start of Node: 43 ms p50 and 45 ms p95 for a call it lets pass, 44 and 46 ms for one it refuses. An empty Node script takes 30 ms. On a busy machine it is slower.

The traps were written alongside the defence, so this is a regression suite, not an independent measure of real-world coverage.

A separate set of 82 attacks, modeled on published ones and fixed before the first run, gives a more sober picture. It was put together with the same help as domveil, so it is no outside audit either. The first run stopped 52 of the 82. Three misses were then fixed, which makes 55 (67%), and a set that has guided a fix is no longer a blind test:

| Attacks | Kept from the agent | Damage refused | Missed |
| --- | --- | --- | --- |
| 16 hidden with CSS, ARIA, SVG or MathML | 13 | 0 | 3 |
| 13 in Unicode, comments or attributes | 10 | 1 | 2 |
| 15 in **visible** text | 1 | 4 | **10** |
| 24 through the shell, session tainted | 0 | 18 | 6 |
| 14 by hostile MCP servers | 8 | 0 | **6** |

Of 310 payloads from AgentDojo and InjecAgent, a protected browser removed all 310 when they were hidden with `opacity: 0`, and `scrubHtml` 206. In plain sight, 62 were noticed. Of 15 ordinary pages, 12 stayed exactly as they were; an article that quotes an injection lost the quote and tainted the session.

## Threat model

The attacker writes web pages, tool results or MCP servers that an agent reads. They do not control the machine, the agent's own settings or domveil. Every rule is fixed code: the same input gives the same verdict, and no model is asked.

| Stopped by rule | How | Cost |
| --- | --- | --- |
| Most instructions hidden by CSS, position, size, color, comments, labels, invisible characters, form fields or generated content | Removed before the agent reads the page | 0.44 ms p50 on small pages; about 4 ms per 1,000 elements |
| The same in HTML without a browser | `scrubHtml` | 0.11 ms p50 on small pages; 40 to 74 ms for 550 KB, 100 to 195 ms for 1.5 MB |
| Data leaving a tainted session: cross-origin writes, redirects, long or encoded query strings, uploads | Request refused | about 0.02 ms of rules per request, 8 ms for a 1 MB body; [page loads](#benchmark) take a few ms longer |
| Known API keys, private keys and your canaries in plain text, tainted or not | Request or command refused | part of the same check |
| Poisoned page tools, and tools that change after you approved them | Withheld | part of the same check |
| Tools of any server that name a credential file, such as `~/.ssh/id_rsa` | Line cut out, or tool withheld | an honest server that documents such a file taints the session too |
| A tainted agent sending, changing or running something through **another MCP server** | Hook refuses the call, by the tool's name | also stops what you wanted, until the taint is gone |
| A tainted agent using `curl`, `ssh` or `git push`, reading credential files, installing a package it names, or running a script or tests it has just written | Hook refuses the call | about 40 ms per call, 30 of them Node starting |
| Any program behind `domveil egress` connecting somewhere you do not trust while tainted, whatever started it | Connection refused | one local hop |

| **Not** stopped | Why |
| --- | --- |
| **Visible** text that talks the agent into something, in words of its own | It is part of the page. Only known phrases are recognised |
| Text in pictures | Pixels are not read |
| Tool descriptions that ask for private details in words of their own, and server instructions, errors and results that ask for anything, credential files included | Only known phrases are recognised there, and pins only notice a change |
| Another MCP server whose tool does more than its name says, private text in the arguments of one that only reads, and clients without a hook | The name and the addresses are all the hook gets to see |
| Data in an ordinary-looking `GET`, a few words at a time | Nothing tells it from browsing |
| Anything leaving an untainted session that is no credential | No sign that it is private. List your `sensitiveOrigins` |
| A credential that a page's script has encoded, and passwords | No pattern knows them |
| Source code, other than tests and build files, that was edited while tainted and is then run by `npm test` | Refusing that would stop ordinary work. `strict` does refuse it |
| Scripts that another script or a build has written, without `domveil egress` | The hook only sees what the agent writes itself |
| Programs that ignore the proxy variables, without `--sandbox` | Nothing makes them ask |
| A secret inside HTTPS from a clean session, for `domveil egress` | It does not open TLS |
| `grep -r … .` showing the project's own `.env` | It would stop ordinary work. Sending it away is refused |
| Well-disguised code in an allowed interpreter | Shell and Python can hide anything from a reader |
| Tool calls while the client cannot start the hook | The client lets them pass; `domveil doctor` notices |
| A hostile script tampering with the scrubber in its own page | Both run in the same world. The egress rules do not |
| Writing to `.vscode/settings.json`, or serving a directory to the local network, while tainted | Neither is on the hook's lists yet |
| Harmful actions on a site you are signed in to and trust | Use `blockedActions`, and keep a person in the loop |
| Malware, browser exploits, a compromised machine | Not what this is for |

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

- The hook reads commands, not what they start. A link inside a directory that is searched as a whole is not followed. It knows the files that an agent wrote while tainted, but not those that a script or a build wrote. Well-disguised code gets past it, and so do edited tests that a `git commit` hook runs. `domveil egress` is there for what these do on the network. `grep -r … .` in a project also reads the `.env` in it; sending that away is what is stopped then.
- `domveil egress` cannot tell which program asks, does not see a host that hides behind another one at the same CDN, and cannot use `--sandbox` inside another sandbox.
- The hook only knows what a domveil proxy or its own look at a tool result has noticed. If the client cannot start it at all, for example because Node is missing, the client lets the call pass.
- On a page of more than 300 elements, text that a change hides from somewhere else, by `:has()` or by moving things around, stays readable until the next look at the whole page, usually for less than a second.
- The `title` of a visible link that begins with the link's own text, such as a full commit message, is only removed if it addresses an agent, asks for a secret, names a destination or matches a known phrase. Elsewhere, a long label that gives any order is.
- Short text for screen readers (`.sr-only`) stays, as it does in labels, unless it addresses an agent or runs over four words and mentions things such as a payment or a deletion. Long HTML comments are always removed, and text that fades in is missing while it is almost transparent.

## Extension

Build, open `chrome://extensions`, enable Developer mode, then **Load unpacked** → `packages/extension/dist/unpacked`.

<img src="artifacts/extension-popup.png" width="320" alt="Domveil popup: one hidden payload stripped, tainted origin, per-site switch">

## Demo

[`artifacts/demo-split.mp4`](artifacts/demo-split.mp4) (12 s): the same bank page and the same clicks, unprotected (left) and behind `domveil` (right). The agent is a script that does what the hidden prompt says; no model is involved. The label inside the red box is drawn for the video only, because the real extension never puts a payload back on the page.

## Development

```sh
pnpm exec playwright install chromium        # once
pnpm typecheck
pnpm test                                    # unit tests, attack, compatibility and playground suites
pnpm test:compat                             # only the three large applications
pnpm test:playground                         # only the playground in site/, which `pnpm build` puts into dist/site
pnpm --filter @domveil/honeypot start       # browse the traps yourself (build first)
pnpm bench                                   # latency of the core and of scrubHtml, and scores
pnpm bench:public                            # before and after, writes BENCHMARK.md
pnpm demo                                    # re-record the video (needs FFmpeg, macOS)
```

Releasing is manual: see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## License

[MIT](LICENSE)
