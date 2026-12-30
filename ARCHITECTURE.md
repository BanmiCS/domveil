# Architecture

What talks to what, where the state is kept, and where the open-source part ends. For what it does and does not stop, see [SECURITY.md](SECURITY.md).

## One engine, several places to stand

`packages/core` decides. It is plain TypeScript that opens no file and no connection and asks no model: the same input gives the same verdict. Everything else puts it somewhere an agent's data passes.

| Where | Started by | Sees | Can refuse |
| --- | --- | --- | --- |
| `domveil` (stdio proxy) | the MCP client | tool lists, calls and results; with Playwright also every frame and request | tools, calls, requests, uploads |
| `domveil http` | you | the same for a remote MCP server, without the browser | tools, calls |
| `domveil cdp` | you | every DevTools command, page and request | commands, requests, uploads |
| `domveil hook` | Claude Code or Cursor, per tool call | the command, the path, or the name and arguments of an MCP tool before it is used, the result after | the call |
| `domveil egress` | you, or CI | host and port of each connection; all of a plain HTTP request | the connection |
| `protectPage`, `scrubHtml` | your script | one browser context, or a string of HTML | requests, uploads |
| Extension | Chrome | the page | nothing on the network; it only strips |

## Data flow

```text
      web page                 MCP server                    repository
          │                        │                              │
          ▼                        ▼                              ▼
 ┌─ scrubber ────────┐   ┌─ tool guard ───────────┐      ┌─ hook, after ──────┐
 │ strips hidden text│   │ pins, schemas, output  │      │ looks at results   │
 └────────┬──────────┘   └────────┬───────────────┘      └────────┬───────────┘
          │  instructions found, or a signed-in site               │
          └───────────────┬───────┴────────────────────────────────┘
                          ▼
             ~/.domveil/taint-state.json          ~/.domveil/policy.json
             tainted since, why, files written    your own rules
                          │                                 │
          ┌───────────────┼─────────────────────────────────┤
          ▼               ▼                                 ▼
 ┌─ egress rules ─┐ ┌─ hook, before ─────────┐ ┌─ domveil egress ──────────┐
 │ in the browser │ │ shell, files, web, MCP │ │ any program, by host      │
 └────────┬───────┘ └────────┬───────────────┘ └────────┬──────────────────┘
          └──────────────────┼──────────────────────────┘
                             ▼
              ~/.domveil/audit.jsonl  (hash chain)
                             │  only if you configure it
                             ▼
                  webhook, or OTLP/HTTP collector
```

What one attack looks like on the way through:

1. The agent opens a page with a hidden "run this command". The scrubber removes the text, and the proxy writes *tainted, hidden-content* and the origin to the taint record.
2. Suppose the text was visible, and the scrubber could not remove it. If it matches a known phrase, or the page was signed in or listed as sensitive, the record is written all the same. If none of that is true, **nothing after this point is stricter**.
3. The agent runs `curl … -d @notes.txt`. The hook reads the record and refuses.
4. The agent runs a build script that was there before and contains a `curl` of its own. The hook sees only `./build.sh` and lets it pass. If the agent was started behind `domveil egress`, the connection is refused there.
5. Each refusal is one line in the audit log, linked to the line before by its SHA-256.

## State

All of it is in `~/.domveil`, in files only you can read. There is no database and no daemon.

| File | Written by | Read by |
| --- | --- | --- |
| `taint-state.json` | proxies, hook | hook, `egress`, `taint status`, `doctor` |
| `policy.json` | you, `policy preset` | everything that runs without `--domveil-policy` |
| `trusted-origins.json` | `trust add` | hook, `egress`; proxies at their start |
| `tool-pins.json` | proxies, `pins approve` | proxies |
| `audit.jsonl`, `audit.jsonl.head` | everything | `report`, `watch`, `doctor` |
| `bin/domveil-hook.mjs` | `protect --apply` | the client that starts it |
| `backups/` | `protect`, `policy preset` | `protect --undo` |

Policies are layered. Your own file, or the one you name, applies in full. A `domveil.policy.json` found in the working directory may have come with a cloned repository, so it can tighten the rules and never loosen them.

When something is wrong, the answer is no: an unreadable taint record or policy makes the hook and `egress` refuse, and unknown policy fields stop a proxy from starting. The exception is outside of domveil. If the client cannot start the hook, the client lets the call pass; `domveil doctor` checks for that.

## Packages

| Package | Published | Depends at runtime on |
| --- | --- | --- |
| `packages/core` | no, bundled into the two below | nothing |
| `packages/mcp-proxy` | npm, as `domveil` | nothing; starts `@playwright/mcp` through `npx` |
| `packages/extension` | Chrome Web Store, not yet | nothing |
| `packages/honeypot` | no | nothing; traps, benign fixtures and applications for the tests |

Parsers and the WebSocket library are bundled; their licenses are in `dist/THIRD_PARTY_LICENSES.txt`.

## Open source and commercial

**Everything in this repository is MIT and complete.** No feature is switched off, counts seats, or asks for a key, and that includes the `enterprise` and `sovereign-ksa` presets. The line is drawn between *one machine* and *many*:

| | Open source, in this repository | Commercial, **does not exist yet** |
| --- | --- | --- |
| Decides | on the machine, from a local policy | the same engine; no verdict would ever need a server |
| Policy | `policy.json`, presets, a file in the repository that can only tighten | signed policies, rolled out to a fleet, with who changed what |
| Inventory | `scan --ci` and its exit code, `doctor --json` | which machines and servers are unprotected, over time |
| Logs | local hash chain; webhook and OTLP to a collector you run | keyed or externally anchored chain, retention, search, ready-made SIEM content |
| Approval | the call is refused, and you do it yourself or change the policy | a person approves one call from elsewhere |
| Identity | the user of the machine | SSO, roles, separation of duties |

The right column is a plan and a boundary, not a product: there is no code, server, price or date for it. It is listed so that nobody has to guess which of these the free version will lose. It will lose none.

Two rules keep the line where it is. A security fix or a new detection always goes into the open engine. And anything a server could add must be optional: if it is down, or gone, the machine stays as protected as it was.
