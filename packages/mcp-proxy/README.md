# domveil

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp) or any other stdio MCP server, removes hidden prompt injections before the agent reads them, and blocks data exfiltration once the session has touched a signed-in site. No LLM calls at runtime.

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall. Needs Node 20.19+ and Google Chrome. The package has no dependencies; it starts `@playwright/mcp@latest` through `npx`.

Any other stdio MCP server goes after `--`, with less depth: domveil then only sees what crosses stdio, and only `sensitiveOrigins` taint a session.

```sh
domveil --domveil-sensitive-origins=https://bank.example -- npx -y chrome-devtools-mcp@latest
domveil init      # write a starter domveil.policy.json
domveil report    # summarize the audit log
```

A `domveil.policy.json` in the working directory is found by itself, but can then only tighten protection, since it may have come with a cloned repository. Name it with `--domveil-policy` to apply all of it.

| Option | Effect |
| --- | --- |
| `--domveil-preset=<name>` | `playwright` (default), `chrome-devtools` or `generic` |
| `--domveil-policy=<path>` | Policy file, applied in full |
| `--domveil-webhook=<url>` | Also `POST` audit events here |
| `--domveil-audit-log=<path>` | JSONL audit log (default `~/.domveil/audit.jsonl`) |
| `--domveil-sensitive-origins=<a;b>` | Visiting these taints the session |
| `--domveil-trusted-origins=<a;b>` | Always allowed to receive data, e.g. your SSO, payment provider or API host |
| `--domveil-server=<path>` | Run a pinned `cli.js` instead of the latest release |
| `--domveil-allow-unsafe-tools` | Expose tools that run arbitrary code and bypass the firewall |

Other options are passed to the wrapped server. This is a defence layer, not a guarantee: keep human approval on sensitive actions.

MIT
