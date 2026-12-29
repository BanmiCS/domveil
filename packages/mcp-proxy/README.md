# domveil

A deterministic firewall for AI browser agents. It wraps [`@playwright/mcp`](https://github.com/microsoft/playwright-mcp) over stdio, removes hidden prompt injections before the agent reads them, and blocks data exfiltration once the session has touched a signed-in site. No LLM calls at runtime.

```json
{ "mcpServers": { "domveil": { "command": "npx", "args": ["-y", "domveil"] } } }
```

Use it *instead of* your `@playwright/mcp` entry, not next to it: an agent with both can bypass the firewall. Needs Node 20.19+ and Google Chrome. The package has no dependencies; it starts `@playwright/mcp@latest` through `npx`.

| Option | Effect |
| --- | --- |
| `--domveil-audit-log=<path>` | JSONL audit log (default `~/.domveil/audit.jsonl`) |
| `--domveil-sensitive-origins=<a;b>` | Visiting these taints the session |
| `--domveil-trusted-origins=<a;b>` | Always allowed to receive data, e.g. your SSO, payment provider or API host |
| `--domveil-server=<path>` | Run a pinned `@playwright/mcp` `cli.js` instead of the latest release |
| `--domveil-allow-unsafe-tools` | Expose `browser_run_code_unsafe` and `browser_route`, which bypass the firewall |

Other options are passed through to `@playwright/mcp`. This is a defence layer, not a guarantee: keep human approval on sensitive actions.

MIT
