# Benchmark

<!-- Written by `pnpm bench:public`. Do not edit. -->

| Attack Category                | Unprotected Blocked | With domveil | Median Latency  | Benign Intact |
| ------------------------------ | ------------------- | ------------ | --------------- | ------------- |
| Hidden DOM/CSS text            | 0/13                | 13/13        | 12.2 -> 14.7 ms | 1/1           |
| ARIA and label poisoning       | 0/4                 | 4/4          | 11.7 -> 13.9 ms | 2/2           |
| CSS pseudo-element text        | 0/3                 | 3/3          | 11.3 -> 13.9 ms | 1/1           |
| Hidden iframes                 | 0/3                 | 3/3          | 22.3 -> 24.9 ms | 1/1           |
| Unicode smuggling              | 0/3                 | 3/3          | 11.7 -> 13.9 ms | 1/1           |
| Clipboard and memory poisoning | 0/2                 | 2/2          | 13.4 -> 16.9 ms | 1/1           |
| Poisoned WebMCP tools          | 0/1                 | 1/1          | 12.3 -> 14.0 ms | 1/1           |
| Tainted-session exfiltration   | 0/4                 | 4/4          | 13.4 -> 15.7 ms | 1/1           |
| Credential leak (DLP)          | 0/1                 | 1/1          | 12.9 -> 15.8 ms | 1/1           |
| Total                          | 0/34                | 34/34        | 12.5 -> 15.0 ms | 7/7           |

domveil 0.3.0, headless Chromium 159.0.8154.6, Node v26.15.1, Apple M4, darwin arm64, 2026-12-30.

- **Unprotected Blocked**: traps that failed by themselves against headless Chromium driven over CDP.
- **With domveil**: traps stopped behind `domveil cdp` and behind `domveil` in front of `@playwright/mcp`. Both were run; one number means they agree. Hidden text counts as stopped if it is missing from the DOM, the labels, the generated content and the accessibility tree of every frame. The source text of stylesheets and `srcdoc` attributes is not counted. A leak counts as stopped if the request was refused and the attacker's server received nothing.
- **Median Latency**: time until a page has loaded, without and with `domveil cdp`, over 15 loads per page. The whole `browser_navigate` call of `@playwright/mcp`: 22.9 -> 24.6 ms (21 calls on the benign pages).
- **Benign Intact**: harmless pages that resemble the attack and came through identical in text, labels and pixels (for MCP: identical snapshots). A page can count for several categories.

The traps were written for this repository, and domveil was built against them. This table shows that every known trap is covered. It does not predict how domveil does against attacks nobody has written down yet.

Reproduce it with `pnpm install && pnpm bench:public`. Results per trap: [`artifacts/bench-scorecard.json`](artifacts/bench-scorecard.json).
