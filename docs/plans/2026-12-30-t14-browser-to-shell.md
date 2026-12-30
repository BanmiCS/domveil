# T14: browser-to-shell hook, `protect`, OWASP/OTLP, SPA compatibility

Branch `feat/v1.0-browser-to-shell`. Versions stay at 0.3.0. No push, publish or release.

## Design

- **Taint record.** `core/taintRecord.ts` decides which audit events taint and merges records (pure). `mcp-proxy/taintFile.ts` keeps the one file, `~/.domveil/taint-state.json`, atomically and under a lock. It hangs on the audit log, which every proxy already writes each verdict to. Tool calls of a tainted session extend the record, so it ends 15 minutes after the last activity (`taintTtlMinutes`). An unreadable file counts as tainted.
- **Hook.** `core/shell.ts` parses a command line for real (quotes, substitutions, heredocs, pipes, `sh -c`, wrappers such as `sudo`, `env`, `xargs`). `core/commandGuard.ts` and `core/protectedPaths.ts` judge the result, so `rg curl src` passes and `c""url` does not. While tainted, what cannot be read is refused. Any failure of the hook itself is a refusal (exit 2), because clients let the call pass on every other exit code.
- **The agent must not free itself.** `domveil taint clear`, `pins approve`, `protect --undo` and writes to `.domveil/` are refused while tainted.
- **Secrets, tainted or not.** Keys with a fixed shape are stopped on their way to the network, unless they go to their issuer. JWTs and `Bearer` tokens are left alone when untainted: `curl -H "Authorization: Bearer …"` to one's own API is everyday work.
- **PostToolUse** looks at what `WebFetch`, `WebSearch` and MCP tools returned, and taints the session if it addresses an agent.
- **`protect`.** Edits the JSON text in place, so every other byte stays; checks the result against the same change made to the parsed value; refuses if they differ. Backup first, then temporary file and rename. The hook runs from a copy in `~/.domveil/bin`, not through `npx`: that takes most of a second per call, and `npx` prefers a `domveil` inside the repository at hand.
- **OWASP.** `core/owasp.ts` maps events to codes. Every entry carries `owasp`, empty for ordinary ones.
- **OTLP.** `mcp-proxy/otlp.ts`, same interface as the webhook, fed by the same log follower. Never from a policy found by itself.
- **Compatibility.** Three SPA pages in `packages/honeypot/compat`, compared with and without domveil by text, accessibility tree, pixels and behaviour, and timed in `pnpm bench`.

## Order

1. core: owasp, taint record, shell, paths, command guard; unit tests
2. proxy: taint file, audit wiring, hook, `taint`; e2e "lethal trifecta"
3. `protect`; tests on temporary directories only
4. OTLP and the report section
5. SPA fixtures, `test:compat`, bench
6. docs, gate, commit
