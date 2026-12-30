# T16: hook bypasses, `doctor`, `trust`, `pins diff`

Branch `feat/v1.0-browser-to-shell`. Versions stay at 0.3.0. No push, publish or release.

The brief arrived cut off in the middle of `pins diff`. The rest of section 3 and the SDK are not part of this ticket.

## Design

- **Broad searches.** `core/protectedPaths.ts` knows which directories hold credentials somewhere below. While tainted, a recursive program or tool may not start there; `ls ~` may.
- **What leaves.** `git push`, `docker run`, publishing a package, writing with `gh` and `WebFetch` count as traffic. The arguments of `curl` and `wget` are read by their own rules, because everything that is no option is an address to them.
- **Loopback.** Stays reachable while tainted, if the full secret scan finds nothing in the command. Variables that reroute (`http_proxy`), `--unix-socket` and option files do not count as loopback.
- **`writtenPaths`.** In the taint record. The hook notes them before it lets a call pass, under the lock, by real path. Running, sourcing or `chmod +x` of one is refused, also within one command line. If there are too many, or the record is unreadable, every script counts as written.
- **`domveil trust`.** `~/.domveil/trusted-origins.json`, origins the user trusts. Added to `trustedOrigins` by `resolveSettings`, so it holds for the proxies too. `blockedOrigins` wins. A broken file stops the start.
- **Denials.** Two lines: what and why, then the one command that lifts it. The agent does not get to read origins.
- **`doctor`.** Read-only. The self-test runs the installed hook against a taint record in a temporary directory.
- **`pins diff`.** Pins keep the scrubbed schema from now on. Older pins get it the next time the same tool is offered.

## Order

1. core: paths, guard, record; unit tests with a corpus of bypasses and one of ordinary work
2. proxy: hook, trust, protect upgrade
3. doctor, pins diff
4. e2e, README, gate, commit
