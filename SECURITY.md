# Security policy

## Reporting a vulnerability

Report it privately at <https://github.com/BanmiCS/domveil/security/advisories/new>. Please do not open a public issue for something that can be used against people today.

**What may be public**: a text, a page or a command that a rule fails to notice, and nothing more. The README says that such gaps exist, and [reports of them](https://github.com/BanmiCS/domveil/issues/new?template=bypass-report.md) are welcome in the open. **What has to be private**: anything that switches domveil off or stops the scrubber for a whole page, lifts the taint, changes the policy or the audit log, reaches a proxy from outside, or gets a secret out. If in doubt, private.

Say which version, which part (proxy, `cdp`, `http`, `hook`, `egress`, library or extension), what an attacker controls, and what happens. A page or a command that reproduces it is worth more than a long text. Leave real credentials and other people's data out.

What to expect: this is maintained by one person. You should have an answer within 7 days; if not, ask again in a public issue *without* the details. A confirmed bypass gets a regression test, a fix, and a line in the release notes with your name if you want it there. There is no bounty.

Only the latest release is supported.

**In scope**, on either way: anything that gets hidden instructions past the scrubber, data past the egress rules or credentials past the scan although the [threat model](README.md#threat-model) says it is stopped; anything that lifts the taint, changes the policy or rewrites the audit log unnoticed from a web page, a tool result, an MCP server or a cloned repository; a proxy that can be reached from another machine or from a web page; secrets in a log, a webhook or an error message.

**Not a vulnerability**: what the tables below already say is not stopped. If you know a way to stop it by a fixed rule and without breaking ordinary work, open an issue.

Testing is welcome on your own machine. Do not test against other people's sites or accounts.

## What is trusted

domveil assumes an attacker who writes web pages, tool results, MCP servers or repositories that an agent reads. It trusts you, your operating system, Node, Chrome, the client that starts the hook, `~/.domveil`, and the policy file you name.

It runs as you, with your rights. So does the agent. **A program that already runs as you can delete `~/.domveil/taint-state.json`, rewrite the policy or rebuild the audit log.** The hook refuses such commands to a tainted agent, and `domveil egress --sandbox` protects these files from what it runs, but neither is a boundary between users. If you need one, run the agent in a container or a virtual machine, or as another user, and domveil outside of it.

## What each layer can and cannot do

| Layer | Holds against | Does not hold against |
| --- | --- | --- |
| **Scrubber** (proxy, `cdp`, library, extension) | text a person cannot see: CSS, position, size, color, comments, labels, invisible characters | **visible** text; text in pictures, video or canvas; a hostile script that interferes with the scrubber in its own page |
| **Egress rules in the browser** | cross-origin writes, redirects, long or encoded query strings and uploads of a tainted session; known credentials at any time | a few words at a time in an ordinary `GET`; WebRTC and WebTransport; a site you trust that is itself hostile |
| **Shell hook** | commands that send data, read credentials, install packages by name, run tests that were just edited, or change what runs later; tools of other MCP servers whose name says that they send, change or run something | **anything in a clean session but credentials in the command itself**; another MCP server whose tool does something else than its name says, or that is given private text to "search" for; well-disguised code in an allowed interpreter; what a build or script does by itself; a client that fails to start the hook |
| **`domveil egress`** | any program that uses the proxy, whatever started it: `python`, `node`, `curl`, scripts of scripts | without `--sandbox`, a program that ignores the proxy variables |
| **`domveil egress --sandbox`** (macOS) | those too: the system refuses every connection but the ones to this machine | a service on this machine that passes data on; Linux and Windows, where the option does not exist |
| **Tool pins and phrases** | a tool that changes after its first look; known phrases in descriptions and results; names, descriptions and parameters that name a credential file such as `~/.ssh/id_rsa` | a tool that is hostile from the start in words of its own; a *result*, an error or server instructions that ask for such a file in words of their own |
| **Audit log** | silent changes to single entries | someone who can write the file and rebuilds all of it |

Five things that are easy to get wrong:

1. **`HTTPS_PROXY` is a request, not a wall.** Programs may ignore it. Only `--sandbox`, a container without another route, or a firewall makes it binding.
2. **HTTPS is not opened.** `domveil egress` sees the host and port of an encrypted connection, not its content. That is enough to refuse it, not to find a secret in it. A clean session can therefore send a secret over HTTPS through `egress` unnoticed; the browser layer and the hook are what look for that.
3. **A trusted origin is trusted with everything.** Putting `github.com` in `trustedOrigins` lets a tainted agent write to every repository, gist and issue there, the attacker's included.
4. **The taint decides.** If nothing noticed the hostile page, nothing after it is stricter, except for credentials. Visible text in words of its own is the common case. List the origins that matter in `sensitiveOrigins`, so that a visit is enough.
5. **`"mode": "audit"` protects nothing.** It only reports.

## Where data goes

Nowhere, unless you say so. There is no telemetry, no account and no update check, and no model is asked. Data leaves domveil only to a `webhook` or `otlpEndpoint` that you configure, without URLs, arguments or page text. With `localOnly` in the policy even those must be on this machine or in `trustedOrigins`. `npx` itself fetches packages from the npm registry: `domveil`, and `@playwright/mcp@latest` unless you pin it with `--domveil-server`.

## How it is checked

34 attack traps, 7 benign fixtures and 3 large applications run on every push, next to unit tests and `gitleaks`; `semgrep` is run by hand before a release. The traps were written by the authors of the defence, so passing them says that nothing broke, not that nothing gets through. There has been no external audit.
