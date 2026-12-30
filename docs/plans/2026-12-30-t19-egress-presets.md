# T19: egress guard, package and test-run rules, presets

Versions stay at 0.3.0. Stops before `git push`, `npm publish` and `gh release`.

- **`domveil egress`**: an HTTP/`CONNECT` proxy on 127.0.0.1, without dependencies. For every request it reads the policy and
  the taint again. While tainted, only this machine and trusted origins are reachable, and tunnels that were open before are
  cut. Plain HTTP is searched for secrets; inside TLS nothing can be read, so there only the host counts. `--exec` starts a
  program with the proxy variables. Those are a request, not a wall: a program can ignore them. `--sandbox` (macOS) makes the
  kernel refuse every other way out.
- **Events** are `network-allowed` and `network-blocked`, not `egress-blocked`: that one renews the taint, and a tool that
  retries its telemetry every minute would keep the machine tainted for good.
- **Hook**: fetching and running packages by name is refused while tainted (`package-install`). `npx tsc` stays allowed if
  `node_modules/.bin/tsc` is there. Test runners and builds are refused if a manifest or a test was written since. `git clone`
  counts as writing.
- **`taintMode`**: `balanced` is the default. `strict` also refuses installs from a manifest, code given on the command line,
  builds and tests after any edit in the project, `git fetch` and web searches.
- **`~/.domveil/policy.json`** is the user's own policy, in force unless `--domveil-policy` names another. A file found in a
  repository can still only tighten.
- **New fields**: `taintMode`, `extraSecrets`, `requirePins`, `requireAuditIntegrity`, `localOnly`, `scanFailOn`.
  `domveil policy preset <default|strict|enterprise|sovereign-ksa>` writes them and keeps the user's own lists.
- **Puppeteer uploads**: another DevTools session cannot see `DOM.setFileInputFiles`, so the guard goes into the client itself.
- **Edge cases**: a broken policy or record refuses; `localhost.evil.test` is not this machine; a gzipped body is unpacked
  before it is searched; the proxy refuses to connect to itself; an agent cannot switch presets.
- **Verify**: unit tests per rule, real `curl`/`python`/`node` through a real proxy, the packed tarball, all existing suites.
