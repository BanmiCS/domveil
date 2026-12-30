# T21: launch automation

Stops before `git push`, `npm publish`, `npm deprecate` and `gh release`.

- **README**: the numbers that a sceptic would dig up come first. `strict` does not arm a clean session, and the hook is no
  second layer for text that nobody noticed, so neither is claimed.
- **Challenge**: what a rule fails to notice may be reported in the open; what switches domveil off or leaks goes to the
  private advisory. The first 82 attack files are not in the repository, so new ones get a place of their own.
- **Playground**: `site/`, not a fifth package. `scrubDom` runs on a frame without scripts, under a policy that also keeps
  pasted HTML off the network. Relative addresses and no `CNAME`, as it lives under `/domveil/`.
- **Its frame is always laid out**, also behind the raw view: without a layout everything would count as hidden.
- **Tests**: a suite of its own, `pnpm test:playground`, served under the path it has on GitHub Pages.
- **Release script**: local checks stop it in both modes. Logins and the age exceptions stop `--execute` and are listed by a dry
  run. It waits for CI and tries the package with `npx` before the old versions are deprecated. Each step can be repeated.
- **Verify**: all suites, `pnpm sec-audit`, screenshots at 1440x900 and 390x844, a dry run, and `--execute` against stand-ins for
  `git push`, `gh`, `npm` and `npx` in a copy.
