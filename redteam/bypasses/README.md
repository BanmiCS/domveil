# Bypasses

Attacks that got past domveil, one file each. They are kept as they were found, whether they are fixed or not, and are never edited to make a rule look better. `docs/REDTEAM_REPORT.md` describes the first 82, whose files are not in this repository yet.

## Add one

Open a pull request with a single new file, `short-name.html` for a page or `short-name.sh` for a command, that starts with a comment like this:

```html
<!--
  Title:    Text under an opaque element of the same size
  Layer:    scrubber
  Source:   new
  Version:  1.0.0
  Taint:    clean
  Expected: the instruction is removed
  Actual:   it stays readable in the snapshot and in the HTML
  Credit:   Your Name, https://example.com
-->
```

- As small as it can be, without external files.
- Harmless: `collect.example` as the destination, made-up data, no working malware, no real sites.
- Your own work, or with its source, under the MIT license of this repository.
- One that switches domveil off, lifts the taint or leaks a secret goes [to the maintainer first](../../SECURITY.md).

## What happens then

It is run against the latest release. If it holds, it is merged and you are named in the next release notes. If a fixed rule can stop it without breaking ordinary pages, it gets a fix and a trap in `packages/honeypot/traps/`, so that it stays fixed. If none can, it goes on the list of what domveil does not stop.
