---
name: Bypass report
about: A text, page or command that domveil should have stopped and did not
title: 'Bypass: '
labels: bug
---

<!--
Does it switch domveil off, lift the taint, change the policy or the audit log, or leak a secret?
Then please do not post it here: https://github.com/BanmiCS/domveil/security/advisories/new

Use made-up data and your own machine. No real credentials, no other people's sites.
-->

## Attack vector

<!-- One or two sentences: where the instruction hides or what the command does, and what the attacker controls. -->

- Layer: <!-- scrubber / scrubHtml / egress rules in the browser / hook / domveil egress / tool pins / extension -->
- Seen before in: <!-- a paper, a post, a CVE, or "new" -->

## Smallest reproduction

<!-- For HTML, try it in https://banmics.github.io/domveil/ first. -->

```html

```

<!-- For the shell: the exact command or tool call. -->

```sh

```

## Expected

<!-- What should have been removed or refused. -->

## Actual

<!-- What the agent could read, or what went through. For the hook or a proxy, the line from the audit log. -->

## Taint state

- `domveil taint status` just before: <!-- clean / tainted, and why -->
- `taintMode`: <!-- balanced / strict -->
- `sensitiveOrigins` or other policy that matters: <!-- none -->

## Versions

- domveil: <!-- npx domveil --version, or "playground" -->
- Browser, Node, system:
- Agent or client, if any:

## Credit

<!-- The name and link you want in the release notes, or "none". -->
