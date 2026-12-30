# Compliance mapping: the `sovereign-ksa` and `enterprise` presets

**domveil is not certified, accredited or approved by anyone, and installing it does not make you compliant.** The frameworks below bind organisations, not tools. This page says which technical requirement a setting can help with, and what it leaves to you. Have it checked by whoever signs your assessment.

The mapping was made on 2026-12-30 from public texts. The NCA control numbers come from secondary sources, not from the official PDF, so compare them with your own copy.

```sh
domveil policy preset sovereign-ksa --print    # look at it first
domveil policy preset sovereign-ksa            # write ~/.domveil/policy.json; the old one is backed up
```

## What the presets set

| | `default` | `strict` | `enterprise` | `sovereign-ksa` |
| --- | --- | --- | --- | --- |
| `taintMode` | balanced | strict | strict | strict |
| `taintTtlMinutes` | 15 | 30 | 60 | 60 |
| `requirePins` (no `--domveil-no-pin`) | – | – | yes | yes |
| `requireAuditIntegrity` (a damaged log stops work) | – | – | yes | yes |
| `scanFailOn` for `scan --ci` | high | high | medium | medium |
| Slack, Google, GitLab and npm tokens | – | – | yes | yes |
| Saudi national ID and Iqama numbers, IBANs | – | – | – | yes |
| `localOnly`: webhook, collector and remote MCP servers only on this machine or in `trustedOrigins` | – | – | – | yes |

`localOnly` covers what **domveil** sends. The agent itself still talks to its model provider, and that is usually the larger transfer of data. No setting here changes that.

## Mapping

| Requirement | What helps | What is left to you |
| --- | --- | --- |
| **NCA ECC-2:2024, 2-12** event logs and monitoring | Every verdict in a hash-chained JSONL log; OTLP to a local collector that feeds your SIEM; `report --verify` | Collection, review, and keeping logs for the required time (12 months in 2-12-3-5). **domveil neither rotates nor retains logs** |
| **NCA ECC-2:2024, 2-7** data and information protection | National IDs, IBANs and credentials are refused on their way out, where they can be read | Classification. What has no fixed shape, such as names, addresses and health data, is not recognised |
| **NCA ECC-2:2024, 4-2** cloud and hosting | Runs on the machine; no service of ours is involved | Where your model, browser and agent run |
| **SAMA CSF 1.0, 3.3.14** cyber security event management | The same log, with severities and OWASP codes | Use cases, alerting, response |
| **SAMA CSF 1.0, 3.3.5** identity and access management | Reading credential files is refused to a tainted agent | Accounts, roles, reviews. domveil has no users |
| **SAMA CSF 1.0, 3.3.9** cryptography | SHA-256 for the chain and for pins | It has no key: tamper-evident, not signed. No encryption at rest |
| **PDPL, Art. 19** technical measures to protect personal data | Taint, egress rules, the patterns above | Everything organisational |
| **PDPL, Art. 20** breach notification | The log says when something was refused, and by which rule | Noticing what was *not* refused; notifying within the deadline |
| **PDPL, Art. 29** transfers outside the Kingdom | A tainted session reaches `trustedOrigins` only; `localOnly` for the logs | A clean session may connect anywhere. domveil does not know in which country a server is |

## How the two Saudi patterns work

- **National ID and Iqama**: ten digits starting with 1 or 2, in Western or Arabic-Indic numerals, with a valid check digit, **and** a word such as `national id`, `iqama` or `الهوية` next to it. Without the word, too many order numbers would match.
- **IBAN**: the length for its country and the mod-97 check. Countries that are not in the built-in list are missed.

Both are found in plain text, and behind percent, base64 or hex encoding. Neither is found inside HTTPS by `domveil egress`, in pictures, or if a script splits them.

## Sources

- NCA ECC-2:2024, by way of [786 Cyber](https://786cyber.com/frameworks/nca-ecc-2), [Skyline](https://alskyline.com/kb/compliance-nca-ecc-guide-2026) and [BD Emerson](https://www.bdemerson.com/article/nca-ecc)
- [SAMA Cyber Security Framework 1.0](https://rulebook.sama.gov.sa/en/cyber-security-framework-2), May 2017
- [Personal Data Protection Law](https://sdaia.gov.sa/en/SDAIA/about/Documents/Personal%20Data%20English%20V2-23April2023-%20Reviewed-.pdf), English translation by SDAIA
