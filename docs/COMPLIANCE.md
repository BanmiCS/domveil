# Compliance mapping: the `sovereign-ksa` and `enterprise` presets

**domveil is not certified, accredited or approved by anyone, and installing it does not make you compliant.** The frameworks below bind organisations, not tools. This page says which technical requirement a setting can help with, and what it leaves to you. Have it checked by whoever signs your assessment.

The mapping was made on 2026-12-30 from public texts. On 2026-12-31 every NCA number and title in it was compared with the official English PDF of ECC-2:2024 (4 main domains, 28 subdomains, 108 main controls, 92 subcontrols), the SAMA ones with the SAMA Rulebook, and the PDPL articles with the translation that SDAIA publishes. For the NCA, the Arabic version is the binding one.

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
| **NCA ECC-2:2024, 2-12** Cybersecurity Event Logs and Monitoring Management | Supports 2-12-3-1 (event logs) and 2-12-3-3 (SIEM): every verdict in a hash-chained JSONL log; OTLP to a local collector that feeds your SIEM; `report --verify` | Continuous monitoring (2-12-3-4), and keeping logs for at least 12 months (2-12-3-5). **domveil neither rotates nor retains logs** |
| **NCA ECC-2:2024, 2-7** Data and Information Protection | Supports 2-7-2 (protection based on the classification level): national IDs, IBANs and credentials are refused on their way out, where they can be read | Classification. What has no fixed shape, such as names, addresses and health data, is not recognised |
| **NCA ECC-2:2024, 4-2** Cloud Computing and Hosting Cybersecurity | Supports it only by not adding to it: domveil runs on the machine, and no cloud service of ours is involved | 4-2-3-1 and 4-2-3-2 for wherever your model, browser and agent run |
| **SAMA CSF 1.0, 3.3.14** Cyber Security Event Management | The same log, with severities and OWASP codes | Use cases, alerting, response |
| **SAMA CSF 1.0, 3.3.5** Identity and Access Management | Reading credential files is refused to a tainted agent | Accounts, roles, reviews. domveil has no users |
| **SAMA CSF 1.0, 3.3.9** Cryptography | SHA-256 for the chain and for pins | It has no key: tamper-evident, not signed. No encryption at rest |
| **PDPL, Art. 19** technical measures to protect personal data | Taint, egress rules, the patterns above | Everything organisational |
| **PDPL, Art. 20** breach notification | The log says when something was refused, and by which rule | Noticing what was *not* refused; notifying within the deadline |
| **PDPL, Art. 29** transfers outside the Kingdom | A tainted session reaches `trustedOrigins` only; `localOnly` for the logs | A clean session may connect anywhere. domveil does not know in which country a server is |

The PDF writes subcontrols with dots in the text (`2.12.3.5`) and with hyphens in its list of updates (`2-12-3-5`). They are the same.

## Data residency and privacy are not in the ECC any more

Many summaries still quote ECC-1:2018 here. According to Appendix (C) of the 2024 version:

- **4-2-3-3**, which required an entity's information to be hosted and stored inside the Kingdom, is **deleted**. Data localization moved to the National Data Management Office (NDMO) at SDAIA.
- **2-7-3-1 to 2-7-3-3**, on data ownership, classification and privacy, are **deleted** as well, and entities are referred to the NDMO. What is numbered 2-7-3 now is the periodic review.

So `localOnly`, the Saudi ID patterns and the limits on where a tainted session may send data support your work on the **PDPL** and the **NDMO standards**, both with SDAIA. They are no evidence for an ECC control about data residency, because there is none.

## How the two Saudi patterns work

- **National ID and Iqama**: ten digits starting with 1 or 2, in Western or Arabic-Indic numerals, with a valid check digit, **and** a word such as `national id`, `iqama` or `الهوية` next to it. Without the word, too many order numbers would match.
- **IBAN**: the length for its country and the mod-97 check. Countries that are not in the built-in list are missed.

Both are found in plain text, and behind percent, base64 or hex encoding. Neither is found inside HTTPS by `domveil egress`, in pictures, or if a script splits them.

## Sources

- National Cybersecurity Authority: [Essential Cybersecurity Controls, ECC-2:2024](https://cdn.nca.gov.sa/api/files/public/upload/86e09090-44e4-481f-bc28-355673607654_ECC--2024-EN.pdf), English PDF, SHA-256 `146505199e5374d99302fc3d7e1fdc73b6e2f3292fefd535d5dd891294a81db1`. The latest version is on [nca.gov.sa](https://nca.gov.sa/)
- Saudi Central Bank: [SAMA Cyber Security Framework 1.0](https://rulebook.sama.gov.sa/en/cyber-security-framework-2), May 2017
- SDAIA: [Personal Data Protection Law](https://sdaia.gov.sa/en/SDAIA/about/Documents/PersonalDataProtectionLaw.pdf) and its [Regulation on Personal Data Transfer Outside the Kingdom](https://sdaia.gov.sa/Documents/RegulationonPersonalDataEN.pdf), English translations
- NDMO at SDAIA: [Data Management and Personal Data Protection Standards](https://sdaia.gov.sa/en/SDAIA/about/Documents/DataManagementPersonalDataProtectionStandards.pdf)
