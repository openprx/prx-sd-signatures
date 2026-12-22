# Source ledger

Every source this repository syncs, with the terms under which its data may be used and passed on. Whatever is on `main` is installed by every Sylvode SD client on its next `sd update`, so publishing a source here is a redistribution of its data.

This ledger records what the upstream terms say and what is still unknown. It is not legal advice, and it does not decide whether a given commercial use is allowed: those decisions are listed in [Open decisions](#open-decisions) and belong to the project owner. A source whose terms are unclear for a use must not be shipped for that use until its row says it may.

Checked on 2026-12-14. Licence files of GitHub sources were read from the repository's `LICENSE` file (GitHub licence API); web terms from the pages linked in each row.

## Columns

- **Licence**: the upstream licence or terms, as published.
- **Redistribution**: whether the data may be passed on, and the conditions.
- **Commercial use**: what the terms say about use by a company or in a paid product or service.
- **Attribution**: what must be kept when the data is passed on or used.
- **Withdraw**: how to stop publishing the source. Setting `<SOURCE>_ENABLED=false` in `sync.conf` stops future syncs but does **not** remove data already published; the source's file or directory must also be deleted in a commit. Clients drop it at their next `sd update`, which replaces `yara/` and `ioc/` as a whole (hash entries already imported into a client's database stay until that database is rebuilt).

## Hash lists (`hashes/`)

| Source | Files | Licence | Redistribution | Commercial use | Attribution | Withdraw |
|---|---|---|---|---|---|---|
| abuse.ch MalwareBazaar | `hashes/sha256/malwarebazaar.txt` | [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/) | Not stated separately for derived hash lists; **unconfirmed** | The Terms of Use say use by companies or individuals with commercial or for-profit needs **may require a paid subscription**, managed by Spamhaus; a contributor policy offers free commercial use after six months of contributions | Name abuse.ch as the source (good practice; the terms page is the reference) | `MALWAREBAZAAR_ENABLED=false`, delete the file |
| abuse.ch URLhaus (payloads) | `hashes/sha256/urlhaus.txt` | [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/) | As MalwareBazaar; **unconfirmed** | As MalwareBazaar: **may require a paid subscription** | As MalwareBazaar | `URLHAUS_ENABLED=false`, delete the file |
| abuse.ch ThreatFox | `hashes/md5/threatfox.txt` | [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/); the [ThreatFox FAQ](https://threatfox.abuse.ch/faq/) | As MalwareBazaar; **unconfirmed** | The Terms of Use say **may require a paid subscription**; a ThreatFox FAQ page says its data may be used commercially for free. The two disagree; treat the Terms of Use as binding until abuse.ch confirms otherwise | As MalwareBazaar | `THREATFOX_ENABLED=false`, delete the file |
| VirusShare | (off; git-ignored) | — | — | — | — | Off by default |
| Sylvode SD built-in | `hashes/sha256/builtin.txt` | MIT (this repository) | Yes | Yes | Keep the MIT notice | — |

## YARA rules (`yara/`)

| Source | Directory | Licence | Redistribution | Commercial use | Attribution | Withdraw |
|---|---|---|---|---|---|---|
| Sylvode SD built-in | `yara/builtin/` | MIT | Yes | Yes | Keep the MIT notice | — |
| Icewater (SupportIntelligence) | `yara/icewater/` | "RIL (Rick's Internet Licence) 3-Clause", [LICENSE](https://github.com/SupportIntelligence/Icewater/blob/master/LICENSE): BSD-3-Clause-like conditions plus informal clauses, and the author "reserves the right to amend this contract" | Yes, with the copyright notice and disclaimer | Not excluded, but the terms are not a standard licence and may change at the author's will: **unclear** | Copyright notice and disclaimer | `ICEWATER_ENABLED=false`, delete the directory |
| Neo23x0/signature-base | `yara/signature-base/` | [Detection Rule License 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE) (not CC-BY-NC, as this README said before) | Yes, keeping each rule's author, a link to the rule set and the licence | Yes (the licence allows selling copies) | When shared: author, link, licence. **When used on data, messages based on a match must keep the rule's author** if the rule supplies one | `SIGNATURE_BASE_ENABLED=false`, delete the directory |
| Yara-Rules/rules | `yara/yara-rules/` | [GPL-2.0](https://github.com/Yara-Rules/rules/blob/master/LICENSE) | Yes, under GPL-2.0, with the licence text; the rule files are their own source | Allowed by GPL-2.0; whether shipping GPL rule files beside a non-GPL engine is mere aggregation is a legal question: **owner decision** | Keep copyright notices and the licence | `YARA_RULES_ENABLED=false`, delete the directory |
| Elastic protections-artifacts | `yara/elastic/` | [Elastic License 2.0](https://github.com/elastic/protections-artifacts/blob/main/LICENSE.txt) | Yes; recipients must get the licence terms, notices kept | Allowed, except providing the software to third parties as a hosted or managed service, and circumventing licence-key functions: **a hosted or managed Sylvode SD offering needs a decision** | Keep notices; pass on the licence | `ELASTIC_ENABLED=false`, delete the directory |
| Google GCTI | `yara/gcti/` | [Apache-2.0](https://github.com/chronicle/GCTI/blob/main/LICENSE) | Yes, with the licence and NOTICE | Yes | Licence and notices | `GCTI_ENABLED=false`, delete the directory |
| ReversingLabs | `yara/reversinglabs/` | [MIT](https://github.com/reversinglabs/reversinglabs-yara-rules/blob/develop/LICENSE) | Yes | Yes | Keep the MIT notice | `REVERSINGLABS_ENABLED=false`, delete the directory |
| ESET malware-ioc | `yara/eset/` | [BSD-2-Clause](https://github.com/eset/malware-ioc/blob/master/LICENSE) | Yes | Yes | Keep the notice | `ESET_ENABLED=false`, delete the directory |
| InQuest yara-rules | `yara/inquest/` | [MIT](https://github.com/InQuest/yara-rules/blob/master/LICENSE) (not GPL, as this README said before) | Yes | Yes | Keep the MIT notice | `INQUEST_ENABLED=false`, delete the directory |

## IOC lists (`ioc/`)

| Source | File | Licence | Redistribution | Commercial use | Attribution | Withdraw |
|---|---|---|---|---|---|---|
| IPsum (stamparm) | `ioc/ip-blocklist.txt` (part) | [The Unlicense](https://github.com/stamparm/ipsum/blob/master/LICENSE) for the repository; IPsum aggregates other public lists, each with its own terms | Yes for the repository's own work; the aggregated lists: **unconfirmed** | **Unconfirmed** for the aggregated lists | None required by the Unlicense | `IPSUM_ENABLED=false`, rebuild or delete the file |
| FireHOL level1 | `ioc/ip-blocklist.txt` (part) | No licence file in [firehol/blocklist-ipsets](https://github.com/firehol/blocklist-ipsets); level1 is assembled from other lists, each with its own terms | **Unconfirmed** | **Unconfirmed** | Name FireHOL and the underlying lists (good practice) | `FIREHOL_ENABLED=false`, rebuild or delete the file |
| Emerging Threats compromised IPs | `ioc/ip-blocklist.txt` (part) | No published licence found for `blockrules/compromised-ips.txt` (an [open question](https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396) on the ET community forum) | **Unconfirmed** | **Unconfirmed** | Name Emerging Threats / Proofpoint (good practice) | `ET_COMPROMISED_ENABLED=false`, rebuild or delete the file |
| abuse.ch URLhaus (URLs) | `ioc/url-blocklist.txt` | [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/) | As the abuse.ch hash lists; **unconfirmed** | **May require a paid subscription** (as above) | As above | `URLHAUS_URLS_ENABLED=false`, delete the file |
| SANS ISC suspicious domains | — | — | — | — | — | Disabled; the feed no longer exists |

## Open decisions

For the project owner. Until each is decided, the free open-source client keeps today's sources, and no paid product, enterprise package, hosted service or mirror sold to customers ships a source whose row says **unconfirmed**, **unclear** or **may require a paid subscription** for that use.

**Owner decision, 2026-12-15:** Sylvode SD has no paid product, enterprise package, hosted service or mirror sold to customers, and none is planned. The free open-source client keeps every source listed above. Decisions 1 to 5 concern commercial or hosted offerings only and are not applicable while this holds; they must be settled before any such offering is proposed. The conditions that apply to every use (attribution, licence texts, the DRL 1.1 author rule of decision 6, withdrawal) still apply in full.

1. **abuse.ch (MalwareBazaar, URLhaus, ThreatFox)**: whether the project's use (a free open-source client, and any commercial offering) needs a Spamhaus subscription, or qualifies under the contributor policy. Ask abuse.ch or Spamhaus in writing and record the answer here.
2. **Icewater**: whether to keep a source whose terms the author may amend at will, for any commercial package.
3. **Yara-Rules (GPL-2.0)**: whether GPL rule files may ship in a package with the non-GPL engine (aggregation), for commercial packages.
4. **Elastic (ELv2)**: no hosted or managed service may offer these rules to third parties; decide before any such offering.
5. **IP lists (IPsum's sources, FireHOL level1, Emerging Threats)**: confirm the terms of each underlying list, or drop the lists from commercial packages.
6. **signature-base (DRL 1.1), in the Sylvode SD client**: when a scan reports a match of a signature-base rule, the message must keep the rule's `author` meta. From the Sylvode SD version after 2026-12-14, a detection of a rule from a downloaded source carries the rule's `author` (JSON field `author`, and `, author: <author>` at the end of the detail line). Older clients do not; nothing further to decide unless the requirement is read more widely.

Record each decision in this file with its date and the source of the answer (contract, e-mail, licence change).
