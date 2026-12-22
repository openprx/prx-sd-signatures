# Sylvode SD Signatures

Open-source threat intelligence database for [Sylvode SD](https://github.com/sylvode/sd) antivirus engine.

This repository aggregates malware signatures, YARA detection rules, and IOC blocklists from multiple free and open-source threat intelligence feeds. It is updated automatically every 6 hours via GitHub Actions.

## Quick Start

```bash
# Clone the repository
git clone https://github.com/sylvode/sd-signatures.git

# Sync all sources (downloads latest signatures)
cd sd-signatures
./sync.sh

# Use with Sylvode SD engine
sd import sd-signatures/hashes/sha256/malwarebazaar.txt
sd scan /path/to/file
```

## Directory Structure

```
sd-signatures/
├── hashes/              # Hash-based signatures
│   ├── sha256/          #   SHA-256 blocklists (one per source)
│   └── md5/             #   MD5 blocklists (ThreatFox; VirusShare when enabled)
│
├── yara/                # YARA detection rules (38,800+ rules)
│   ├── builtin/         #   Sylvode SD curated rules (MIT licensed)
│   ├── signature-base/  #   Neo23x0 APT/crime rules
│   ├── yara-rules/      #   Community rules
│   ├── reversinglabs/   #   Commercial-grade open-source rules
│   ├── elastic/         #   Endpoint protection rules
│   ├── icewater/        #   Archived large rule set
│   ├── gcti/            #   Google threat intelligence
│   ├── eset/            #   APT tracking rules
│   └── inquest/         #   Document malware rules
│
├── ioc/                 # Indicators of Compromise
│   ├── ip-blocklist.txt    # Malicious IPs (IPsum + FireHOL + ET)
│   ├── domain-blocklist.txt # Malicious domains (no source enabled at present)
│   └── url-blocklist.txt   # Malicious URLs (URLhaus)
│
├── clamav/              # ClamAV databases, local only (git-ignored, off by default)
├── sync.sh              # Main synchronization script
└── sync.conf            # Source configuration
```

## Sources

### Hash Signatures

| Source | Type | Endpoint | Auth-Key |
|--------|------|----------|----------|
| abuse.ch MalwareBazaar | SHA-256, last 48 h | `mb-api.abuse.ch/v2/files/exports/<key>/recent.csv` | URL path |
| abuse.ch URLhaus | SHA-256 of payloads, last 3 days (max 1000) | `urlhaus-api.abuse.ch/v1/payloads/recent/` | `Auth-Key` header |
| abuse.ch ThreatFox | MD5 IOCs, past 6 months | `threatfox-api.abuse.ch/v2/files/exports/<key>/full.csv.zip` | URL path |
| VirusShare | MD5 | `virusshare.com/hashfiles/` (off by default) | none |

abuse.ch Feodo Tracker no longer publishes a malware hash list, so it is not synced.

The abuse.ch data falls under the [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/), which say that
commercial or for-profit use may require a paid subscription; see [SOURCES.md](SOURCES.md) before using
this data in a commercial product or service.
`sync.conf` names the official page each endpoint comes from.

### YARA Rules

| Source | Rules | License | Status |
|--------|-------|---------|--------|
| Sylvode SD Built-in | 64 | MIT | Active |
| Icewater | 16,432 | RIL 3-Clause (non-standard) | Archived |
| Neo23x0/signature-base | ~500 | Detection Rule License 1.1 | Active |
| Yara-Rules/rules | ~300 | GPL-2.0 | Active |
| Elastic protections | ~200 | Elastic License 2.0 | Active |
| ReversingLabs | ~100 | MIT | Active |
| Google GCTI | ~100 | Apache-2.0 | Archived |
| ESET IOC | ~50 | BSD-2-Clause | Active |
| InQuest (`.rule` files) | ~40 | MIT | Unchanged since 2022 |

### IOC Feeds

| Source | Type | Content | License |
|--------|------|---------|---------|
| IPsum (aggregated) | IP | 585K+ IPs | Unlicense; aggregated lists unconfirmed |
| FireHOL level1 | IP | Aggregated from 400+ feeds | Unconfirmed |
| Emerging Threats | IP | IDS rule-based | Unconfirmed |
| URLhaus (`recent.csv` export, key in URL path) | URL | Malware distribution URLs | abuse.ch Terms of Use |

The SANS ISC suspicious-domain feed no longer exists (its official feed list has no
replacement), so it is disabled and the domain list is not rebuilt.

### ClamAV

ClamAV is off by default. The official CDN serves its databases to `freshclam` only,
and the `.cvd` files are git-ignored, so the scheduled sync never published them. Use
`freshclam` for a local ClamAV database.

## Hash File Format

All hash blocklists use a unified text format:

```
# Source: abuse.ch MalwareBazaar
# Updated: 2026-03-17T15:12:07Z
# Count: 550
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f EICAR.Test.File
ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa Ransom.WannaCry
```

Format: `<hex_hash> <malware_name>` (one per line). Lines starting with `#` are comments.

## Sync Commands

```bash
# Sync all sources
./sync.sh

# Sync specific category
./sync.sh --category hashes
./sync.sh --category yara
./sync.sh --category clamav
./sync.sh --category ioc
./sync.sh --category yara,clamav   # several at once

# Show statistics
./sync.sh --stats

# Tests (local loopback server and local git repositories, no network)
tests/sync-failure.sh
```

Every feed is validated before it replaces anything, and a failed feed keeps its
previous data. A published file that does not hold valid data in its own format (an
error page, for example) is removed before the feeds run, so a failed feed never keeps
it. Exit status: `0` every enabled feed updated; `3` the run finished but some feeds
failed; `2` usage error; anything else means the run aborted and its result must not
be committed.

The abuse.ch feeds need `ABUSECH_AUTH_KEY` in the environment (a free key from
https://auth.abuse.ch/). The file exports take the key in the URL path, written as
`{AUTH_KEY}` in `sync.conf`; the query API takes it in the `Auth-Key` header. Either way
the key reaches `curl` only on stdin, never in its arguments, the environment of child
processes or the log, also under `bash -x`.

## Configuration

Edit `sync.conf` to enable/disable individual sources:

```bash
# Example: disable VirusShare (very large)
VIRUSSHARE_ENABLED=false

# Example: limit the uncompressed size of a zip export (bytes)
UNZIP_MAX_BYTES=536870912
```

## Automated Updates

GitHub Actions runs `sync.sh` every 6 hours to keep signatures up to date. The
cloned YARA repositories (and ClamAV, when enabled) are synced in a step without any secret; only the
abuse.ch and IOC step gets `ABUSECH_AUTH_KEY`, and only the commit step gets push
credentials. The result is committed when every step finished (exit `0` or `3`); the
job ends red when any feed failed. `ci/sync-step.sh` holds the step logic.

Manual trigger: **Actions** tab > **Sync Signatures** > **Run workflow**.

## Using with Sylvode SD

### Import hash signatures

```bash
sd import sd-signatures/hashes/sha256/malwarebazaar.txt
sd import sd-signatures/hashes/sha256/builtin.txt
```

### Import ClamAV databases

With databases fetched locally by `freshclam`:

```bash
sd import-clamav /path/to/main.cvd /path/to/daily.cvd
```

### Use as data directory

```bash
sd --data-dir ./sd-signatures scan /path/to/file
```

### Update via sd CLI

```bash
sd update
```

## Contributing Signatures

### YARA Rules

1. Place new rules in `yara/builtin/` (for Sylvode SD curated rules)
2. Follow standard YARA rule format
3. Include metadata: `author`, `description`, `date`, `reference`
4. Test with `yara` or `yr` CLI before submitting

### Hash Blocklists

1. Use the unified format: `<hex_hash> <malware_name>`
2. Place in the appropriate `hashes/sha256/` or `hashes/md5/` directory
3. Include source and date comments at the top

## License

Each source retains its original license. [SOURCES.md](SOURCES.md) lists every source with its licence or terms, what they allow for redistribution and commercial use, the attribution they require, how to withdraw the source, and the questions that are still open.

Sylvode SD built-in rules (`yara/builtin/`) are licensed under MIT.

## Links

- [Sylvode SD Engine](https://github.com/sylvode/sd) — The antivirus engine
- [Sylvode](https://sylvode.org) — Project homepage
