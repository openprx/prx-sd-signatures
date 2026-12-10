#!/usr/bin/env bash
#
# Tests for sync.sh and ci/sync-step.sh. Every feed is served by a local loopback
# server (tests/feed_server.py) and every YARA repository is a local git repository
# reached over file://. Each case runs on a scratch copy of the scripts, never on the
# real data. Inert text only: no sample, no real feed, no real key.
#
set -uo pipefail
export LC_ALL=C
# Nothing from the caller's environment may reach the runs (in particular no real key).
unset ABUSECH_AUTH_KEY GITHUB_ACTIONS SYNC_ALLOW_SHRINK GITHUB_OUTPUT

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/sync-test.XXXXXX")"
SCRATCH="$(cd -P "$SCRATCH" && pwd -P)"
PORT="${SYNC_TEST_PORT:-18765}"
BASE="http://127.0.0.1:$PORT"
FAKE_KEY="TESTKEYdoNOTecho.123"
MARKER="MARKER-outside-file-must-not-be-copied"
HITS="$SCRATCH/hits.log"
SHIM="$SCRATCH/shim"
ENVDUMP="$SCRATCH/envdump"
WF="$ROOT/.github/workflows/sync.yml"
SERVER_PID=""
FAILS=0

cleanup() {
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null
    fi
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

check() { # check DESC COMMAND...
    local desc="$1"; shift
    if "$@"; then echo "PASS  $desc"; else echo "FAIL  $desc"; FAILS=$((FAILS + 1)); fi
}

# Git for the test repositories and for the clones sync.sh makes: no user or system
# configuration (no signing, no hooks), fixed identity.
: > "$SCRATCH/gitconfig"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$SCRATCH/gitconfig"
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

# Shims in front of PATH for every sync.sh run: they record the environment and the
# arguments that git and curl get, then run the real tool. The key must never be in
# either (it reaches curl only on stdin).
mkdir -p "$SHIM" "$ENVDUMP"
for tool in git curl; do
    real="$(command -v "$tool")"
    cat > "$SHIM/$tool" <<SH
#!/bin/sh
env > "$ENVDUMP/$tool.\$\$"
printf 'ARG %s\\n' "\$@" >> "$ENVDUMP/$tool.\$\$"
exec "$real" "\$@"
SH
    chmod +x "$SHIM/$tool"
done

: > "$HITS"
python3 -I "$ROOT/tests/feed_server.py" "$PORT" "$FAKE_KEY" "$HITS" &
SERVER_PID=$!
for _ in $(seq 1 50); do
    curl -s -o /dev/null "$BASE/good" && break
    sleep 0.1
done

# ─── Case helpers ───────────────────────────────────────

# new_case NAME: scratch copy of the scripts with every source disabled.
new_case() {
    local d="$SCRATCH/$1"
    mkdir -p "$d/lib" "$d/ci" "$d/hashes/sha256" "$d/hashes/md5" "$d/yara" "$d/ioc"
    cp "$ROOT/sync.sh" "$d/"
    cp "$ROOT/lib/feed.sh" "$d/lib/"
    cp "$ROOT/ci/sync-step.sh" "$d/ci/"
    cat > "$d/sync.conf" <<'CONF'
MALWAREBAZAAR_ENABLED=false
URLHAUS_ENABLED=false
THREATFOX_ENABLED=false
VIRUSSHARE_ENABLED=false
ICEWATER_ENABLED=false
SIGNATURE_BASE_ENABLED=false
YARA_RULES_ENABLED=false
ELASTIC_ENABLED=false
GCTI_ENABLED=false
REVERSINGLABS_ENABLED=false
ESET_ENABLED=false
INQUEST_ENABLED=false
CLAMAV_ENABLED=false
IPSUM_ENABLED=false
FIREHOL_ENABLED=false
ET_COMPROMISED_ENABLED=false
SANS_ENABLED=false
URLHAUS_URLS_ENABLED=false
DOWNLOAD_TIMEOUT=10
SHRINK_MIN_PERCENT=50
CONF
}

# conf NAME LINE...: appends configuration lines.
conf() {
    local d="$SCRATCH/$1"; shift
    printf '%s\n' "$@" >> "$d/sync.conf"
}

# run_sync NAME [VAR=VALUE...] -- ARGS...: runs sync.sh with the fake key and the shims;
# the exit status goes to NAME/rc and the output to NAME/out.log.
run_sync() {
    local d="$SCRATCH/$1"; shift
    local -a extra=()
    while [[ $# -gt 0 && "$1" != "--" ]]; do extra+=("$1"); shift; done
    [[ $# -gt 0 ]] && shift
    env -u GITHUB_ACTIONS -u SYNC_ALLOW_SHRINK PATH="$SHIM:$PATH" SYNC_ALLOW_LOOPBACK_HTTP=1 \
        ABUSECH_AUTH_KEY="$FAKE_KEY" "${extra[@]}" bash "$d/sync.sh" "$@" > "$d/out.log" 2>&1
    echo $? > "$d/rc"
}

not() { ! "$@"; }
rc_is() { [[ "$(cat "$SCRATCH/$1/rc")" == "$2" ]]; }
rc_is_abort() { local rc; rc="$(cat "$SCRATCH/$1/rc")"; [[ "$rc" != 0 && "$rc" != 3 ]]; }
same_file() { cmp -s "$1" "$2"; }
differs() { ! cmp -s "$1" "$2"; }
same_tree() { diff -r "$1" "$2" > /dev/null; }
lines_are() { [[ "$(grep -vc '^#' "$1")" -eq "$2" ]]; }
all_lines_match() { [[ "$(grep -v '^#' "$1" | grep -cvE "$2")" -eq 0 ]]; }
has_line() { grep -qxF -- "$2" "$1"; }
lacks_line() { ! grep -qxF -- "$2" "$1"; }
not_contacted() { ! grep -qxF -- "$1" "$HITS"; }
no_symlinks() { [[ -z "$(find "$1" -type l)" ]]; }
tree_lacks_text() { ! grep -rqF -- "$2" "$1"; }
listing_is() { [[ "$(cd "$1" && find . -mindepth 1 | sort | tr '\n' ' ')" == "$2" ]]; }
no_leftovers() { [[ -z "$(find "$1" \( -name '*.new' -o -name '.sync-*' -o -name '*.tmp' \))" ]]; }

SHA_RE='^[0-9a-f]{64} [A-Za-z0-9._-]+$'
IP_RE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(/(3[0-2]|[12][0-9]|[89]))?$'

# ─── Hash feeds (MalwareBazaar path) ─────────────────────

# hash_case NAME PATH [VAR=VALUE...]: previous file with one entry, MalwareBazaar from PATH.
hash_case() {
    local name="$1" path="$2"; shift 2
    local d="$SCRATCH/$name"
    new_case "$name"
    conf "$name" MALWAREBAZAAR_ENABLED=true "MALWAREBAZAAR_URL=\"$BASE$path\"" MALWAREBAZAAR_MIN=100
    printf '# Source: previous\n%064x PreviousEntry\n' 1 > "$d/hashes/sha256/malwarebazaar.txt"
    cp "$d/hashes/sha256/malwarebazaar.txt" "$d/previous.txt"
    run_sync "$name" "$@" -- --category hashes
}
mb() { echo "$SCRATCH/$1/hashes/sha256/malwarebazaar.txt"; }

for c in gone:/gone gone200:/gone200 html:/html short:/short notfound:/missing \
    badline:/badline upper:/upper nul:/nul; do
    name="${c%%:*}"; path="${c#*:}"
    hash_case "$name" "$path"
    check "$name: exits 3 (finished, feed failed)" rc_is "$name" 3
    check "$name: previous file byte-identical" same_file "$(mb "$name")" "$SCRATCH/$name/previous.txt"
done

hash_case good /good
check "good: exits 0" rc_is good 0
check "good: file replaced" differs "$(mb good)" "$SCRATCH/good/previous.txt"
check "good: only valid lines written" all_lines_match "$(mb good)" "$SHA_RE"
check "good: 200 entries" lines_are "$(mb good)" 200

hash_case authgood /auth/sha256
check "auth: Auth-Key header sent (server answers only with the key)" rc_is authgood 0
check "auth: 200 entries" lines_are "$(mb authgood)" 200

hash_case wrongkey /auth/sha256 ABUSECH_AUTH_KEY=WRONGkey
check "wrong key: exits 3" rc_is wrongkey 3
check "wrong key: previous file byte-identical" same_file "$(mb wrongkey)" "$SCRATCH/wrongkey/previous.txt"

hash_case nokey /auth/sha256 ABUSECH_AUTH_KEY=
check "missing key: exits 3" rc_is nokey 3
check "missing key: previous file byte-identical" same_file "$(mb nokey)" "$SCRATCH/nokey/previous.txt"

hash_case redirect /auth/redirect
check "redirect: exits 3" rc_is redirect 3
check "redirect: previous file byte-identical" same_file "$(mb redirect)" "$SCRATCH/redirect/previous.txt"
check "redirect: target of a redirect on an authenticated request never contacted" not_contacted /redirect-target

# Key in the URL path ({AUTH_KEY}), as the abuse.ch file exports take it.
hash_case mbpath '/mb/v2/files/exports/{AUTH_KEY}/recent.csv'
check "key in path: exits 0" rc_is mbpath 0
check "key in path: 200 entries" lines_are "$(mb mbpath)" 200
check "key in path: only valid lines written" all_lines_match "$(mb mbpath)" "$SHA_RE"
check "key in path: server saw the key in the path" grep -qxF '/mb/v2/files/exports/<KEY>/recent.csv' "$HITS"

hash_case mbpathwrong '/mb/v2/files/exports/{AUTH_KEY}/recent.csv' ABUSECH_AUTH_KEY=WRONGkey
check "key in path, wrong key (401): exits 3" rc_is mbpathwrong 3
check "key in path, wrong key: previous file byte-identical" same_file "$(mb mbpathwrong)" "$SCRATCH/mbpathwrong/previous.txt"

for k in slash:../x dots:..; do
    hash_case "mbpathbadkey${k%%:*}" '/mb/v2/files/exports/{AUTH_KEY}/recent.csv' "ABUSECH_AUTH_KEY=${k#*:}"
    check "key in path, key '${k#*:}': exits 3" rc_is "mbpathbadkey${k%%:*}" 3
    check "key in path, key '${k#*:}': previous file byte-identical" \
        same_file "$(mb "mbpathbadkey${k%%:*}")" "$SCRATCH/mbpathbadkey${k%%:*}/previous.txt"
    check "key in path, key '${k#*:}': nothing requested" not_contacted "/mb/v2/files/exports/${k#*:}/recent.csv"
done

# Under "bash -x" the key must not be traced.
hash_case mbxtrace '/mb/v2/files/exports/{AUTH_KEY}/recent.csv'
env -u GITHUB_ACTIONS -u SYNC_ALLOW_SHRINK PATH="$SHIM:$PATH" SYNC_ALLOW_LOOPBACK_HTTP=1 \
    ABUSECH_AUTH_KEY="$FAKE_KEY" bash -x "$SCRATCH/mbxtrace/sync.sh" --category hashes > "$SCRATCH/mbxtrace/xtrace.log" 2>&1
check "xtrace: run succeeded" grep -qF 'MalwareBazaar: 200 entries' "$SCRATCH/mbxtrace/xtrace.log"
check "xtrace: trace was on" grep -qF '+ hash_feed MalwareBazaar' "$SCRATCH/mbxtrace/xtrace.log"
check "xtrace: key not in the trace" tree_lacks_text "$SCRATCH/mbxtrace" "$FAKE_KEY"

# curl's error output is shown with the key redacted. A fake curl prints its stdin
# config (which holds the key) to stderr and fails.
mkdir -p "$SCRATCH/redact-shim"
printf '#!/bin/sh\ncat >&2\nexit 22\n' > "$SCRATCH/redact-shim/curl"
chmod +x "$SCRATCH/redact-shim/curl"
hash_case mbredact '/mb/v2/files/exports/{AUTH_KEY}/recent.csv' \
    PATH="$SCRATCH/redact-shim:$SHIM:$PATH"
check "redaction: exits 3" rc_is mbredact 3
check "redaction: curl's error text shown" grep -qF 'url = "http://127.0.0.1' "$SCRATCH/mbredact/out.log"
check "redaction: key replaced by ***" grep -qF '/v2/files/exports/***/recent.csv' "$SCRATCH/mbredact/out.log"

# A URL with the placeholder on a feed that is not authenticated is refused.
new_case plainplaceholder
conf plainplaceholder IPSUM_ENABLED=true "IPSUM_URL=\"$BASE/mb/v2/files/exports/{AUTH_KEY}/recent.csv\"" IPSUM_MIN=1
echo "1.1.1.1" > "$SCRATCH/plainplaceholder/ioc/ip-blocklist.txt"
run_sync plainplaceholder -- --category ioc
check "placeholder on an unauthenticated feed: exits 3" rc_is plainplaceholder 3
check "placeholder on an unauthenticated feed: never requested" not_contacted '/mb/v2/files/exports/{AUTH_KEY}/recent.csv'

# URLhaus payload hashes: query API with the Auth-Key header, JSON.
new_case urlhaus
conf urlhaus URLHAUS_ENABLED=true "URLHAUS_URL=\"$BASE/urlhaus/v1/payloads/recent/\"" URLHAUS_MIN=10
run_sync urlhaus -- --category hashes
check "URLhaus payloads (header): exits 0" rc_is urlhaus 0
check "URLhaus payloads: 30 SHA-256 entries" lines_are "$SCRATCH/urlhaus/hashes/sha256/urlhaus.txt" 30
check "URLhaus payloads: only valid lines" all_lines_match "$SCRATCH/urlhaus/hashes/sha256/urlhaus.txt" "$SHA_RE"

# ThreatFox: zipped CSV export, key in path, only md5_hash rows, lower-cased.
MD5_RE='^[0-9a-f]{32} [A-Za-z0-9._-]+$'
tf_case() {
    local name="$1"; shift
    new_case "$name"
    conf "$name" THREATFOX_ENABLED=true "THREATFOX_URL=\"$BASE/threatfox/v2/files/exports/{AUTH_KEY}/full.csv.zip\"" \
        THREATFOX_MIN=50 "$@"
    printf '# Source: previous\n%032x Prev\n' 1 > "$SCRATCH/$name/hashes/md5/threatfox.txt"
    cp "$SCRATCH/$name/hashes/md5/threatfox.txt" "$SCRATCH/$name/previous.txt"
    run_sync "$name" -- --category hashes
}
tf_case threatfox
tfl() { echo "$SCRATCH/$1/hashes/md5/threatfox.txt"; }
check "ThreatFox zip export: exits 0" rc_is threatfox 0
check "ThreatFox: 60 MD5 entries (SHA-256 and domain rows left out)" lines_are "$(tfl threatfox)" 60
check "ThreatFox: every line a lower-case MD5 entry" all_lines_match "$(tfl threatfox)" "$MD5_RE"
check "ThreatFox: upper-case IOC value lower-cased" has_line "$(tfl threatfox)" "$(printf '%032x' 7001) ThreatFox.IOC"
check "ThreatFox: no temp files left in hashes/" no_leftovers "$SCRATCH/threatfox/hashes"
tf_case threatfoxcap UNZIP_MAX_BYTES=1000
check "ThreatFox zip over UNZIP_MAX_BYTES: exits 3" rc_is threatfoxcap 3
check "ThreatFox zip over the cap: previous file byte-identical" same_file "$(tfl threatfoxcap)" "$SCRATCH/threatfoxcap/previous.txt"

# Previous data that is not valid feed data is removed instead of kept.
new_case purgehash
conf purgehash MALWAREBAZAAR_ENABLED=true "MALWAREBAZAAR_URL=\"$BASE/gone\"" MALWAREBAZAAR_MIN=100
printf '# Source: abuse.ch MalwareBazaar\n# Count: 2\n410 Gone: legacy exports. MalwareBazaar.Recent\nhttps://bazaar.abuse.ch/export/ MalwareBazaar.Recent\n' \
    > "$(mb purgehash)"
printf '# Source: previous\n%032x Prev\n' 1 > "$SCRATCH/purgehash/hashes/md5/threatfox.txt"
cp "$SCRATCH/purgehash/hashes/md5/threatfox.txt" "$SCRATCH/purgehash/threatfox-previous.txt"
run_sync purgehash -- --category hashes
check "purge: failed feed still reported (exit 3)" rc_is purgehash 3
check "purge: invalid previous hash file removed" test ! -e "$(mb purgehash)"
check "purge: valid file of a disabled feed kept" same_file "$SCRATCH/purgehash/hashes/md5/threatfox.txt" "$SCRATCH/purgehash/threatfox-previous.txt"

# Shrink guard: previous file has 500 entries, the feed 200 (40 %, below 50 %).
for name in shrink shrinkok; do
    new_case "$name"
    conf "$name" MALWAREBAZAAR_ENABLED=true "MALWAREBAZAAR_URL=\"$BASE/good\"" MALWAREBAZAAR_MIN=100
    { echo "# Source: previous"; for i in $(seq 1001 1500); do printf '%064x Prev\n' "$i"; done; } \
        > "$(mb "$name")"
    cp "$(mb "$name")" "$SCRATCH/$name/previous.txt"
done
run_sync shrink -- --category hashes
run_sync shrinkok SYNC_ALLOW_SHRINK=1 -- --category hashes
check "shrink: exits 3" rc_is shrink 3
check "shrink: previous file byte-identical" same_file "$(mb shrink)" "$SCRATCH/shrink/previous.txt"
check "shrink override: exits 0" rc_is shrinkok 0
check "shrink override: 200 entries" lines_are "$(mb shrinkok)" 200

# ─── IOC lists ───────────────────────────────────────────

# ioc_case NAME LINE...: previous lists with one entry each, extra configuration lines.
ioc_case() {
    local name="$1"; shift
    local d="$SCRATCH/$name"
    new_case "$name"
    conf "$name" "$@"
    echo "1.1.1.1" > "$d/ioc/ip-blocklist.txt"
    echo "previous.example.org" > "$d/ioc/domain-blocklist.txt"
    echo "http://previous.example.org/x" > "$d/ioc/url-blocklist.txt"
    mkdir -p "$d/previous"
    cp "$d/ioc/"*.txt "$d/previous/"
}
ipl() { echo "$SCRATCH/$1/ioc/ip-blocklist.txt"; }

ioc_case iocgood IPSUM_ENABLED=true "IPSUM_URL=\"$BASE/ip/ipsum\"" IPSUM_MIN=20 \
    FIREHOL_ENABLED=true "FIREHOL_URL=\"$BASE/ip/netset\"" FIREHOL_MIN=10 \
    SANS_ENABLED=true "SANS_URL=\"$BASE/domains\"" SANS_MIN=5 \
    URLHAUS_URLS_ENABLED=true "URLHAUS_URLS_URL=\"$BASE/urlhaus/v2/files/exports/{AUTH_KEY}/recent.csv\"" URLHAUS_URLS_MIN=50
run_sync iocgood -- --category ioc
check "ioc good: exits 0" rc_is iocgood 0
check "ioc good: IP list rebuilt with 42 public entries" lines_are "$(ipl iocgood)" 42
check "ioc good: every IP line matches the strict IPv4/CIDR pattern" all_lines_match "$(ipl iocgood)" "$IP_RE"
check "ioc good: public CIDR kept" has_line "$(ipl iocgood)" 8.8.8.0/24
check "ioc good: public address kept" has_line "$(ipl iocgood)" 45.33.1.7
for e in 10.1.2.3 192.168.1.1 127.0.0.1 0.0.0.0/8 0.0.0.0/0 224.0.0.0/3 172.0.0.0/8 100.64.0.0/10 169.254.0.0/16; do
    check "ioc good: reserved or private entry $e dropped" lacks_line "$(ipl iocgood)" "$e"
done
check "ioc good: domain list rebuilt (20)" lines_are "$SCRATCH/iocgood/ioc/domain-blocklist.txt" 20
check "ioc good: URL list rebuilt from the CSV export, key in path (60)" lines_are "$SCRATCH/iocgood/ioc/url-blocklist.txt" 60
check "ioc good: URL list holds the URL field only" has_line "$SCRATCH/iocgood/ioc/url-blocklist.txt" "http://bad7.example.net/payload.exe"
check "ioc good: urlhaus_link field not taken" lacks_line "$SCRATCH/iocgood/ioc/url-blocklist.txt" "https://urlhaus.abuse.ch/url/7/"
check "ioc good: every URL line valid" all_lines_match "$SCRATCH/iocgood/ioc/url-blocklist.txt" '^https?://[^[:space:]]+$'

# Invalid previous lists are removed, valid ones kept, even when no source is enabled.
ioc_case iocpurge
printf '<!doctype html><html><head><title>ERROR</title>\n</head></html>\n' > "$SCRATCH/iocpurge/ioc/domain-blocklist.txt"
printf '410 Gone: legacy URLhaus file exports\nhttps://urlhaus.abuse.ch/api/\n' > "$SCRATCH/iocpurge/ioc/url-blocklist.txt"
run_sync iocpurge -- --category ioc
check "ioc purge: exits 0" rc_is iocpurge 0
check "ioc purge: HTML domain list removed" test ! -e "$SCRATCH/iocpurge/ioc/domain-blocklist.txt"
check "ioc purge: error-text URL list removed" test ! -e "$SCRATCH/iocpurge/ioc/url-blocklist.txt"
check "ioc purge: valid IP list kept" same_file "$(ipl iocpurge)" "$SCRATCH/iocpurge/previous/ip-blocklist.txt"

# One valid and one invalid source for the same aggregate: the aggregate is not rebuilt.
ioc_case iocmixed IPSUM_ENABLED=true "IPSUM_URL=\"$BASE/ip/ipsum\"" IPSUM_MIN=20 \
    FIREHOL_ENABLED=true "FIREHOL_URL=\"$BASE/ip/bad-octet\"" FIREHOL_MIN=10
run_sync iocmixed -- --category ioc
check "ioc valid+invalid source: exits 3" rc_is iocmixed 3
check "ioc valid+invalid source: IP list byte-identical" same_file "$(ipl iocmixed)" "$SCRATCH/iocmixed/previous/ip-blocklist.txt"

ioc_case iocwide FIREHOL_ENABLED=true "FIREHOL_URL=\"$BASE/ip/wide-prefix\"" FIREHOL_MIN=10
run_sync iocwide -- --category ioc
check "ioc prefix shorter than /8: exits 3" rc_is iocwide 3
check "ioc prefix shorter than /8: IP list byte-identical" same_file "$(ipl iocwide)" "$SCRATCH/iocwide/previous/ip-blocklist.txt"

ioc_case iocwrongkey URLHAUS_URLS_ENABLED=true "URLHAUS_URLS_URL=\"$BASE/urlhaus/v2/files/exports/{AUTH_KEY}/recent.csv\"" URLHAUS_URLS_MIN=50
run_sync iocwrongkey ABUSECH_AUTH_KEY=WRONGkey -- --category ioc
check "ioc wrong key: exits 3" rc_is iocwrongkey 3
check "ioc wrong key: URL list byte-identical" same_file "$SCRATCH/iocwrongkey/ioc/url-blocklist.txt" "$SCRATCH/iocwrongkey/previous/url-blocklist.txt"

ioc_case iocshrink IPSUM_ENABLED=true "IPSUM_URL=\"$BASE/ip/ipsum\"" IPSUM_MIN=20 \
    FIREHOL_ENABLED=true "FIREHOL_URL=\"$BASE/ip/netset\"" FIREHOL_MIN=10
for i in $(seq 1 200); do echo "62.1.0.$i"; done > "$(ipl iocshrink)"
cp "$(ipl iocshrink)" "$SCRATCH/iocshrink/previous/ip-blocklist.txt"
run_sync iocshrink -- --category ioc
check "ioc shrink (42 of 200): exits 3" rc_is iocshrink 3
check "ioc shrink: IP list byte-identical" same_file "$(ipl iocshrink)" "$SCRATCH/iocshrink/previous/ip-blocklist.txt"

# A source that stalls mid-body, and one whose body is cut short: the source fails, the
# aggregate stays byte-identical, and no partial data is published.
for kind in stall trunc; do
    ioc_case "ioc$kind" URLHAUS_URLS_ENABLED=true "URLHAUS_URLS_URL=\"$BASE/auth/urls-$kind\"" URLHAUS_URLS_MIN=10 \
        DOWNLOAD_RETRIES=0 DOWNLOAD_STALL_SECS=2 DOWNLOAD_MIN_SPEED=100000 DOWNLOAD_TIMEOUT_LARGE=20
    run_sync "ioc$kind" -- --category ioc
    check "ioc $kind: exits 3 (source failed)" rc_is "ioc$kind" 3
    check "ioc $kind: failure reported" grep -qF 'URLhaus-URLs' "$SCRATCH/ioc$kind/out.log"
    check "ioc $kind: URL list byte-identical" same_file "$SCRATCH/ioc$kind/ioc/url-blocklist.txt" "$SCRATCH/ioc$kind/previous/url-blocklist.txt"
    check "ioc $kind: whole ioc directory unchanged" same_tree "$SCRATCH/ioc$kind/previous" "$SCRATCH/ioc$kind/ioc"
done
check "ioc stall: reported as a failed download" grep -qF 'download failed (curl exit 28)' "$SCRATCH/iocstall/out.log"
check "ioc trunc: reported as a failed download" grep -qE 'download failed \(curl exit (18|56)\)|incomplete download' "$SCRATCH/ioctrunc/out.log"

ioc_case iocnone
run_sync iocnone -- --category ioc
check "ioc with every source disabled: exits 0 (aggregates skipped)" rc_is iocnone 0
check "ioc with every source disabled: lists untouched" same_tree "$SCRATCH/iocnone/previous" "$SCRATCH/iocnone/ioc"

# ─── YARA repositories ───────────────────────────────────

rule() { printf 'rule %s { condition: false }\n' "$1"; }

# make_repo NAME: commits the directory $SCRATCH/repos/NAME (filled by the caller)
# and prints its file:// URL.
make_repo() {
    local r="$SCRATCH/repos/$1"
    git -C "$r" init -q
    git -C "$r" add -A
    git -C "$r" commit -q -m init
    echo "file://$r"
}

# yara_case NAME URL [PREFIX] [VAR=VALUE...]: previous yara/<dir> with stale.yar and
# keep.yar, then a yara run for one source. PREFIX defaults to ICEWATER (yara/icewater);
# SIGNATURE_BASE uses the "yara" subdirectory of the clone (yara/signature-base).
yara_dir() { case "$1" in SIGNATURE_BASE) echo signature-base ;; *) echo icewater ;; esac; }
yara_case() {
    local name="$1" url="$2" prefix="${3:-ICEWATER}"; shift 3
    local d="$SCRATCH/$name" dir
    dir="$(yara_dir "$prefix")"
    new_case "$name"
    conf "$name" "${prefix}_ENABLED=true" "${prefix}_REPO=\"$url\""
    mkdir -p "$d/yara/$dir"
    rule stale > "$d/yara/$dir/stale.yar"
    rule keep > "$d/yara/$dir/keep.yar"
    cp -R "$d/yara" "$d/previous-yara"
    run_sync "$name" "$@" -- --category yara
}

mkdir -p "$SCRATCH/outside"
echo "$MARKER" > "$SCRATCH/outside/marker.txt"
printf '// %s\nrule outside { condition: false }\n' "$MARKER" > "$SCRATCH/outside/outside.yar"

# Good repository: nested folders, an identical duplicate, non-rule files.
r="$SCRATCH/repos/good"; mkdir -p "$r/rules/sub/dup"
rule a > "$r/rules/a.yar"; rule b > "$r/rules/sub/b.yara"; rule a > "$r/rules/sub/dup/a.yar"
rule c > "$r/rules/c.rule"
echo readme > "$r/README.md"; echo notes > "$r/rules/notes.txt"
yara_case yaragood "$(make_repo good)" ICEWATER
check "yara good: exits 0" rc_is yaragood 0
check "yara good: source replaced as a whole (rule deleted upstream removed)" \
    listing_is "$SCRATCH/yaragood/yara/icewater" "./a.yar ./b.yara ./c.rule "
check "yara good: no staging leftovers" no_leftovers "$SCRATCH/yaragood/yara"

# Hostile repository: symlinks to the process environment, to the clone's .git/config
# and to a file outside the clone. The source must be refused and nothing copied.
r="$SCRATCH/repos/symlink"; mkdir -p "$r"
rule good > "$r/good.yar"
ln -s /proc/self/environ "$r/leak.yar"
ln -s .git/config "$r/cfg.yar"
ln -s "$SCRATCH/outside/marker.txt" "$r/abs.yara"
yara_case yarasym "$(make_repo symlink)" ICEWATER
check "yara symlinks: exits 3 (source refused)" rc_is yarasym 3
check "yara symlinks: previous directory unchanged" same_tree "$SCRATCH/yarasym/previous-yara" "$SCRATCH/yarasym/yara"
check "yara symlinks: no symlink under yara/" no_symlinks "$SCRATCH/yarasym/yara"
check "yara symlinks: fake key not under yara/" tree_lacks_text "$SCRATCH/yarasym/yara" "$FAKE_KEY"
check "yara symlinks: outside marker not under yara/" tree_lacks_text "$SCRATCH/yarasym/yara" "$MARKER"
check "yara symlinks: no git config under yara/" tree_lacks_text "$SCRATCH/yarasym/yara" "[core]"

# A symlinked folder is not followed: its rule files are not taken.
r="$SCRATCH/repos/linkdir"; mkdir -p "$r"
rule good > "$r/good.yar"
ln -s "$SCRATCH/outside" "$r/linked"
yara_case yaralinkdir "$(make_repo linkdir)" ICEWATER SYNC_ALLOW_SHRINK=1
check "yara symlinked folder: exits 0" rc_is yaralinkdir 0
check "yara symlinked folder: only the regular rule file taken" listing_is "$SCRATCH/yaralinkdir/yara/icewater" "./good.yar "
check "yara symlinked folder: outside marker not under yara/" tree_lacks_text "$SCRATCH/yaralinkdir/yara" "$MARKER"

# The configured rule subdirectory itself is a symlink pointing outside the clone.
r="$SCRATCH/repos/filterlink"; mkdir -p "$r"
rule top > "$r/top.yar"
ln -s "$SCRATCH/outside" "$r/yara"
yara_case yarafilter "$(make_repo filterlink)" SIGNATURE_BASE
check "yara symlinked rule folder: exits 3" rc_is yarafilter 3
check "yara symlinked rule folder: previous directory unchanged" same_tree "$SCRATCH/yarafilter/previous-yara" "$SCRATCH/yarafilter/yara"

# Two different files with the same name in different folders.
r="$SCRATCH/repos/collide"; mkdir -p "$r/x" "$r/y"
rule one > "$r/x/same.yar"; rule two > "$r/y/same.yar"
yara_case yaracollide "$(make_repo collide)" ICEWATER
check "yara name collision: exits 3" rc_is yaracollide 3
check "yara name collision: previous directory unchanged" same_tree "$SCRATCH/yaracollide/previous-yara" "$SCRATCH/yaracollide/yara"

# File names: a newline, a Windows-invalid name, a leading dot or a space refuse the source.
for spec in newline:$'x\ny.yar' colon:'a:b.yar' dot:'.hid.yar' space:'a b.yar'; do
    k="${spec%%:*}"; fname="${spec#*:}"
    r="$SCRATCH/repos/name$k"; mkdir -p "$r"
    rule good > "$r/good.yar"; rule bad > "$r/$fname"
    yara_case "yaraname$k" "$(make_repo "name$k")" ICEWATER
    check "yara name ($k): exits 3" rc_is "yaraname$k" 3
    check "yara name ($k): previous directory unchanged" same_tree "$SCRATCH/yaraname$k/previous-yara" "$SCRATCH/yaraname$k/yara"
done

# Names that differ only in case (in different folders, so a case-insensitive checkout keeps both).
r="$SCRATCH/repos/casecol"; mkdir -p "$r/x" "$r/y"
rule one > "$r/x/Same.yar"; rule two > "$r/y/same.yar"
yara_case yaracase "$(make_repo casecol)" ICEWATER
check "yara case-only collision: exits 3" rc_is yaracase 3
check "yara case-only collision: previous directory unchanged" same_tree "$SCRATCH/yaracase/previous-yara" "$SCRATCH/yaracase/yara"

# Size caps per file and per source.
r="$SCRATCH/repos/big"; mkdir -p "$r"
rule small > "$r/small.yar"
{ rule big; head -c 2000 /dev/zero | tr '\0' '/'; echo; } > "$r/big.yar"
url_big="$(make_repo big)"
yara_case yarabigfile "$url_big" ICEWATER YARA_MAX_FILE_BYTES=1000
yara_case yarabigsource "$url_big" ICEWATER YARA_MAX_SOURCE_BYTES=100
check "yara file over the size cap: exits 3" rc_is yarabigfile 3
check "yara file over the size cap: previous directory unchanged" same_tree "$SCRATCH/yarabigfile/previous-yara" "$SCRATCH/yarabigfile/yara"
check "yara source over the size cap: exits 3" rc_is yarabigsource 3
check "yara source over the size cap: previous directory unchanged" same_tree "$SCRATCH/yarabigsource/previous-yara" "$SCRATCH/yarabigsource/yara"

# Shrink guard: previous source has 10 files, upstream 2.
r="$SCRATCH/repos/few"; mkdir -p "$r"
rule f1 > "$r/f1.yar"; rule f2 > "$r/f2.yar"
url_few="$(make_repo few)"
for name in yarashrink yarashrinkok; do
    new_case "$name"
    conf "$name" ICEWATER_ENABLED=true "ICEWATER_REPO=\"$url_few\""
    mkdir -p "$SCRATCH/$name/yara/icewater"
    for i in $(seq 1 10); do rule "p$i" > "$SCRATCH/$name/yara/icewater/p$i.yar"; done
    cp -R "$SCRATCH/$name/yara" "$SCRATCH/$name/previous-yara"
done
run_sync yarashrink -- --category yara
run_sync yarashrinkok SYNC_ALLOW_SHRINK=1 -- --category yara
check "yara shrink (2 of 10): exits 3" rc_is yarashrink 3
check "yara shrink: previous directory unchanged" same_tree "$SCRATCH/yarashrink/previous-yara" "$SCRATCH/yarashrink/yara"
check "yara shrink override: exits 0" rc_is yarashrinkok 0
check "yara shrink override: source replaced" listing_is "$SCRATCH/yarashrinkok/yara/icewater" "./f1.yar ./f2.yar "

yara_case yaraclonefail "file://$SCRATCH/repos/does-not-exist" ICEWATER
check "yara clone failure: exits 3" rc_is yaraclonefail 3
check "yara clone failure: previous directory unchanged" same_tree "$SCRATCH/yaraclonefail/previous-yara" "$SCRATCH/yaraclonefail/yara"

# In GitHub Actions the third-party parts must not run with the secret present.
yara_case yaraguard "file://$SCRATCH/repos/good" ICEWATER GITHUB_ACTIONS=true
check "yara in GitHub Actions with ABUSECH_AUTH_KEY set: refused with exit 2" rc_is yaraguard 2
check "yara in GitHub Actions with ABUSECH_AUTH_KEY set: nothing changed" same_tree "$SCRATCH/yaraguard/previous-yara" "$SCRATCH/yaraguard/yara"
yara_case yaraguardok "file://$SCRATCH/repos/good" ICEWATER GITHUB_ACTIONS=true ABUSECH_AUTH_KEY=
check "yara in GitHub Actions without the secret: exits 0" rc_is yaraguardok 0

# ─── Whole-run properties (before the abort cases, which leave *.new behind) ────

dumps_exist() { [[ -n "$(find "$ENVDUMP" -name 'git.*')" && -n "$(find "$ENVDUMP" -name 'curl.*')" ]]; }
check "git and curl were run through the environment shims" dumps_exist
check "curl arguments were recorded" grep -rqF 'ARG --config' "$ENVDUMP"
check "key not in the environment or arguments of any git or curl child process" tree_lacks_text "$ENVDUMP" "$FAKE_KEY"
check "auth key never printed or written" tree_lacks_text "$SCRATCH" "$FAKE_KEY"
check "no leftover temp or staging files" no_leftovers "$SCRATCH"
no_error_text() { ! grep -rli -E "410 gone|auth-key|<html" "$SCRATCH"/*/hashes "$SCRATCH"/*/ioc > /dev/null; }
check "no error text in data files" no_error_text

# ─── Exit codes ──────────────────────────────────────────

# An internal error (here: ioc/ is a file, so publishing fails) aborts the run.
ioc_case abortdir IPSUM_ENABLED=true "IPSUM_URL=\"$BASE/ip/ipsum\"" IPSUM_MIN=20
rm -rf "$SCRATCH/abortdir/ioc"; echo file > "$SCRATCH/abortdir/ioc"
run_sync abortdir -- --category ioc
check "abort: exit status is neither 0 nor 3" rc_is_abort abortdir

# A command failing with status 3 under set -e must not look like "finished, feeds failed".
ioc_case abort3 IPSUM_ENABLED=true "IPSUM_URL=\"$BASE/ip/ipsum\"" IPSUM_MIN=20
mkdir -p "$SCRATCH/abort3/shim"
printf '#!/bin/sh\nexit 3\n' > "$SCRATCH/abort3/shim/mv"; chmod +x "$SCRATCH/abort3/shim/mv"
run_sync abort3 PATH="$SCRATCH/abort3/shim:$SHIM:$PATH" -- --category ioc
check "abort with status 3 from a command: reported as 1" rc_is abort3 1

new_case usage
run_sync usage -- --category bogus
check "unknown category: exit 2" rc_is usage 2
run_sync usage -- --category
check "missing category value: exit 2" rc_is usage 2
run_sync usage -- --category hashes,bogus
check "unknown category in a list: exit 2" rc_is usage 2

# ─── ci/sync-step.sh (workflow logic) ────────────────────

STEP="$ROOT/ci/sync-step.sh"
plan_is() { [[ "$(bash "$STEP" plan "$1" "$2" 2>/dev/null)" == "$3" ]]; }
check "plan third-party all = yara,clamav" plan_is third-party all yara,clamav
check "plan feeds all = hashes,ioc" plan_is feeds all hashes,ioc
check "plan third-party yara = yara" plan_is third-party yara yara
check "plan feeds ioc = ioc" plan_is feeds ioc ioc
check "plan third-party hashes = nothing" plan_is third-party hashes ""
check "plan feeds clamav = nothing" plan_is feeds clamav ""
plan_rejects() { ! bash "$STEP" plan "$1" "$2" > /dev/null 2>&1; }
check "plan rejects an unknown category" plan_rejects feeds 'all;id'

# decide_is EXPECTED RC...: EXPECTED is "commit=X failed=Y".
decide_is() {
    local expected="$1" out="$SCRATCH/decide.out"; shift
    : > "$out"
    GITHUB_OUTPUT="$out" bash "$STEP" decide "$@" || return 1
    [[ "$(tr '\n' ' ' < "$out")" == "$expected " ]]
}
check "decide 0 0 -> commit, not failed" decide_is "commit=true failed=false" 0 0
check "decide 0 3 -> commit, failed" decide_is "commit=true failed=true" 0 3
check "decide skip 3 -> commit, failed" decide_is "commit=true failed=true" skip 3
check "decide skip skip -> commit (nothing to add), not failed" decide_is "commit=true failed=false" skip skip
check "decide 1 0 -> no commit, failed" decide_is "commit=false failed=true" 1 0
check "decide 2 skip -> no commit, failed" decide_is "commit=false failed=true" 2 skip
check "decide 3 143 -> no commit, failed" decide_is "commit=false failed=true" 3 143
check "decide with an empty status -> no commit, failed" decide_is "commit=false failed=true" "" 0

# step_rc NAME PART [VAR=VALUE...]: runs "ci/sync-step.sh run PART" in a case directory.
step_rc() {
    local d="$SCRATCH/$1" part="$2"; shift 2
    : > "$d/gh.out"
    env -u GITHUB_ACTIONS -u SYNC_ALLOW_SHRINK PATH="$SHIM:$PATH" SYNC_ALLOW_LOOPBACK_HTTP=1 \
        GITHUB_OUTPUT="$d/gh.out" "$@" bash "$d/ci/sync-step.sh" run "$part" > "$d/step.log" 2>&1 || return 1
    cat "$d/gh.out"
}
new_case steps
conf steps MALWAREBAZAAR_ENABLED=true "MALWAREBAZAAR_URL=\"$BASE/auth/sha256\"" MALWAREBAZAAR_MIN=100
check "run third-party with category hashes -> rc=skip" \
    test "$(step_rc steps third-party SYNC_CATEGORY=hashes)" = "rc=skip"
check "run feeds with category hashes and the key -> rc=0" \
    test "$(step_rc steps feeds SYNC_CATEGORY=hashes ABUSECH_AUTH_KEY="$FAKE_KEY")" = "rc=0"
check "run feeds with category hashes without the key -> rc=3" \
    test "$(step_rc steps feeds SYNC_CATEGORY=hashes)" = "rc=3"
check "run third-party in GitHub Actions with the key present -> rc=2" \
    test "$(step_rc steps third-party SYNC_CATEGORY=yara GITHUB_ACTIONS=true ABUSECH_AUTH_KEY="$FAKE_KEY")" = "rc=2"
check "run feeds with an unknown category -> rc=2" \
    test "$(step_rc steps feeds SYNC_CATEGORY=bogus)" = "rc=2"

# ─── Workflow file ───────────────────────────────────────

# wf_steps: the workflow's lines prefixed with the number of the step they belong to.
wf_steps() { awk '/^      - /{n++} n{print n "\t" $0}' "$WF"; }
steps_with() { wf_steps | grep -F -- "$1" | cut -f1 | sort -u | tr '\n' ' '; }
count_in_wf() { grep -cF -- "$1" "$WF"; }
same_step() { [[ -n "$(steps_with "$1")" && "$(steps_with "$1")" == "$(steps_with "$2")" ]]; }
wf_has() { grep -qE -- "$1" "$WF"; }
wf_lacks() { ! grep -qE -- "$1" "$WF"; }
once_in_wf() { [[ "$(count_in_wf "$1")" -eq 1 ]]; }
check "workflow: checkout pinned by commit SHA" wf_has '^      - uses: actions/checkout@[0-9a-f]{40}( |$)'
check "workflow: checkout does not persist credentials" wf_has '^          persist-credentials: false$'
check "workflow: ABUSECH_AUTH_KEY referenced once" once_in_wf 'secrets.ABUSECH_AUTH_KEY'
check "workflow: ABUSECH_AUTH_KEY only in the feeds step" same_step 'secrets.ABUSECH_AUTH_KEY' 'id: feeds'
step_has() { # step_has STEP_MARKER TEXT: TEXT occurs in the step that contains STEP_MARKER
    local n
    n="$(steps_with "$1" | tr -d ' ')"
    [[ -n "$n" ]] && grep -qF -- "$2" < <(wf_steps | awk -F'\t' -v n="$n" '$1 == n')
}
no_secret_in_third_party() { ! step_has 'id: third_party' 'secrets.'; }
check "workflow: third-party step has no secret" no_secret_in_third_party
# Self-test: the same check must fail on a workflow whose third-party step holds a secret.
WF_REAL="$WF"
WF="$SCRATCH/wf-with-secret.yml"
awk '{print} /id: third_party/{print "        env: { X: ${{ secrets.ABUSECH_AUTH_KEY }} }"}' "$WF_REAL" > "$WF"
check "workflow self-test: a secret in the third-party step is detected" step_has 'id: third_party' 'secrets.'
check "workflow self-test: no_secret_in_third_party rejects it" not no_secret_in_third_party
WF="$WF_REAL"
check "workflow: GITHUB_TOKEN referenced once" once_in_wf 'secrets.GITHUB_TOKEN'
check "workflow: GITHUB_TOKEN only in the commit step" same_step 'secrets.GITHUB_TOKEN' 'name: Commit and push'
check "workflow: commit step gated on decide" same_step "if: steps.decide.outputs.commit == 'true'" 'name: Commit and push'
check "workflow: final step fails on decide" wf_has "^        if: steps\.decide\.outputs\.failed == .true.\$"
check "workflow: no continue-on-error" wf_lacks 'continue-on-error'
check "workflow: sync steps run through ci/sync-step.sh" same_step 'ci/sync-step.sh run third-party' 'id: third_party'
check ".gitignore: *.new ignored" grep -qxF '*.new' "$ROOT/.gitignore"
check ".gitignore: YARA staging ignored" grep -qxF 'yara/.sync-*' "$ROOT/.gitignore"

echo "failures: $FAILS"
[[ "$FAILS" -eq 0 ]]
