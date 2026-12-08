#!/usr/bin/env bash
#
# Test for sync.sh feed repair: runs the hash category against a local server.
# Uses a scratch copy of the repository files, never the real data. Inert text only.
#
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/sync-test.XXXXXX")"
PORT="${SYNC_TEST_PORT:-18765}"
SERVER_PID=""
FAILS=0
cleanup() {
    [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

check() { # check DESC COMMAND...
    local desc="$1"; shift
    if "$@"; then echo "PASS  $desc"; else echo "FAIL  $desc"; FAILS=$((FAILS + 1)); fi
}

python3 -I "$ROOT/tests/feed_server.py" "$PORT" &
SERVER_PID=$!
for _ in $(seq 1 50); do
    curl -s -o /dev/null "http://127.0.0.1:$PORT/good" && break
    sleep 0.1
done

BASE="http://127.0.0.1:$PORT"
FAKE_KEY="TESTKEYdoNOTecho.123"

# run_case NAME URL: fresh scratch copy, previous file present, run hashes only
# against URL for MalwareBazaar (the other hash feeds are disabled).
run_case() {
    local case_dir="$SCRATCH/$1" url="$2"
    mkdir -p "$case_dir/lib" "$case_dir/hashes/sha256" "$case_dir/hashes/md5" "$case_dir/yara" "$case_dir/ioc"
    cp "$ROOT/sync.sh" "$case_dir/"
    cp "$ROOT/lib/feed.sh" "$case_dir/lib/"
    cat > "$case_dir/sync.conf" <<CONF
MALWAREBAZAAR_ENABLED=true
MALWAREBAZAAR_URL="$url"
MALWAREBAZAAR_MIN=100
URLHAUS_ENABLED=false
FEODO_ENABLED=false
THREATFOX_ENABLED=false
VIRUSSHARE_ENABLED=false
DOWNLOAD_TIMEOUT=10
CONF
    printf '# Source: previous\n%064x PreviousEntry\n' 1 > "$case_dir/hashes/sha256/malwarebazaar.txt"
    cp "$case_dir/hashes/sha256/malwarebazaar.txt" "$case_dir/previous.txt"
    SYNC_ALLOW_LOOPBACK_HTTP=1 ABUSECH_AUTH_KEY="$FAKE_KEY" \
        bash "$case_dir/sync.sh" --category hashes > "$case_dir/out.log" 2>&1
    echo $? > "$case_dir/rc"
}

same_as_previous() { cmp -s "$SCRATCH/$1/hashes/sha256/malwarebazaar.txt" "$SCRATCH/$1/previous.txt"; }
rc_nonzero() { [[ "$(cat "$SCRATCH/$1/rc")" -ne 0 ]]; }
rc_zero() { [[ "$(cat "$SCRATCH/$1/rc")" -eq 0 ]]; }

for c in gone:/gone gone200:/gone200 html:/html short:/short notfound:/missing; do
    name="${c%%:*}"; path="${c#*:}"
    run_case "$name" "$BASE$path"
    check "$name: exits non-zero" rc_nonzero "$name"
    check "$name: previous file byte-identical" same_as_previous "$name"
done

run_case good "$BASE/good"
check "good: exits zero" rc_zero good
check "good: file replaced" bash -c '! cmp -s "$1" "$2"' _ "$SCRATCH/good/hashes/sha256/malwarebazaar.txt" "$SCRATCH/good/previous.txt"
check "good: only valid lines written" bash -c \
    '[[ $(grep -v "^#" "$1" | grep -cvE "^[0-9a-f]{64} [A-Za-z0-9._-]+$") -eq 0 ]]' _ "$SCRATCH/good/hashes/sha256/malwarebazaar.txt"
check "good: 200 entries" bash -c '[[ $(grep -vc "^#" "$1") -eq 200 ]]' _ "$SCRATCH/good/hashes/sha256/malwarebazaar.txt"
check "no leftover temp files" bash -c '[[ -z $(find "$1" -name "*.new" -o -name "*.tmp") ]]' _ "$SCRATCH"
check "auth key never printed" bash -c '! grep -rqF "$1" "$2"' _ "$FAKE_KEY" "$SCRATCH"
check "no error text in data files" bash -c \
    '! grep -rli -E "410 gone|auth-key|<html" "$1"/*/hashes' _ "$SCRATCH"

# Missing key must fail closed for authenticated feeds.
nk="$SCRATCH/nokey"; mkdir -p "$nk"; cp -R "$SCRATCH/good/." "$nk/"
cp "$SCRATCH/good/previous.txt" "$nk/hashes/sha256/malwarebazaar.txt"
env -u ABUSECH_AUTH_KEY SYNC_ALLOW_LOOPBACK_HTTP=1 bash "$nk/sync.sh" --category hashes > "$nk/out.log" 2>&1
check "missing key: exits non-zero" test $? -ne 0
check "missing key: previous file byte-identical" cmp -s "$nk/hashes/sha256/malwarebazaar.txt" "$SCRATCH/good/previous.txt"

echo "failures: $FAILS"
[[ "$FAILS" -eq 0 ]]
