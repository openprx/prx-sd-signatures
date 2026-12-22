#!/usr/bin/env bash
#
# Sylvode SD Signatures Sync
#
# Downloads and organizes threat intelligence from all free sources
# into a unified format for the Sylvode SD antivirus engine.
#
# Usage:
#   ./sync.sh                        # Sync everything
#   ./sync.sh --category hashes      # Only hashes
#   ./sync.sh --category yara        # Only YARA rules
#   ./sync.sh --category clamav      # Only ClamAV
#   ./sync.sh --category ioc         # Only IOC feeds
#   ./sync.sh --category yara,clamav # Several categories
#   ./sync.sh --stats                # Show current database stats
#
# Exit status: 0 all enabled feeds updated, 3 finished with failed feeds (previous data
# kept for those), 2 usage error, anything else: aborted, do not commit the tree.
#

set -euo pipefail
export LC_ALL=C

# Every command that expands the key runs with xtrace off, so "bash -x sync.sh" (or a
# "set -x" added while debugging) never prints it. xtrace_off remembers whether tracing
# was on; xtrace_restore switches it back on.
SYNC_XTRACE=false
xtrace_off() {
    SYNC_XTRACE=false
    if [[ $- == *x* ]]; then
        SYNC_XTRACE=true
        set +x
    fi
}
xtrace_restore() {
    if [[ "$SYNC_XTRACE" == "true" ]]; then
        set -x
    fi
    return 0
}
# have_key: true when an abuse.ch Auth-Key was given (checked without tracing the value).
have_key() {
    local r=1
    xtrace_off
    [[ -n "${SYNC_ABUSECH_KEY:-}" ]] && r=0
    xtrace_restore
    return "$r"
}

# Keep the abuse.ch Auth-Key in an unexported shell variable and remove it from the
# environment before any child process starts, so git, curl and cp never inherit it.
# (The workflow also runs the third-party parts in a step that has no secret at all.)
xtrace_off
SYNC_ABUSECH_KEY="${ABUSECH_AUTH_KEY:-}"
export -n SYNC_ABUSECH_KEY
unset ABUSECH_AUTH_KEY
xtrace_restore

# Exit codes: 0 every enabled feed updated; 3 the run finished but some feeds failed
# (their previous data kept, everything else consistent); 2 usage error; any other
# non-zero status means the run aborted and the tree must not be committed.
EXIT_USAGE=2
EXIT_FEEDS_FAILED=3
SYNC_DONE=false

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF="$SCRIPT_DIR/sync.conf"
CATEGORY="all"
STATS_ONLY=false
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
DATE_SHORT=$(date -u +"%Y-%m-%d")

usage() { echo "Usage: $0 [--category all|hashes|yara|clamav|ioc[,...]] [--stats]"; }

# ─── Parse args ──────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case $1 in
        --category)
            if [[ $# -lt 2 ]]; then usage; exit "$EXIT_USAGE"; fi
            CATEGORY="$2"; shift 2 ;;
        --stats)    STATS_ONLY=true; shift ;;
        -h|--help)  usage; exit 0 ;;
        *) echo "Unknown: $1"; usage; exit "$EXIT_USAGE" ;;
    esac
done

# --category takes one category or a comma-separated list.
CATS=","
IFS=, read -r -a cat_list <<< "$CATEGORY"
for c in "${cat_list[@]}"; do
    case "$c" in
        all) CATS=",hashes,yara,clamav,ioc," ;;
        hashes|yara|clamav|ioc) [[ "$CATS" == *",$c,"* ]] || CATS="$CATS$c," ;;
        *) echo "Unknown category: $c"; usage; exit "$EXIT_USAGE" ;;
    esac
done
if [[ "$CATS" == "," ]]; then
    usage
    exit "$EXIT_USAGE"
fi
want() { [[ "$CATS" == *",$1,"* ]]; }

# In GitHub Actions the third-party parts (cloned YARA repositories, ClamAV) must run in
# a step without the abuse.ch secret. Refuse a run that would mix them.
if [[ "${GITHUB_ACTIONS:-}" == "true" ]] && have_key && { want yara || want clamav; }; then
    echo "Refusing to sync yara or clamav with ABUSECH_AUTH_KEY set; run them in a step without secrets."
    exit "$EXIT_USAGE"
fi

# ─── Load config ─────────────────────────────────────
# shellcheck source=sync.conf
[[ -f "$CONF" ]] && source "$CONF"
DOWNLOAD_TIMEOUT=${DOWNLOAD_TIMEOUT:-120}
# Large sources (the URLhaus URL export is about 30 MB) get a longer overall limit; a
# transfer that stalls is stopped by the speed check instead, not by the clock.
DOWNLOAD_TIMEOUT_LARGE=${DOWNLOAD_TIMEOUT_LARGE:-900}
DOWNLOAD_CONNECT_TIMEOUT=${DOWNLOAD_CONNECT_TIMEOUT:-30}
DOWNLOAD_STALL_SECS=${DOWNLOAD_STALL_SECS:-30}
DOWNLOAD_MIN_SPEED=${DOWNLOAD_MIN_SPEED:-10240}
DOWNLOAD_RETRIES=${DOWNLOAD_RETRIES:-3}
GIT_DEPTH=${GIT_DEPTH:-1}
# Rule files: .yar, .yara and .rule, the extensions the Sylvode SD engine loads
# (crates/signatures/src/rule_walk.rs, RULE_EXTENSIONS). InQuest ships only .rule files.
YARA_NAME_RE='^[A-Za-z0-9][A-Za-z0-9._+-]*\.(yar|yara|rule)$'
YARA_FIND=( \( -name '*.yar' -o -name '*.yara' -o -name '*.rule' \) )
SHRINK_MIN_PERCENT=${SHRINK_MIN_PERCENT:-50}
YARA_MAX_FILE_BYTES=${YARA_MAX_FILE_BYTES:-4194304}
YARA_MAX_SOURCE_BYTES=${YARA_MAX_SOURCE_BYTES:-67108864}
YARA_MIN=${YARA_MIN:-1}
UNZIP_MAX_BYTES=${UNZIP_MAX_BYTES:-536870912}
for v in DOWNLOAD_TIMEOUT DOWNLOAD_TIMEOUT_LARGE DOWNLOAD_CONNECT_TIMEOUT DOWNLOAD_STALL_SECS DOWNLOAD_MIN_SPEED DOWNLOAD_RETRIES GIT_DEPTH SHRINK_MIN_PERCENT YARA_MAX_FILE_BYTES YARA_MAX_SOURCE_BYTES YARA_MIN UNZIP_MAX_BYTES; do
    if [[ ! "${!v}" =~ ^[0-9]+$ ]]; then
        echo "sync.conf: $v must be a non-negative integer"
        exit "$EXIT_USAGE"
    fi
done

# Private work directory for downloads and clones; removed on exit.
# A YARA source directory is swapped in with two renames (old out, new in). If the run
# aborts between them, on_exit puts the old directory back. Staging directories live
# next to their target (same file system) and are git-ignored (yara/.sync-*).
WORK=""
PENDING_STAGE=""
PENDING_TARGET=""
PENDING_OLD=""
on_exit() {
    local rc=$?
    if [[ -n "$PENDING_TARGET" && -n "$PENDING_OLD" && ! -e "$PENDING_TARGET" && -d "$PENDING_OLD" ]]; then
        mv -- "$PENDING_OLD" "$PENDING_TARGET" || true
    fi
    if [[ -n "$PENDING_OLD" ]]; then
        rm -rf -- "$(dirname "$PENDING_OLD")"
    fi
    if [[ -n "$PENDING_STAGE" ]]; then
        rm -rf -- "$PENDING_STAGE"
    fi
    if [[ -n "$WORK" ]]; then
        rm -rf -- "$WORK"
    fi
    # Only the end of a completed run may report EXIT_FEEDS_FAILED; a command that
    # failed with the same status under set -e is an abort.
    if [[ $rc -eq $EXIT_FEEDS_FAILED && "$SYNC_DONE" != "true" ]]; then
        rc=1
    fi
    exit "$rc"
}
trap on_exit EXIT
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sd-sync.XXXXXX")"

# ─── Helpers ─────────────────────────────────────────
R='\033[1;31m' G='\033[1;32m' B='\033[1;34m' C='\033[1;36m' Y='\033[1;33m' N='\033[0m'
log()  { echo -e "${B}[SYNC]${N} $*"; }
ok()   { echo -e "${G}[ OK ]${N} $*"; }
warn() { echo -e "${Y}[WARN]${N} $*"; }
err()  { echo -e "${R}[ERR ]${N} $*"; }
stat() { echo -e "${C}[STAT]${N} $*"; }

header() {
    local w=56
    echo ""
    echo -e "${B}╔$(printf '═%.0s' $(seq 1 $w))╗${N}"
    printf "${B}║${N}  %-$((w-2))s${B}║${N}\n" "$1"
    echo -e "${B}╚$(printf '═%.0s' $(seq 1 $w))╝${N}"
    echo ""
}

# shellcheck source=lib/feed.sh
source "$SCRIPT_DIR/lib/feed.sh"

# ─── Stats ───────────────────────────────────────────
line_count() {
    if [[ -f "$1" ]]; then
        wc -l < "$1" | tr -d ' '
    else
        echo 0
    fi
}

show_stats() {
    header "Sylvode SD Signatures Database Stats"

    local sha_count md5_count yara_files yara_rules ioc_ips ioc_domains ioc_urls

    sha_count=$(cat "$SCRIPT_DIR"/hashes/sha256/*.txt 2>/dev/null | grep -cv '^#\|^$' || true)
    md5_count=$(cat "$SCRIPT_DIR"/hashes/md5/*.txt 2>/dev/null | grep -cv '^#\|^$' || true)
    yara_files=$(find "$SCRIPT_DIR/yara" "${YARA_FIND[@]}" 2>/dev/null | wc -l || true)
    yara_rules=$(grep -r "^rule " "$SCRIPT_DIR/yara" --include="*.yar" --include="*.yara" --include="*.rule" 2>/dev/null | wc -l || true)
    ioc_ips=$(line_count "$SCRIPT_DIR/ioc/ip-blocklist.txt")
    ioc_domains=$(line_count "$SCRIPT_DIR/ioc/domain-blocklist.txt")
    ioc_urls=$(line_count "$SCRIPT_DIR/ioc/url-blocklist.txt")

    local clamav_size="0"
    if [[ -f "$SCRIPT_DIR/clamav/main.cvd" ]]; then
        clamav_size=$(du -sh "$SCRIPT_DIR/clamav/" 2>/dev/null | awk '{print $1}')
    fi

    stat "SHA-256 hashes:  $sha_count"
    stat "MD5 hashes:      $md5_count"
    stat "YARA files:      $yara_files"
    stat "YARA rules:      $yara_rules"
    stat "ClamAV DB size:  $clamav_size"
    stat "Blocklist IPs:   $ioc_ips"
    stat "Blocklist domains: $ioc_domains"
    stat "Blocklist URLs:  $ioc_urls"
    stat "Last sync:       $TIMESTAMP"

    local total_size
    total_size=$(du -sh "$SCRIPT_DIR" 2>/dev/null | awk '{print $1}')
    stat "Total size:      $total_size"
}

if [[ "$STATS_ONLY" == "true" ]]; then
    show_stats
    exit 0
fi

# ═══════════════════════════════════════════════════════
#  HASHES
# ═══════════════════════════════════════════════════════
# abuse.ch feeds need an Auth-Key (ABUSECH_AUTH_KEY, from the environment only).
# URLs and minimum entry counts come from sync.conf; the defaults below match it, and
# sync.conf names the official page each URL comes from. {AUTH_KEY} in a URL means the
# key goes in the URL path (file exports); without it the key goes in the Auth-Key
# header (query APIs). See fetch_to in lib/feed.sh.
#
# Feodo Tracker no longer publishes a malware hash list (the old
# /downloads/malware_hashes.csv answers 404 and https://feodotracker.abuse.ch/blocklist/
# lists IP blocklists only), so that feed was dropped.

# Default URLs (kept in variables: a "}" inside ${VAR:-default} would end the expansion).
DEFAULT_MALWAREBAZAAR_URL='https://mb-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv'
DEFAULT_URLHAUS_URL='https://urlhaus-api.abuse.ch/v1/payloads/recent/'
DEFAULT_THREATFOX_URL='https://threatfox-api.abuse.ch/v2/files/exports/{AUTH_KEY}/full.csv.zip'
DEFAULT_URLHAUS_URLS_URL='https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv'

sync_hashes() {
    header "Syncing Hash Signatures"

    # Previous data is kept when a feed fails, so it must be valid feed data itself.
    purge_invalid "$SCRIPT_DIR/hashes/sha256/malwarebazaar.txt" "$RE_SHA256_LINE"
    purge_invalid "$SCRIPT_DIR/hashes/sha256/urlhaus.txt" "$RE_SHA256_LINE"
    purge_invalid "$SCRIPT_DIR/hashes/sha256/feodo.txt" "$RE_SHA256_LINE"
    purge_invalid "$SCRIPT_DIR/hashes/md5/threatfox.txt" "$RE_MD5_LINE"
    purge_invalid "$SCRIPT_DIR/hashes/md5/virusshare.txt" "$RE_MD5_LINE"

    if [[ "${MALWAREBAZAAR_ENABLED:-true}" == "true" ]]; then
        log "MalwareBazaar (SHA-256, last 48h)..."
        hash_feed MalwareBazaar "${MALWAREBAZAAR_URL:-$DEFAULT_MALWAREBAZAAR_URL}" auth \
            extract_malwarebazaar "$SCRIPT_DIR/hashes/sha256/malwarebazaar.txt" "abuse.ch MalwareBazaar" \
            "$RE_SHA256_LINE" "${MALWAREBAZAAR_MIN:-100}"
    fi

    if [[ "${URLHAUS_ENABLED:-true}" == "true" ]]; then
        log "URLhaus payload hashes (last 3 days, at most 1000)..."
        hash_feed URLhaus "${URLHAUS_URL:-$DEFAULT_URLHAUS_URL}" auth \
            extract_urlhaus "$SCRIPT_DIR/hashes/sha256/urlhaus.txt" "abuse.ch URLhaus" \
            "$RE_SHA256_LINE" "${URLHAUS_MIN:-10}"
    fi

    # The ThreatFox feed takes the md5_hash IOCs of the full export, so it goes to hashes/md5/.
    if [[ "${THREATFOX_ENABLED:-true}" == "true" ]]; then
        log "ThreatFox IOC hashes (MD5)..."
        hash_feed ThreatFox "${THREATFOX_URL:-$DEFAULT_THREATFOX_URL}" auth \
            extract_threatfox_md5 "$SCRIPT_DIR/hashes/md5/threatfox.txt" "abuse.ch ThreatFox" \
            "$RE_MD5_LINE" "${THREATFOX_MIN:-50}"
    fi

    # --- VirusShare (optional, large): every list must validate or nothing is replaced ---
    if [[ "${VIRUSSHARE_ENABLED:-false}" == "true" ]]; then
        log "VirusShare MD5 lists (large download)..."
        local all="$WORK/VirusShare.norm" ok_all=true i raw
        : > "$all"
        for i in $(seq "${VIRUSSHARE_LIST_START:-495}" "${VIRUSSHARE_LIST_END:-499}"); do
            raw="$WORK/VirusShare_$i.raw"
            if fetch_to "VirusShare_$i" "https://virusshare.com/hashfiles/VirusShare_$(printf '%05d' "$i").md5" "$raw" \
                && reject_markup "VirusShare_$i" "$raw"; then
                { grep -av '^#' "$raw" || true; } | tr -d '\r' | { grep -av '^$' || true; } | tr 'A-F' 'a-f' \
                    | awk '{print $1 " VirusShare.MD5"}' > "$raw.norm"
                if validate_lines "VirusShare_$i" "$raw.norm" "$RE_MD5_LINE" "${VIRUSSHARE_MIN:-1000}"; then
                    cat "$raw.norm" >> "$all"
                else
                    ok_all=false
                fi
            else
                ok_all=false
            fi
        done
        if [[ "$ok_all" == "true" ]] \
            && shrink_ok VirusShare "$(count_entries "$SCRIPT_DIR/hashes/md5/virusshare.txt")" "$(grep -ac . "$all" || true)"; then
            install_hash_file "$SCRIPT_DIR/hashes/md5/virusshare.txt" "VirusShare" "$all"
            ok "VirusShare: $(grep -ac . "$all") MD5 hashes"
        fi
    fi

    # --- Built-in ---
    local builtin="$SCRIPT_DIR/hashes/sha256/builtin.txt"
    local sd_hashes="${SD_REPO_DIR:-/opt/worker/task/sd}/signatures-db/hashes/sha256_blocklist.txt"
    if [[ -f "$sd_hashes" ]]; then
        cp "$sd_hashes" "$builtin"
        ok "Built-in: $(grep -cv '^#\|^$' "$builtin" || true) hashes"
    fi
}

# ═══════════════════════════════════════════════════════
#  YARA RULES
# ═══════════════════════════════════════════════════════

# yara_cleanup TMPDIR: removes the clone and any staging directory.
yara_cleanup() {
    rm -rf -- "$1"
    if [[ -n "$PENDING_STAGE" ]]; then
        rm -rf -- "$PENDING_STAGE"
        PENDING_STAGE=""
    fi
}

# yara_source_fail NAME REASON TMPDIR: records the failure, then cleans up.
yara_source_fail() {
    feed_fail "$1" "$2"
    yara_cleanup "$3"
}

# sync_git_repo NAME URL TARGET [SUBDIR]
# Clones URL and replaces TARGET with the .yar/.yara/.rule files found under SUBDIR of the
# clone, flattened into one directory. The repository content is untrusted:
#   - only regular files are taken; a rule-named symlink or special file, or a SUBDIR
#     that is a symlink or resolves outside the clone, refuses the whole source;
#   - each rule file's directory must resolve inside the clone;
#   - every rule file name must match YARA_NAME_RE (no newline, ':', '?', backslash and
#     so on, so it can be created on every client platform), or the source is refused;
#   - two different files with the same name, or names that differ only in case, refuse
#     the source (identical copies are taken once); files over YARA_MAX_FILE_BYTES, a source over YARA_MAX_SOURCE_BYTES,
#     fewer than YARA_MIN files, or a shrink below SHRINK_MIN_PERCENT refuse it;
#   - the files are copied into a staging directory next to TARGET, and TARGET is
#     replaced as a whole with renames, so rules deleted upstream disappear and a
#     failed copy never leaves a partial directory.
# A refused source keeps its previous directory untouched.
sync_git_repo() {
    local name="$1" url="$2" target="$3" filter="${4:-}"

    log "Syncing $name..."
    local tmp_dir err_file
    tmp_dir="$(mktemp -d "$WORK/clone.XXXXXX")"
    err_file="$tmp_dir/git.err"

    if ! GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 git clone --depth "$GIT_DEPTH" --single-branch -q "$url" "$tmp_dir/repo" 2>"$err_file"; then
        yara_source_fail "$name" "git clone failed: $(head -c 200 "$err_file" | tr -c '[:print:]' ' ')" "$tmp_dir"
        return 0
    fi
    local clone="$tmp_dir/repo" srcdir="$tmp_dir/repo"
    [[ -n "$filter" ]] && srcdir="$clone/$filter"
    if [[ -L "$srcdir" || ! -d "$srcdir" ]]; then
        yara_source_fail "$name" "rule directory '${filter:-.}' is missing or a symlink" "$tmp_dir"
        return 0
    fi
    local clone_real src_real
    clone_real="$(cd -P "$clone" && pwd -P)"
    src_real="$(cd -P "$srcdir" && pwd -P)"
    if [[ "$src_real" != "$clone_real" && "$src_real" != "$clone_real/"* ]]; then
        yara_source_fail "$name" "rule directory resolves outside the clone" "$tmp_dir"
        return 0
    fi

    # find -P (the default) never follows symlinks, so links are seen as links.
    local odd big
    odd=$(find "$src_real" "${YARA_FIND[@]}" ! -type f ! -type d | wc -l | tr -d ' ')
    if [[ "$odd" -ne 0 ]]; then
        yara_source_fail "$name" "$odd rule-named entries are symlinks or special files" "$tmp_dir"
        return 0
    fi
    big=$(find "$src_real" -type f "${YARA_FIND[@]}" -size +"${YARA_MAX_FILE_BYTES}"c | wc -l | tr -d ' ')
    if [[ "$big" -ne 0 ]]; then
        yara_source_fail "$name" "$big rule files are larger than $YARA_MAX_FILE_BYTES bytes" "$tmp_dir"
        return 0
    fi
    local list="$tmp_dir/files" seen="$tmp_dir/seen-names"
    : > "$seen"; : > "$seen.exact"
    if ! find "$src_real" -type f "${YARA_FIND[@]}" -print0 > "$list.unsorted" \
        || ! sort -z "$list.unsorted" > "$list"; then
        yara_source_fail "$name" "could not list the rule files" "$tmp_dir"
        return 0
    fi

    # Bound the disk use of the staging copy before it is made.
    local pre
    pre=$(xargs -0 cat -- < "$list" | wc -c | tr -d ' ')
    if [[ "$pre" -gt "$YARA_MAX_SOURCE_BYTES" ]]; then
        yara_source_fail "$name" "rule files total $pre bytes, more than $YARA_MAX_SOURCE_BYTES" "$tmp_dir"
        return 0
    fi

    local parent stage
    parent="$(dirname "$target")"
    mkdir -p "$parent"
    stage="$(mktemp -d "$parent/.sync-new.XXXXXX")"
    PENDING_STAGE="$stage"
    chmod 755 "$stage"

    local f dir base lower last_dir="" dir_real="" count=0 bad=""
    while IFS= read -r -d '' f; do
        dir="${f%/*}"
        if [[ "$dir" != "$last_dir" ]]; then
            if ! dir_real="$(cd -P "$dir" && pwd -P)"; then
                bad="a rule directory cannot be resolved"
                break
            fi
            last_dir="$dir"
        fi
        if [[ "$dir_real" != "$clone_real" && "$dir_real" != "$clone_real/"* ]]; then
            bad="a rule file resolves outside the clone"
            break
        fi
        if [[ -L "$f" || ! -f "$f" ]]; then
            bad="a rule file is not a regular file"
            break
        fi
        base="${f##*/}"
        if [[ ! "$base" =~ $YARA_NAME_RE ]]; then
            bad="a rule file has a name outside the allowed set"
            break
        fi
        lower="$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')"
        if grep -qxF -- "$lower" "$seen" && ! grep -qxF -- "$base" "$seen.exact"; then
            bad="two rule file names differ only in case"
            break
        fi
        if [[ -e "$stage/$base" || -L "$stage/$base" ]]; then
            if cmp -s -- "$f" "$stage/$base"; then
                continue
            fi
            bad="two different rule files in different folders have the same name"
            break
        fi
        if ! cp -P -- "$f" "$stage/$base"; then
            bad="copying a rule file failed"
            break
        fi
        printf '%s\n' "$lower" >> "$seen"
        printf '%s\n' "$base" >> "$seen.exact"
        count=$((count + 1))
    done < "$list"
    if [[ -n "$bad" ]]; then
        yara_source_fail "$name" "$bad" "$tmp_dir"
        return 0
    fi

    local stray total old_count=0
    stray=$(find "$stage" -mindepth 1 ! -type f | wc -l | tr -d ' ')
    if [[ "$stray" -ne 0 ]]; then
        yara_source_fail "$name" "staging directory holds entries that are not regular files" "$tmp_dir"
        return 0
    fi
    if [[ "$count" -lt "$YARA_MIN" ]]; then
        yara_source_fail "$name" "clone contains $count .yar/.yara/.rule files, minimum is $YARA_MIN" "$tmp_dir"
        return 0
    fi
    total=$(find "$stage" -type f -exec cat -- {} + | wc -c | tr -d ' ')
    if [[ "$total" -gt "$YARA_MAX_SOURCE_BYTES" ]]; then
        yara_source_fail "$name" "rule files total $total bytes, more than $YARA_MAX_SOURCE_BYTES" "$tmp_dir"
        return 0
    fi
    if [[ -d "$target" ]]; then
        old_count=$(find "$target" -type f "${YARA_FIND[@]}" | wc -l | tr -d ' ')
    fi
    if ! shrink_ok "$name" "$old_count" "$count"; then
        yara_cleanup "$tmp_dir"
        return 0
    fi

    # Swap: old directory out, staged directory in. on_exit undoes a half-done swap.
    local old=""
    if [[ -e "$target" || -L "$target" ]]; then
        old="$(mktemp -d "$parent/.sync-old.XXXXXX")"
        PENDING_TARGET="$target"
        PENDING_OLD="$old/prev"
        mv -- "$target" "$old/prev"
    fi
    mv -- "$stage" "$target"
    PENDING_STAGE=""
    PENDING_TARGET=""
    PENDING_OLD=""
    [[ -n "$old" ]] && rm -rf -- "$old"
    rm -rf -- "$tmp_dir"
    ok "$name: $count rule files"
}

# yara_source NAME PREFIX DIR [SUBDIR]: syncs one repository when <PREFIX>_ENABLED is
# true (the default), from <PREFIX>_REPO into yara/DIR.
yara_source() {
    local enabled="${2}_ENABLED" repo="${2}_REPO"
    if [[ "${!enabled:-true}" == "true" ]]; then
        sync_git_repo "$1" "${!repo:-}" "$SCRIPT_DIR/yara/$3" "${4:-}"
    fi
}

sync_yara() {
    header "Syncing YARA Rules"

    # --- Built-in rules ---
    local sd_yara="${SD_REPO_DIR:-/opt/worker/task/sd}/signatures-db/yara"
    if [[ -d "$sd_yara" ]]; then
        log "Copying built-in Sylvode SD rules..."
        cp "$sd_yara"/malware/linux_*.yar "$SCRIPT_DIR/yara/builtin/linux/" 2>/dev/null || true
        cp "$sd_yara"/malware/macos_*.yar "$SCRIPT_DIR/yara/builtin/macos/" 2>/dev/null || true
        cp "$sd_yara"/malware/trojan.yar "$sd_yara"/malware/backdoor.yar "$sd_yara"/malware/ransomware.yar "$sd_yara"/malware/worm.yar "$SCRIPT_DIR/yara/builtin/windows/" 2>/dev/null || true
        cp "$sd_yara"/malware/cross_platform.yar "$SCRIPT_DIR/yara/builtin/cross-platform/" 2>/dev/null || true
        cp "$sd_yara"/packer/*.yar "$sd_yara"/pua/*.yar "$sd_yara"/test/*.yar "$SCRIPT_DIR/yara/builtin/" 2>/dev/null || true
        local c; c=$(find "$SCRIPT_DIR/yara/builtin" "${YARA_FIND[@]}" | wc -l)
        ok "Built-in: $c rule files"
    fi

    # --- Git-based YARA sources ---
    yara_source "Icewater" ICEWATER icewater
    yara_source "signature-base" SIGNATURE_BASE signature-base yara
    yara_source "Yara-Rules" YARA_RULES yara-rules
    yara_source "Elastic" ELASTIC elastic yara
    yara_source "Google GCTI" GCTI gcti
    yara_source "ReversingLabs" REVERSINGLABS reversinglabs
    yara_source "ESET" ESET eset
    yara_source "InQuest" INQUEST inquest

    # --- Stats ---
    local total_files total_rules
    total_files=$(find "$SCRIPT_DIR/yara" "${YARA_FIND[@]}" 2>/dev/null | wc -l)
    total_rules=$(grep -r "^rule " "$SCRIPT_DIR/yara" --include="*.yar" --include="*.yara" --include="*.rule" 2>/dev/null | wc -l)
    stat "Total YARA: $total_files files, ~$total_rules rules"
}

# ═══════════════════════════════════════════════════════
#  ClamAV
# ═══════════════════════════════════════════════════════

sync_clamav() {
    header "Syncing ClamAV Official Database"

    # Off by default: see the ClamAV section of sync.conf.
    if [[ "${CLAMAV_ENABLED:-false}" != "true" ]]; then
        log "ClamAV: disabled in config"
        return
    fi

    local clamav_dir="$SCRIPT_DIR/clamav"
    local mirror="${CLAMAV_MIRROR:-https://database.clamav.net}"
    mkdir -p "$clamav_dir"

    local db tmp
    for db in main.cvd daily.cvd bytecode.cvd; do
        log "Downloading $db..."
        tmp="$WORK/$db"
        fetch_to "ClamAV/$db" "$mirror/$db" "$tmp" || continue
        # A CVD starts with the 512-byte header "ClamAV-VDB:" and is much larger than that.
        if [[ "$(head -c 11 "$tmp")" != "ClamAV-VDB:" ]] || [[ "$(wc -c < "$tmp")" -lt 1024 ]]; then
            feed_fail "ClamAV/$db" "not a valid ClamAV database"
            continue
        fi
        mv "$tmp" "$clamav_dir/$db.new"
        mv "$clamav_dir/$db.new" "$clamav_dir/$db"
        ok "$db: $(du -h "$clamav_dir/$db" | awk '{print $1}')"
    done

    if [[ -f "$clamav_dir/main.cvd" ]]; then
        stat "ClamAV total: $(du -sh "$clamav_dir" | awk '{print $1}')"
    fi
}

# ═══════════════════════════════════════════════════════
#  IOC FEEDS
# ═══════════════════════════════════════════════════════
# Each aggregate is rebuilt only when every enabled source for it validated;
# otherwise the previous aggregate stays as it was.

# finish_ioc LABEL OUT AGG ALLOK NSOURCES
# NSOURCES is the number of enabled sources; an aggregate with none is skipped.
finish_ioc() {
    local label="$1" out="$2" agg="$3" allok="$4" nsources="$5"
    local norm="$WORK/$label.sorted"
    if [[ "$nsources" -eq 0 ]]; then
        log "$label blocklist: no sources enabled, skipped"
        return 0
    fi
    if [[ "$allok" != "true" ]]; then
        warn "$label blocklist: a source failed, previous file kept"
        return 0
    fi
    sort -u "$agg" | { grep -av '^$' || true; } > "$norm"
    if [[ ! -s "$norm" ]]; then
        feed_fail "$label blocklist" "no entries"
        return 0
    fi
    shrink_ok "$label blocklist" "$(count_entries "$out")" "$(grep -ac . "$norm" || true)" || return 0
    publish_list "$out" "$norm"
    ok "$label blocklist: $(grep -ac . "$norm") unique entries"
}

sync_ioc() {
    header "Syncing IOC Feeds (IP/Domain/URL)"

    local ioc_dir="$SCRIPT_DIR/ioc" agg allok n

    # Previous lists are kept when a source fails, so they must be valid lists themselves.
    purge_invalid "$ioc_dir/ip-blocklist.txt" "$RE_IPV4_LINE"
    purge_invalid "$ioc_dir/domain-blocklist.txt" "$RE_DOMAIN_LINE"
    purge_invalid "$ioc_dir/url-blocklist.txt" "$RE_URL_LINE"

    log "Aggregating IP blocklists..."
    agg="$WORK/ip.agg"; : > "$agg"; allok=true; n=0
    if [[ "${IPSUM_ENABLED:-true}" == "true" ]]; then
        n=$((n + 1))
        ioc_source IPsum "${IPSUM_URL:-https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt}" - \
            extract_ipsum "$RE_IPV4_LINE" "${IPSUM_MIN:-1000}" "$agg" || allok=false
    fi
    if [[ "${FIREHOL_ENABLED:-true}" == "true" ]]; then
        n=$((n + 1))
        ioc_source FireHOL "${FIREHOL_URL:-https://iplists.firehol.org/files/firehol_level1.netset}" - \
            extract_netset "$RE_IPV4_LINE" "${FIREHOL_MIN:-100}" "$agg" || allok=false
    fi
    if [[ "${ET_COMPROMISED_ENABLED:-true}" == "true" ]]; then
        n=$((n + 1))
        ioc_source ET-compromised "${ET_COMPROMISED_URL:-https://rules.emergingthreats.net/blockrules/compromised-ips.txt}" - \
            extract_netset "$RE_IPV4_LINE" "${ET_COMPROMISED_MIN:-50}" "$agg" || allok=false
    fi
    finish_ioc IP "$ioc_dir/ip-blocklist.txt" "$agg" "$allok" "$n"

    log "Aggregating domain blocklists..."
    agg="$WORK/domain.agg"; : > "$agg"; allok=true; n=0
    # Off by default: SANS ISC no longer publishes a suspicious-domain feed (see sync.conf).
    if [[ "${SANS_ENABLED:-false}" == "true" ]]; then
        n=$((n + 1))
        ioc_source SANS "${SANS_URL:-}" - \
            extract_domains "$RE_DOMAIN_LINE" "${SANS_MIN:-10}" "$agg" || allok=false
    fi
    finish_ioc Domain "$ioc_dir/domain-blocklist.txt" "$agg" "$allok" "$n"

    log "Aggregating URL blocklists..."
    agg="$WORK/url.agg"; : > "$agg"; allok=true; n=0
    if [[ "${URLHAUS_URLS_ENABLED:-true}" == "true" ]]; then
        n=$((n + 1))
        ioc_source URLhaus-URLs "${URLHAUS_URLS_URL:-$DEFAULT_URLHAUS_URLS_URL}" auth \
            extract_urlhaus_urls "$RE_URL_LINE" "${URLHAUS_URLS_MIN:-50}" "$agg" "$DOWNLOAD_TIMEOUT_LARGE" || allok=false
    fi
    finish_ioc URL "$ioc_dir/url-blocklist.txt" "$agg" "$allok" "$n"
}

# ═══════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════

header "Sylvode SD Signatures Sync — $DATE_SHORT"

if want hashes; then sync_hashes; fi
if want yara;   then sync_yara; fi
if want clamav; then sync_clamav; fi
if want ioc;    then sync_ioc; fi

echo ""
show_stats
echo ""

SYNC_DONE=true
if [[ ${#FAILED_FEEDS[@]} -gt 0 ]]; then
    err "Sync finished with ${#FAILED_FEEDS[@]} failed feed(s): ${FAILED_FEEDS[*]}"
    exit "$EXIT_FEEDS_FAILED"
fi
ok "Sync complete!"
