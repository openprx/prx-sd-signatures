#!/usr/bin/env bash
#
# PRX-SD Signatures Sync
#
# Downloads and organizes threat intelligence from all free sources
# into a unified format for the PRX-SD antivirus engine.
#
# Usage:
#   ./sync.sh                        # Sync everything
#   ./sync.sh --category hashes      # Only hashes
#   ./sync.sh --category yara        # Only YARA rules
#   ./sync.sh --category clamav      # Only ClamAV
#   ./sync.sh --category ioc         # Only IOC feeds
#   ./sync.sh --stats                # Show current database stats
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF="$SCRIPT_DIR/sync.conf"
CATEGORY="all"
STATS_ONLY=false
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
DATE_SHORT=$(date -u +"%Y-%m-%d")

# ─── Parse args ──────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case $1 in
        --category) CATEGORY="$2"; shift 2 ;;
        --stats)    STATS_ONLY=true; shift ;;
        -h|--help)
            echo "Usage: $0 [--category all|hashes|yara|clamav|ioc] [--stats]"
            exit 0 ;;
        *) echo "Unknown: $1"; exit 1 ;;
    esac
done

# ─── Load config ─────────────────────────────────────
[[ -f "$CONF" ]] && source "$CONF"
DOWNLOAD_TIMEOUT=${DOWNLOAD_TIMEOUT:-120}
GIT_DEPTH=${GIT_DEPTH:-1}

# Private work directory for downloads and clones; removed on exit.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/prx-sd-sync.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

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
show_stats() {
    header "PRX-SD Signatures Database Stats"

    local sha_count md5_count yara_files yara_rules ioc_ips ioc_domains ioc_urls

    sha_count=$(cat "$SCRIPT_DIR"/hashes/sha256/*.txt 2>/dev/null | grep -cv '^#\|^$' || true)
    md5_count=$(cat "$SCRIPT_DIR"/hashes/md5/*.txt 2>/dev/null | grep -cv '^#\|^$' || true)
    yara_files=$(find "$SCRIPT_DIR/yara" \( -name "*.yar" -o -name "*.yara" \) 2>/dev/null | wc -l || true)
    yara_rules=$(grep -r "^rule " "$SCRIPT_DIR/yara" --include="*.yar" --include="*.yara" 2>/dev/null | wc -l || true)
    ioc_ips=$(cat "$SCRIPT_DIR/ioc/ip-blocklist.txt" 2>/dev/null | wc -l || true)
    ioc_domains=$(cat "$SCRIPT_DIR/ioc/domain-blocklist.txt" 2>/dev/null | wc -l || true)
    ioc_urls=$(cat "$SCRIPT_DIR/ioc/url-blocklist.txt" 2>/dev/null | wc -l || true)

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
# abuse.ch exports need an Auth-Key (ABUSECH_AUTH_KEY, from the environment only).
# URLs and minimum entry counts come from sync.conf; the defaults below match it.

sync_hashes() {
    header "Syncing Hash Signatures"

    if [[ "${MALWAREBAZAAR_ENABLED:-true}" == "true" ]]; then
        log "MalwareBazaar (SHA-256, last 48h)..."
        hash_feed MalwareBazaar "${MALWAREBAZAAR_URL:-https://bazaar.abuse.ch/export/txt/sha256/recent/}" auth \
            extract_malwarebazaar "$SCRIPT_DIR/hashes/sha256/malwarebazaar.txt" "abuse.ch MalwareBazaar" \
            "$RE_SHA256_LINE" "${MALWAREBAZAAR_MIN:-100}"
    fi

    if [[ "${URLHAUS_ENABLED:-true}" == "true" ]]; then
        log "URLhaus payload hashes..."
        hash_feed URLhaus "${URLHAUS_URL:-https://urlhaus.abuse.ch/downloads/payloads/}" auth \
            extract_urlhaus "$SCRIPT_DIR/hashes/sha256/urlhaus.txt" "abuse.ch URLhaus" \
            "$RE_SHA256_LINE" "${URLHAUS_MIN:-10}"
    fi

    if [[ "${FEODO_ENABLED:-true}" == "true" ]]; then
        log "Feodo Tracker (banking trojans)..."
        hash_feed Feodo "${FEODO_URL:-https://feodotracker.abuse.ch/downloads/malware_hashes.csv}" auth \
            extract_feodo "$SCRIPT_DIR/hashes/sha256/feodo.txt" "abuse.ch Feodo Tracker" \
            "$RE_SHA256_LINE" "${FEODO_MIN:-5}"
    fi

    # The ThreatFox export used here is the MD5 export, so it goes to hashes/md5/.
    if [[ "${THREATFOX_ENABLED:-true}" == "true" ]]; then
        log "ThreatFox IOC hashes (MD5)..."
        hash_feed ThreatFox "${THREATFOX_URL:-https://threatfox.abuse.ch/export/json/md5/recent/}" auth \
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
                { grep -v '^#' "$raw" || true; } | tr -d '\r' | { grep -v '^$' || true; } | tr 'A-F' 'a-f' \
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
        if [[ "$ok_all" == "true" ]]; then
            install_hash_file "$SCRIPT_DIR/hashes/md5/virusshare.txt" "VirusShare" "$all"
            ok "VirusShare: $(grep -c . "$all") MD5 hashes"
        fi
    fi

    # --- Built-in ---
    local builtin="$SCRIPT_DIR/hashes/sha256/builtin.txt"
    local prx_hashes="/opt/worker/task/prx-sd/signatures-db/hashes/sha256_blocklist.txt"
    if [[ -f "$prx_hashes" ]]; then
        cp "$prx_hashes" "$builtin"
        ok "Built-in: $(grep -cv '^#\|^$' "$builtin" || true) hashes"
    fi
}

# ═══════════════════════════════════════════════════════
#  YARA RULES
# ═══════════════════════════════════════════════════════

sync_git_repo() {
    local name="$1" url="$2" target="$3" filter="${4:-}"

    log "Syncing $name..."
    local tmp_dir err_file="$WORK/git-$name.err"
    tmp_dir="$(mktemp -d "$WORK/clone.XXXXXX")"

    if ! GIT_TERMINAL_PROMPT=0 git clone --depth "$GIT_DEPTH" --single-branch -q "$url" "$tmp_dir/repo" 2>"$err_file"; then
        feed_fail "$name" "git clone failed: $(head -c 200 "$err_file" | tr '\n' ' ')"
        rm -rf "$tmp_dir"
        return 0
    fi
    local srcdir="$tmp_dir/repo"
    [[ -n "$filter" ]] && srcdir="$srcdir/$filter"
    local found
    found=$(find "$srcdir" \( -name "*.yar" -o -name "*.yara" \) 2>/dev/null | wc -l)
    if [[ "$found" -lt 1 ]]; then
        feed_fail "$name" "clone contains no .yar/.yara files"
        rm -rf "$tmp_dir"
        return 0
    fi
    mkdir -p "$target"
    find "$srcdir" \( -name "*.yar" -o -name "*.yara" \) -exec cp {} "$target/" \;
    ok "$name: $found rule files"
    rm -rf "$tmp_dir"
}

sync_yara() {
    header "Syncing YARA Rules"

    # --- Built-in rules ---
    local prx_yara="/opt/worker/task/prx-sd/signatures-db/yara"
    if [[ -d "$prx_yara" ]]; then
        log "Copying built-in PRX-SD rules..."
        cp "$prx_yara"/malware/linux_*.yar "$SCRIPT_DIR/yara/builtin/linux/" 2>/dev/null || true
        cp "$prx_yara"/malware/macos_*.yar "$SCRIPT_DIR/yara/builtin/macos/" 2>/dev/null || true
        cp "$prx_yara"/malware/trojan.yar "$prx_yara"/malware/backdoor.yar "$prx_yara"/malware/ransomware.yar "$prx_yara"/malware/worm.yar "$SCRIPT_DIR/yara/builtin/windows/" 2>/dev/null || true
        cp "$prx_yara"/malware/cross_platform.yar "$SCRIPT_DIR/yara/builtin/cross-platform/" 2>/dev/null || true
        cp "$prx_yara"/packer/*.yar "$prx_yara"/pua/*.yar "$prx_yara"/test/*.yar "$SCRIPT_DIR/yara/builtin/" 2>/dev/null || true
        local c; c=$(find "$SCRIPT_DIR/yara/builtin" \( -name "*.yar" -o -name "*.yara" \) | wc -l)
        ok "Built-in: $c rule files"
    fi

    # --- Git-based YARA sources ---
    [[ "${ICEWATER_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "Icewater" "${ICEWATER_REPO}" "$SCRIPT_DIR/yara/icewater"

    [[ "${SIGNATURE_BASE_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "signature-base" "${SIGNATURE_BASE_REPO}" "$SCRIPT_DIR/yara/signature-base" "yara"

    [[ "${YARA_RULES_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "Yara-Rules" "${YARA_RULES_REPO}" "$SCRIPT_DIR/yara/yara-rules"

    [[ "${ELASTIC_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "Elastic" "${ELASTIC_REPO}" "$SCRIPT_DIR/yara/elastic" "yara"

    [[ "${GCTI_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "Google GCTI" "${GCTI_REPO}" "$SCRIPT_DIR/yara/gcti"

    [[ "${REVERSINGLABS_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "ReversingLabs" "${REVERSINGLABS_REPO}" "$SCRIPT_DIR/yara/reversinglabs"

    [[ "${ESET_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "ESET" "${ESET_REPO}" "$SCRIPT_DIR/yara/eset"

    [[ "${INQUEST_ENABLED:-true}" == "true" ]] && \
        sync_git_repo "InQuest" "${INQUEST_REPO}" "$SCRIPT_DIR/yara/inquest"

    # --- Stats ---
    local total_files total_rules
    total_files=$(find "$SCRIPT_DIR/yara" \( -name "*.yar" -o -name "*.yara" \) 2>/dev/null | wc -l)
    total_rules=$(grep -r "^rule " "$SCRIPT_DIR/yara" --include="*.yar" --include="*.yara" 2>/dev/null | wc -l)
    stat "Total YARA: $total_files files, ~$total_rules rules"
}

# ═══════════════════════════════════════════════════════
#  ClamAV
# ═══════════════════════════════════════════════════════

sync_clamav() {
    header "Syncing ClamAV Official Database"

    if [[ "${CLAMAV_ENABLED:-true}" != "true" ]]; then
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

# finish_ioc LABEL OUT AGG ALLOK
finish_ioc() {
    local label="$1" out="$2" agg="$3" allok="$4" norm="$WORK/$label.sorted"
    if [[ "$allok" != "true" ]]; then
        warn "$label blocklist: a source failed, previous file kept"
        return 0
    fi
    sort -u "$agg" | grep -v '^$' > "$norm" || true
    if [[ ! -s "$norm" ]]; then
        feed_fail "$label blocklist" "no sources enabled or no entries"
        return 0
    fi
    publish_list "$out" "$norm"
    ok "$label blocklist: $(grep -c . "$norm") unique entries"
}

sync_ioc() {
    header "Syncing IOC Feeds (IP/Domain/URL)"

    local ioc_dir="$SCRIPT_DIR/ioc" agg allok

    log "Aggregating IP blocklists..."
    agg="$WORK/ip.agg"; : > "$agg"; allok=true
    if [[ "${IPSUM_ENABLED:-true}" == "true" ]]; then
        ioc_source IPsum "${IPSUM_URL:-https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt}" - \
            extract_ipsum "$RE_IPV4_LINE" "${IPSUM_MIN:-1000}" "$agg" || allok=false
    fi
    if [[ "${FIREHOL_ENABLED:-true}" == "true" ]]; then
        ioc_source FireHOL "${FIREHOL_URL:-https://iplists.firehol.org/files/firehol_level1.netset}" - \
            extract_netset "$RE_IPV4_LINE" "${FIREHOL_MIN:-100}" "$agg" || allok=false
    fi
    if [[ "${ET_COMPROMISED_ENABLED:-true}" == "true" ]]; then
        ioc_source ET-compromised "${ET_COMPROMISED_URL:-https://rules.emergingthreats.net/blockrules/compromised-ips.txt}" - \
            extract_netset "$RE_IPV4_LINE" "${ET_COMPROMISED_MIN:-50}" "$agg" || allok=false
    fi
    finish_ioc IP "$ioc_dir/ip-blocklist.txt" "$agg" "$allok"

    log "Aggregating domain blocklists..."
    agg="$WORK/domain.agg"; : > "$agg"; allok=true
    if [[ "${SANS_ENABLED:-true}" == "true" ]]; then
        ioc_source SANS "${SANS_URL:-https://isc.sans.edu/feeds/suspiciousdomains_High.txt}" - \
            extract_domains "$RE_DOMAIN_LINE" "${SANS_MIN:-10}" "$agg" || allok=false
    fi
    finish_ioc Domain "$ioc_dir/domain-blocklist.txt" "$agg" "$allok"

    log "Aggregating URL blocklists..."
    agg="$WORK/url.agg"; : > "$agg"; allok=true
    if [[ "${URLHAUS_URLS_ENABLED:-true}" == "true" ]]; then
        ioc_source URLhaus-URLs "${URLHAUS_URLS_URL:-https://urlhaus.abuse.ch/downloads/text_recent/}" auth \
            extract_urls "$RE_URL_LINE" "${URLHAUS_URLS_MIN:-50}" "$agg" || allok=false
    fi
    finish_ioc URL "$ioc_dir/url-blocklist.txt" "$agg" "$allok"
}

# ═══════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════

header "PRX-SD Signatures Sync — $DATE_SHORT"

case "$CATEGORY" in
    all)
        sync_hashes
        sync_yara
        sync_clamav
        sync_ioc
        ;;
    hashes)  sync_hashes ;;
    yara)    sync_yara ;;
    clamav)  sync_clamav ;;
    ioc)     sync_ioc ;;
    *)       err "Unknown category: $CATEGORY"; exit 1 ;;
esac

echo ""
show_stats
echo ""

if [[ ${#FAILED_FEEDS[@]} -gt 0 ]]; then
    err "Sync finished with ${#FAILED_FEEDS[@]} failed feed(s): ${FAILED_FEEDS[*]}"
    exit 1
fi
ok "Sync complete!"
