#!/usr/bin/env bash
#
# Feed download and validation helpers for sync.sh (sourced, not executed).
#
# Contract used by every feed:
#   1. download into a private work directory with curl --fail (HTTP errors, timeouts,
#      stalls and short bodies are errors);
#   2. reject empty files, NUL bytes, markup and error pages;
#   3. normalise to the final line format;
#   4. validate every line against the format regex and require a minimum count;
#   5. refuse a result much smaller than the published file (SHRINK_MIN_PERCENT);
#   6. only then replace the published file, atomically.
# Any failure records the feed in FAILED_FEEDS, logs the reason, and leaves the
# previous file untouched. sync.sh exits with EXIT_FEEDS_FAILED at the end when
# FAILED_FEEDS is not empty.
#
# Required from the caller: log/ok/warn/err functions, xtrace_off/xtrace_restore,
# WORK (a private directory), DOWNLOAD_TIMEOUT, TIMESTAMP, SYNC_ABUSECH_KEY (unexported
# copy of the Auth-Key), and LC_ALL=C so that patterns do not depend on the locale.
# Optional: UNZIP_MAX_BYTES, SCRIPT_DIR (used to shorten paths in messages).

FAILED_FEEDS=()

# abuse.ch has two ways to take the Auth-Key (see the per-feed sources in sync.conf):
#   - the query APIs (e.g. urlhaus-api.abuse.ch/v1/...) take it in the "Auth-Key" HTTP
#     header;
#   - the file exports (<service>-api.abuse.ch/v2/files/exports/<KEY>/<file>) take it in
#     the URL path. A feed URL that contains this placeholder gets the key substituted
#     there instead of the header.
ABUSECH_KEY_PLACEHOLDER='{AUTH_KEY}'

# Line formats. sync.sh, which sources this file, uses all of them.
# IPv4: every octet 0-255, optional prefix /8 to /32. Reserved and private ranges are
# dropped before validation by drop_reserved_ipv4.
# shellcheck disable=SC2034
{
    RE_SHA256_LINE='^[0-9a-f]{64} [A-Za-z0-9._-]+$'
    RE_MD5_LINE='^[0-9a-f]{32} [A-Za-z0-9._-]+$'
    RE_IPV4_LINE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(/(3[0-2]|[12][0-9]|[89]))?$'
    RE_DOMAIN_LINE='^([A-Za-z0-9_-]+\.)+[A-Za-z0-9-]+\.?$'
    RE_URL_LINE='^https?://[^[:space:]]+$'
}

feed_fail() {
    err "$1: $2 (previous data kept)"
    FAILED_FEEDS+=("$1")
}

# fetch_to NAME URL DEST [auth] [MAXTIME]
# Downloads URL to DEST. Fails closed: any HTTP error status, transport error, timeout,
# stalled transfer (below DOWNLOAD_MIN_SPEED bytes/s for DOWNLOAD_STALL_SECS seconds) or
# body that differs in size from the Content-Length the server announced is a failure
# and leaves no DEST. MAXTIME (default DOWNLOAD_TIMEOUT) is the overall limit for this
# source; large sources pass a bigger one and rely on the stall check. With "auth" the abuse.ch Auth-Key from
# $SYNC_ABUSECH_KEY is sent: in the URL path when URL contains
# $ABUSECH_KEY_PLACEHOLDER, otherwise as the Auth-Key header. Either way the key only
# reaches curl on stdin as a config file ("url = ..." or "header = ..."), so it never
# appears in argv, the environment of child processes, the process list or the log.
# Key handling runs with xtrace off, curl's error text is redacted before it is shown,
# and no message names the URL. Redirects are not followed on authenticated requests,
# so the key cannot reach another host.
fetch_to() {
    local name="$1" url="$2" dest="$3" auth="${4:-}" maxtime="${5:-${DOWNLOAD_TIMEOUT:-120}}"
    local proto='=https'
    # Test hook: plain HTTP is allowed only to the loopback address, and only when asked for.
    if [[ "${SYNC_ALLOW_LOOPBACK_HTTP:-}" == "1" && "$url" == http://127.0.0.1:* ]]; then
        proto='=http,https'
    fi
    if [[ ! "$url" =~ ^https?://[^[:space:]\"\\]+$ ]]; then
        feed_fail "$name" "configured URL is not a plain http(s) URL"
        return 1
    fi
    # --globoff: "{}" and "[]" in a URL are literal characters, never curl URL globbing.
    local hdrf="$WORK/curl.hdr"
    local -a args=(--fail --show-error --silent --globoff --proto "$proto" --retry "${DOWNLOAD_RETRIES:-3}" --retry-delay 5
        --connect-timeout "${DOWNLOAD_CONNECT_TIMEOUT:-30}" --max-time "$maxtime"
        --speed-limit "${DOWNLOAD_MIN_SPEED:-10240}" --speed-time "${DOWNLOAD_STALL_SECS:-30}"
        --dump-header "$hdrf" --output "$dest")
    local rc=0 errf="$WORK/curl.err" why=""
    rm -f "$dest" "$errf" "$hdrf"
    if [[ "$auth" == "auth" ]]; then
        xtrace_off
        if [[ -z "${SYNC_ABUSECH_KEY:-}" ]]; then
            why="ABUSECH_AUTH_KEY is not set"
        elif [[ ! "$SYNC_ABUSECH_KEY" =~ ^[A-Za-z0-9._-]+$ || "$SYNC_ABUSECH_KEY" =~ ^\.+$ ]]; then
            # The key goes into a URL path segment and a quoted curl config string, where
            # '/', quotes, backslashes, spaces or a "." / ".." segment would change meaning.
            why="ABUSECH_AUTH_KEY has an unexpected format"
        elif [[ "$url" == *"$ABUSECH_KEY_PLACEHOLDER"* ]]; then
            printf 'url = "%s"\n' "${url//"$ABUSECH_KEY_PLACEHOLDER"/$SYNC_ABUSECH_KEY}" \
                | curl "${args[@]}" --config - 2> "$errf" || rc=$?
        else
            printf 'header = "Auth-Key: %s"\n' "$SYNC_ABUSECH_KEY" \
                | curl "${args[@]}" --config - "$url" 2> "$errf" || rc=$?
        fi
        xtrace_restore
        if [[ -n "$why" ]]; then
            feed_fail "$name" "$why"
            return 1
        fi
    elif [[ "$url" == *"$ABUSECH_KEY_PLACEHOLDER"* ]]; then
        feed_fail "$name" "URL needs the Auth-Key but the feed is not authenticated"
        return 1
    else
        curl "${args[@]}" --location --proto-redir '=https' "$url" 2> "$errf" || rc=$?
    fi
    show_curl_errors "$errf"
    if [[ $rc -ne 0 ]]; then
        rm -f "$dest"
        feed_fail "$name" "download failed (curl exit $rc)"
        return 1
    fi
    if ! download_complete "$name" "$dest" "$hdrf"; then
        rm -f "$dest" "$hdrf"
        return 1
    fi
    rm -f "$hdrf"
    return 0
}

# download_complete NAME FILE HEADERS: curl exit 0 is not enough for a body that ended
# early without a transport error. The size of FILE must equal the Content-Length of the
# final response when the server sent one (the last one in HEADERS, after redirects).
download_complete() {
    local name="$1" file="$2" hdrs="$3" want have
    [[ -f "$file" ]] || { feed_fail "$name" "download left no file"; return 1; }
    want=$(tr -d '\r' < "$hdrs" 2> /dev/null | awk 'tolower($1) == "content-length:" {v = $2} END {print v}')
    [[ "$want" =~ ^[0-9]+$ ]] || return 0
    have=$(wc -c < "$file" | tr -d ' ')
    if [[ "$have" -ne "$want" ]]; then
        feed_fail "$name" "incomplete download ($have of $want bytes)"
        return 1
    fi
    return 0
}

# show_curl_errors FILE: prints curl's stderr with the Auth-Key replaced by "***". Some
# curl errors (a malformed URL, for one) print the whole URL, which for the file exports
# holds the key.
show_curl_errors() {
    local file="$1" line
    [[ -s "$file" ]] || { rm -f "$file"; return 0; }
    xtrace_off
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ -n "${SYNC_ABUSECH_KEY:-}" ]]; then
            line="${line//"$SYNC_ABUSECH_KEY"/***}"
        fi
        printf '%s\n' "$line" >&2
    done < "$file"
    xtrace_restore
    rm -f "$file"
}

# unpack_if_zip NAME FILE: when FILE is a zip archive (the abuse.ch "full" exports are),
# replaces it with the concatenated content of its members. The output is capped at
# UNZIP_MAX_BYTES (default 512 MiB), so a hostile archive cannot fill the disk.
unpack_if_zip() {
    local name="$1" file="$2" max="${UNZIP_MAX_BYTES:-536870912}" size
    if [[ "$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')" != "504b0304" ]]; then
        return 0
    fi
    if ! command -v unzip > /dev/null 2>&1; then
        feed_fail "$name" "download is a zip archive and unzip is not installed"
        return 1
    fi
    # unzip ends with SIGPIPE when head stops at the cap, which fails the pipeline.
    if ! unzip -p "$file" 2> /dev/null | head -c $((max + 1)) > "$file.unzipped"; then
        rm -f "$file.unzipped"
        feed_fail "$name" "zip archive could not be extracted or is larger than $max bytes"
        return 1
    fi
    size=$(wc -c < "$file.unzipped" | tr -d ' ')
    if [[ "$size" -gt "$max" ]]; then
        rm -f "$file.unzipped"
        feed_fail "$name" "zip archive content is larger than $max bytes"
        return 1
    fi
    mv "$file.unzipped" "$file"
}

# reject_markup NAME FILE: empty files, NUL bytes, HTML and known error text are not
# feed content. Error pages are short and served instead of the data, so the text check
# looks at the first 4 KiB of non-comment lines only; a URL deep in a large list that
# happens to contain "auth-key" does not fail the whole feed.
reject_markup() {
    local name="$1" file="$2" size stripped
    if [[ ! -s "$file" ]]; then
        feed_fail "$name" "downloaded file is empty"
        return 1
    fi
    size=$(wc -c < "$file")
    stripped=$(tr -d '\000' < "$file" | wc -c)
    if [[ "$size" -ne "$stripped" ]]; then
        feed_fail "$name" "downloaded file contains NUL bytes"
        return 1
    fi
    if { grep -av '^#' "$file" || true; } | head -c 4096 | grep -aqiE '<html|<!doctype|<body|410 gone|auth-key'; then
        feed_fail "$name" "downloaded content looks like an error or HTML page"
        return 1
    fi
    return 0
}

# validate_lines NAME FILE REGEX MIN
# Every non-empty line must match REGEX and there must be at least MIN lines.
validate_lines() {
    local name="$1" file="$2" regex="$3" min="$4"
    local total bad
    total=$(grep -ac . "$file" || true)
    bad=$({ grep -av '^$' "$file" || true; } | grep -acvE "$regex" || true)
    if [[ "$bad" -ne 0 ]]; then
        feed_fail "$name" "$bad of $total lines do not match the expected format"
        return 1
    fi
    if [[ "$total" -lt "$min" ]]; then
        feed_fail "$name" "only $total entries, minimum is $min"
        return 1
    fi
    return 0
}

# data_file_ok FILE REGEX: true when FILE is absent, or has no NUL byte and every line
# that is neither empty nor a # comment matches REGEX (the format the feed publishes).
data_file_ok() {
    local file="$1" regex="$2" size stripped bad
    [[ -f "$file" ]] || return 0
    size=$(wc -c < "$file")
    stripped=$(tr -d '\000' < "$file" | wc -c)
    [[ "$size" -eq "$stripped" ]] || return 1
    bad=$({ grep -av '^#' "$file" || true; } | { grep -av '^$' || true; } | grep -acvE "$regex" || true)
    [[ "$bad" -eq 0 ]]
}

# purge_invalid FILE REGEX: removes a published file that fails data_file_ok, so that
# "previous data kept" can never keep an error page or other invalid content. sync.sh
# runs it on every published hash and IOC file before the feeds, whether the feed is
# enabled or not.
purge_invalid() {
    if ! data_file_ok "$1" "$2"; then
        warn "${1#"${SCRIPT_DIR:-}"/}: published file holds lines that are not valid feed data, removed"
        rm -f -- "$1"
    fi
}

# count_entries FILE: number of non-empty lines that are not comments (0 if FILE is absent).
count_entries() {
    if [[ ! -f "$1" ]]; then
        echo 0
        return 0
    fi
    { grep -av '^#' "$1" || true; } | grep -ac . || true
}

# shrink_ok NAME OLD NEW
# Refuses a new data set below SHRINK_MIN_PERCENT of the previous one, so a broken or
# hostile upstream cannot wipe a list with a small but well-formed file. A previous
# count of 0 (first run) always passes. SYNC_ALLOW_SHRINK=1 is the manual override.
shrink_ok() {
    local name="$1" old="$2" new="$3" pct="${SHRINK_MIN_PERCENT:-50}"
    if [[ "${SYNC_ALLOW_SHRINK:-}" == "1" ]]; then
        return 0
    fi
    if [[ "$old" -gt 0 && $((new * 100)) -lt $((old * pct)) ]]; then
        feed_fail "$name" "new data has $new entries, below ${pct}% of the previous $old (set SYNC_ALLOW_SHRINK=1 to accept)"
        return 1
    fi
    return 0
}

# install_hash_file OUT SOURCE NORMALIZED
# Publishes NORMALIZED as OUT with the comment header, via a temp file in the same
# directory and an atomic rename.
install_hash_file() {
    local out="$1" source="$2" norm="$3" count
    count=$(grep -ac . "$norm" || true)
    mkdir -p "$(dirname "$out")"
    {
        echo "# Source: $source"
        echo "# Updated: $TIMESTAMP"
        echo "# Count: $count"
        cat "$norm"
    } > "$out.new"
    mv "$out.new" "$out"
}

# publish_list OUT NORMALIZED: atomic replace of a plain list file.
publish_list() {
    local out="$1" norm="$2"
    mkdir -p "$(dirname "$out")"
    cp "$norm" "$out.new"
    mv "$out.new" "$out"
}

# hash_feed NAME URL AUTH EXTRACT OUT SOURCE REGEX MIN
# AUTH is "auth" or "-". EXTRACT is a function that reads the raw download on stdin
# and writes normalised "<hash> <name>" lines on stdout.
hash_feed() {
    local name="$1" url="$2" auth="$3" extract="$4" out="$5" source="$6" regex="$7" min="$8"
    local raw="$WORK/$name.raw" norm="$WORK/$name.norm"
    [[ "$auth" == "-" ]] && auth=""
    fetch_to "$name" "$url" "$raw" "$auth" || return 0
    unpack_if_zip "$name" "$raw" || return 0
    reject_markup "$name" "$raw" || return 0
    if ! "$extract" < "$raw" > "$norm"; then
        feed_fail "$name" "extraction failed"
        return 0
    fi
    validate_lines "$name" "$norm" "$regex" "$min" || return 0
    shrink_ok "$name" "$(count_entries "$out")" "$(grep -ac . "$norm" || true)" || return 0
    install_hash_file "$out" "$source" "$norm"
    ok "$name: $(grep -ac . "$norm") entries"
}

# Extractors: raw feed on stdin, normalised lines on stdout. They never fail on an
# empty match; the minimum count in validate_lines catches that.
#
# The abuse.ch CSV exports quote every field and separate fields with "," or ", ";
# header and trailer lines start with "#".

# MalwareBazaar recent.csv: first_seen_utc, sha256_hash, md5_hash, ... The SHA-256 is
# the second field. A data line that does not parse is passed on as it is, so
# validate_lines rejects the feed (a changed format fails closed).
extract_malwarebazaar() {
    tr -d '\r' | { grep -av '^#' || true; } | { grep -av '^$' || true; } \
        | sed -E 's/^"[^"]*", ?"([^"]*)", ?".*$/\1/' \
        | awk '{print $1 " MalwareBazaar.Recent"}'
}
# URLhaus /v1/payloads/recent/ (JSON): every "sha256_hash" value. Only whole quoted
# 64-hex strings match, not the hash inside the "urlhaus_download" URL.
extract_urlhaus() {
    { grep -aoE '"[a-fA-F0-9]{64}"' || true; } | tr -d '"' | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " URLhaus.Payload"}'
}
# ThreatFox full.csv (unzipped): first_seen_utc, ioc_id, ioc_value, ioc_type, ... Only
# rows of type md5_hash; the MD5 is the third field. IOC values are submitted by users,
# so they are lower-cased; a md5_hash row whose value is not an MD5 fails the feed.
extract_threatfox_md5() {
    tr -d '\r' | { grep -av '^#' || true; } | { grep -aE '", ?"md5_hash", ?"' || true; } \
        | sed -E 's/^"[^"]*", ?"[^"]*", ?"([^"]*)", ?"md5_hash", ?".*$/\1/' \
        | awk '{print $1}' | tr 'A-F' 'a-f' | sort -u | awk '{print $1 " ThreatFox.IOC"}'
}
# URLhaus recent.csv: id, dateadded, url, url_status, ... The URL is the third field.
# Rows whose URL field does not parse (a URL with an escaped quote) or holds whitespace
# are skipped; a changed format yields no entries and fails on the minimum count.
extract_urlhaus_urls() {
    tr -d '\r' | { grep -av '^#' || true; } \
        | { sed -nE 's/^"[^"]*", ?"[^"]*", ?"([^"]*)", ?".*$/\1/p' || true; } \
        | { grep -aE '^https?://[^[:space:]]+$' || true; }
}

# drop_reserved_ipv4: filter on stdin/stdout. Drops every well-formed IPv4 address or
# CIDR block that overlaps a reserved, private, loopback, link-local, documentation,
# multicast or future-use range (this includes 0.0.0.0/0 and bogon entries such as
# 224.0.0.0/3). Lines that are not well formed pass through unchanged, so
# validate_lines rejects them and the feed fails.
drop_reserved_ipv4() {
    awk '
    function parse(s,   n, p, o, i) {
        n = split(s, p, "/")
        if (n > 2) return 0
        if (n == 2) {
            if (p[2] !~ /^[0-9]+$/ || length(p[2]) > 2 || p[2] + 0 > 32) return 0
            plen = p[2] + 0
        } else {
            plen = 32
        }
        if (split(p[1], o, ".") != 4) return 0
        for (i = 1; i <= 4; i++)
            if (o[i] !~ /^[0-9]+$/ || length(o[i]) > 3 || o[i] + 0 > 255) return 0
        size = 2 ^ (32 - plen)
        lo = int((o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4]) / size) * size
        hi = lo + size - 1
        return 1
    }
    BEGIN {
        nr = split("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 " \
            "172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 " \
            "198.51.100.0/24 203.0.113.0/24 224.0.0.0/3", r, " ")
        for (i = 1; i <= nr; i++) { parse(r[i]); rlo[i] = lo; rhi[i] = hi }
    }
    {
        if (parse($0))
            for (i = 1; i <= nr; i++)
                if (lo <= rhi[i] && hi >= rlo[i]) { dropped++; next }
        print
    }
    END { if (dropped) printf "dropped %d reserved or private IPv4 entries\n", dropped > "/dev/stderr" }
    '
}

# IOC extractors. The IP extractors also drop reserved ranges.
extract_ipsum()   { tr -d '\r' | { grep -av '^#' || true; } | awk 'NF {print $1}' | drop_reserved_ipv4; }
extract_netset()  { tr -d '\r' | { grep -av '^#' || true; } | awk 'NF {print $1}' | drop_reserved_ipv4; }
extract_domains() { tr -d '\r' | { grep -avE '^#|^$|^Site' || true; } | awk 'NF {print $1}'; }

# ioc_source NAME URL AUTH EXTRACT REGEX MIN APPENDTO [MAXTIME]
# Downloads, validates and appends one source to the aggregate temp file. Returns 1
# when the source failed, so the caller can keep the previous aggregate.
ioc_source() {
    local name="$1" url="$2" auth="$3" extract="$4" regex="$5" min="$6" append="$7" maxtime="${8:-}"
    local raw="$WORK/$name.raw" norm="$WORK/$name.norm"
    [[ "$auth" == "-" ]] && auth=""
    fetch_to "$name" "$url" "$raw" "$auth" "$maxtime" || return 1
    unpack_if_zip "$name" "$raw" || return 1
    reject_markup "$name" "$raw" || return 1
    if ! "$extract" < "$raw" > "$norm"; then
        feed_fail "$name" "extraction failed"
        return 1
    fi
    validate_lines "$name" "$norm" "$regex" "$min" || return 1
    cat "$norm" >> "$append"
    return 0
}
