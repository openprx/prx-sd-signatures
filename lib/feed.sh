#!/usr/bin/env bash
#
# Feed download and validation helpers for sync.sh (sourced, not executed).
#
# Contract used by every feed:
#   1. download into a private work directory with curl --fail (HTTP errors are errors);
#   2. reject empty files, NUL bytes, markup and error pages;
#   3. normalise to the final line format;
#   4. validate every line against the format regex and require a minimum count;
#   5. refuse a result much smaller than the published file (SHRINK_MIN_PERCENT);
#   6. only then replace the published file, atomically.
# Any failure records the feed in FAILED_FEEDS, logs the reason, and leaves the
# previous file untouched. sync.sh exits with EXIT_FEEDS_FAILED at the end when
# FAILED_FEEDS is not empty.
#
# Required from the caller: log/ok/warn/err functions, WORK (a private directory),
# DOWNLOAD_TIMEOUT, TIMESTAMP, SYNC_ABUSECH_KEY (unexported copy of the Auth-Key),
# and LC_ALL=C so that patterns do not depend on the locale.

FAILED_FEEDS=()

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

# fetch_to NAME URL DEST [auth]
# Downloads URL to DEST. Fails closed: any HTTP error status, transport error or
# timeout is a failure and leaves no DEST. With "auth" the abuse.ch Auth-Key from
# $SYNC_ABUSECH_KEY is sent. The key goes to curl on stdin as a config file, so it
# never appears in argv, the environment of child processes, the process list or the
# log, and redirects are not followed on authenticated requests so the header cannot
# reach another host.
fetch_to() {
    local name="$1" url="$2" dest="$3" auth="${4:-}"
    local proto='=https'
    # Test hook: plain HTTP is allowed only to the loopback address, and only when asked for.
    if [[ "${SYNC_ALLOW_LOOPBACK_HTTP:-}" == "1" && "$url" == http://127.0.0.1:* ]]; then
        proto='=http,https'
    fi
    local -a args=(--fail --show-error --silent --proto "$proto" --retry 3 --retry-delay 5
        --max-time "${DOWNLOAD_TIMEOUT:-120}" --output "$dest")
    local rc=0
    rm -f "$dest"
    if [[ "$auth" == "auth" ]]; then
        if [[ -z "${SYNC_ABUSECH_KEY:-}" ]]; then
            feed_fail "$name" "ABUSECH_AUTH_KEY is not set"
            return 1
        fi
        if [[ ! "$SYNC_ABUSECH_KEY" =~ ^[A-Za-z0-9._-]+$ ]]; then
            feed_fail "$name" "ABUSECH_AUTH_KEY has an unexpected format"
            return 1
        fi
        printf 'header = "Auth-Key: %s"\n' "$SYNC_ABUSECH_KEY" | curl "${args[@]}" --config - "$url" || rc=$?
    else
        curl "${args[@]}" --location --proto-redir '=https' "$url" || rc=$?
    fi
    if [[ $rc -ne 0 ]]; then
        rm -f "$dest"
        feed_fail "$name" "download failed (curl exit $rc)"
        return 1
    fi
    return 0
}

# reject_markup NAME FILE: empty files, NUL bytes, HTML and known error text are not
# feed content.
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
    if grep -aqiE '<html|<!doctype|<body|410 gone|auth-key' "$file"; then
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
extract_malwarebazaar() {
    tr -d '\r' | { grep -av '^#' || true; } | { grep -av '^$' || true; } \
        | awk '{print $1 " MalwareBazaar.Recent"}'
}
extract_urlhaus() {
    { grep -aoE '"[a-fA-F0-9]{64}"' || true; } | tr -d '"' | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " URLhaus.Payload"}'
}
extract_feodo() {
    { grep -aoE '[a-fA-F0-9]{64}' || true; } | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " Feodo.BankTrojan"}'
}
extract_threatfox_md5() {
    { grep -aoE '"[a-fA-F0-9]{32}"' || true; } | tr -d '"' | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " ThreatFox.IOC"}'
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
extract_urls()    { tr -d '\r' | { grep -avE '^#|^$' || true; }; }

# ioc_source NAME URL AUTH EXTRACT REGEX MIN APPENDTO
# Downloads, validates and appends one source to the aggregate temp file. Returns 1
# when the source failed, so the caller can keep the previous aggregate.
ioc_source() {
    local name="$1" url="$2" auth="$3" extract="$4" regex="$5" min="$6" append="$7"
    local raw="$WORK/$name.raw" norm="$WORK/$name.norm"
    [[ "$auth" == "-" ]] && auth=""
    fetch_to "$name" "$url" "$raw" "$auth" || return 1
    reject_markup "$name" "$raw" || return 1
    if ! "$extract" < "$raw" > "$norm"; then
        feed_fail "$name" "extraction failed"
        return 1
    fi
    validate_lines "$name" "$norm" "$regex" "$min" || return 1
    cat "$norm" >> "$append"
    return 0
}
