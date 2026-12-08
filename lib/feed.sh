#!/usr/bin/env bash
#
# Feed download and validation helpers for sync.sh (sourced, not executed).
#
# Contract used by every feed:
#   1. download into a private work directory with curl --fail (HTTP errors are errors);
#   2. reject markup and error pages;
#   3. normalise to the final line format;
#   4. validate every line against the format regex and require a minimum count;
#   5. only then replace the published file, atomically.
# Any failure records the feed in FAILED_FEEDS, logs the reason, and leaves the
# previous file untouched. sync.sh exits non-zero at the end when FAILED_FEEDS is
# not empty.
#
# Required from the caller: log/ok/warn/err functions, WORK (a private directory),
# DOWNLOAD_TIMEOUT, TIMESTAMP.

FAILED_FEEDS=()

# Hash line formats (hash, one space, malware name).
RE_SHA256_LINE='^[0-9a-f]{64} [A-Za-z0-9._-]+$'
RE_MD5_LINE='^[0-9a-f]{32} [A-Za-z0-9._-]+$'
RE_IPV4_LINE='^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$'
RE_DOMAIN_LINE='^([A-Za-z0-9_-]+\.)+[A-Za-z0-9-]+\.?$'
RE_URL_LINE='^https?://[^[:space:]]+$'

feed_fail() {
    err "$1: $2 (previous data kept)"
    FAILED_FEEDS+=("$1")
}

# fetch_to NAME URL DEST [auth]
# Downloads URL to DEST. Fails closed: any HTTP error status, transport error or
# timeout is a failure and leaves no DEST. With "auth" the abuse.ch Auth-Key from
# $ABUSECH_AUTH_KEY is sent. The key goes to curl on stdin as a config file, so it
# never appears in argv, the process list or the log, and redirects are not followed
# on authenticated requests so the header cannot reach another host.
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
        if [[ -z "${ABUSECH_AUTH_KEY:-}" ]]; then
            feed_fail "$name" "ABUSECH_AUTH_KEY is not set"
            return 1
        fi
        if [[ ! "$ABUSECH_AUTH_KEY" =~ ^[A-Za-z0-9._-]+$ ]]; then
            feed_fail "$name" "ABUSECH_AUTH_KEY has an unexpected format"
            return 1
        fi
        printf 'header = "Auth-Key: %s"\n' "$ABUSECH_AUTH_KEY" | curl "${args[@]}" --config - "$url" || rc=$?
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

# reject_markup NAME FILE: empty files, HTML and known error text are not feed content.
reject_markup() {
    local name="$1" file="$2"
    if [[ ! -s "$file" ]]; then
        feed_fail "$name" "downloaded file is empty"
        return 1
    fi
    if grep -qiE '<html|<!doctype|<body|410 gone|auth-key' "$file"; then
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
    total=$(grep -c . "$file" || true)
    bad=$(grep -v '^$' "$file" | grep -cvE "$regex" || true)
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

# install_hash_file OUT SOURCE NORMALIZED
# Publishes NORMALIZED as OUT with the comment header, via a temp file in the same
# directory and an atomic rename.
install_hash_file() {
    local out="$1" source="$2" norm="$3" count
    count=$(grep -c . "$norm" || true)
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
    install_hash_file "$out" "$source" "$norm"
    ok "$name: $(grep -c . "$norm") entries"
}

# Extractors: raw feed on stdin, normalised lines on stdout. They never fail on an
# empty match; the minimum count in validate_lines catches that.
extract_malwarebazaar() {
    tr -d '\r' | { grep -v '^#' || true; } | { grep -v '^$' || true; } \
        | awk '{print $1 " MalwareBazaar.Recent"}'
}
extract_urlhaus() {
    { grep -oE '"[a-fA-F0-9]{64}"' || true; } | tr -d '"' | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " URLhaus.Payload"}'
}
extract_feodo() {
    { grep -oE '[a-fA-F0-9]{64}' || true; } | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " Feodo.BankTrojan"}'
}
extract_threatfox_md5() {
    { grep -oE '"[a-fA-F0-9]{32}"' || true; } | tr -d '"' | tr 'A-F' 'a-f' | sort -u \
        | awk '{print $1 " ThreatFox.IOC"}'
}

# ip_feed_extract / domain / url extractors for the IOC lists.
extract_ipsum()   { { grep -v '^#' || true; } | awk 'NF {print $1}'; }
extract_netset()  { tr -d '\r' | { grep -v '^#' || true; } | awk 'NF {print $1}'; }
extract_domains() { tr -d '\r' | { grep -vE '^#|^$|^Site' || true; } | awk 'NF {print $1}'; }
extract_urls()    { tr -d '\r' | { grep -vE '^#|^$' || true; }; }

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
