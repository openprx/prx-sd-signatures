#!/usr/bin/env bash
#
# Step logic for .github/workflows/sync.yml, kept in a script so that
# tests/sync-failure.sh exercises exactly what the workflow runs.
#
#   ci/sync-step.sh plan PART CATEGORY
#       Prints the sync.sh categories that PART covers for the requested CATEGORY,
#       or nothing when PART has nothing to do. PART is "third-party" (cloned YARA
#       repositories and ClamAV; runs without any secret) or "feeds" (abuse.ch hashes
#       and IOC lists; the only part that gets ABUSECH_AUTH_KEY). Exit 2 on an
#       unknown PART or CATEGORY.
#
#   ci/sync-step.sh run PART
#       Runs sync.sh for PART with the category in $SYNC_CATEGORY and appends
#       "rc=<exit status>" (or "rc=skip") to $GITHUB_OUTPUT. Always exits 0 so the
#       workflow reaches the decide step; the status is carried in the output.
#
#   ci/sync-step.sh decide RC...
#       Appends "commit=true|false" and "failed=true|false" to $GITHUB_OUTPUT.
#       commit is true only when every RC is 0, 3 (finished, some feeds failed with
#       their previous data kept) or skip; any other value, including an empty one,
#       means a step aborted and nothing is committed. failed is true when any RC is
#       not 0 or skip.
#
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXIT_FEEDS_FAILED=3

plan() {
    local part="$1" category="$2"
    case "$part:$category" in
        third-party:all)    echo "yara,clamav" ;;
        third-party:yara)   echo "yara" ;;
        third-party:clamav) echo "clamav" ;;
        third-party:hashes|third-party:ioc) ;;
        feeds:all)          echo "hashes,ioc" ;;
        feeds:hashes)       echo "hashes" ;;
        feeds:ioc)          echo "ioc" ;;
        feeds:yara|feeds:clamav) ;;
        *) echo "unknown part or category: $part $category" >&2; return 2 ;;
    esac
}

output() {
    echo "$1" >> "${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
}

run() {
    local part="$1" cats rc=0
    if ! cats="$(plan "$part" "${SYNC_CATEGORY:-all}")"; then
        output "rc=2"
        return 0
    fi
    if [[ -z "$cats" ]]; then
        echo "Nothing to sync in the $part step for category '${SYNC_CATEGORY:-all}'"
        output "rc=skip"
        return 0
    fi
    bash "$ROOT/sync.sh" --category "$cats" || rc=$?
    output "rc=$rc"
}

decide() {
    local commit=true failed=false rc
    if [[ $# -eq 0 ]]; then
        commit=false
        failed=true
    fi
    for rc in "$@"; do
        case "$rc" in
            0|skip) ;;
            "$EXIT_FEEDS_FAILED") failed=true ;;
            *) commit=false; failed=true ;;
        esac
    done
    output "commit=$commit"
    output "failed=$failed"
}

case "${1:-}" in
    plan)   [[ $# -eq 3 ]] || { echo "usage: $0 plan PART CATEGORY" >&2; exit 2; }; plan "$2" "$3" ;;
    run)    [[ $# -eq 2 ]] || { echo "usage: $0 run PART" >&2; exit 2; }; run "$2" ;;
    decide) shift; decide "$@" ;;
    *)      echo "usage: $0 plan|run|decide ..." >&2; exit 2 ;;
esac
