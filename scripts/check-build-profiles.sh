#!/usr/bin/env bash
# Compile each distribution and validate its config acceptance boundary.
set -euo pipefail
cd "$(dirname "$0")/.."
check_profile() {
    local profile=$1 proxy=$2
    echo "profile $profile"
    "$proxy" capabilities --json
    "$proxy" check examples/cauce.yaml
    unsupported() {
        local output expected="${3:-requires the $2 build feature}"
        if output=$("$proxy" check "$1" 2>&1); then
            echo "unexpected acceptance: $1" >&2
            exit 1
        fi
        if [[ "$output" != *"$expected"* ]]; then
            echo "$output" >&2
            exit 1
        fi
        printf '%s: %s\n' "$1" "$output"
    }
    case "$profile" in
        web|edge|full)
            CAUCE_DOCUMENT_ROOT="$(pwd -P)/examples" "$proxy" check examples/content-and-cache.yaml ;;
        *) CAUCE_DOCUMENT_ROOT="$(pwd -P)/examples" unsupported examples/content-and-cache.yaml web ;;
    esac
    case "$profile" in
        network|full) "$proxy" check examples/stream.yaml ;;
        *) unsupported examples/stream.yaml stream ;;
    esac
    case "$profile" in
        edge|full) "$proxy" check examples/http3.yaml ;;
        *) unsupported examples/http3.yaml quic ;;
    esac
    case "$profile" in
        application|full)
            "$proxy" check examples/fastcgi.yaml
            "$proxy" check examples/wsgi.yaml ;;
        *) unsupported examples/fastcgi.yaml application ;;
    esac
    if [[ "$profile" == core ]]; then
        unsupported examples/disk-cache.yaml web "HTTP cache requires the web build feature"
    fi
    case "$profile" in
        full) : ;;
        *) unsupported examples/mail.yaml mail ;;
    esac
}

if [[ $# -eq 3 && "$1" == --check-only ]]; then
    case "$2" in
        core|web|network|edge|application|full) check_profile "$2" "$3" ;;
        *) echo "unknown Cauce profile: $2" >&2; exit 2 ;;
    esac
    exit
fi
if [[ $# -ne 0 ]]; then
    echo "usage: $0 [--check-only PROFILE BINARY]" >&2
    exit 2
fi

target_dir="${CARGO_TARGET_DIR:-target}"
for profile in core web network edge application full; do
    cargo build --locked --bin cauce --no-default-features --features "$profile"
    check_profile "$profile" "$target_dir/debug/cauce"
done
