#!/bin/bash

# Generates the third-party notices that ship with navia:
#
#   THIRD_PARTY_NOTICES.md   the two tables (Rust crates, Go modules); the prose around them and
#                            the licence texts at the end are written by hand
#   go-pt/LICENSE-TEXTS.txt  the LICENSE, NOTICE and PATENTS files of every Go module of go-pt
#
# Rust: `cargo metadata --locked` for rust/navia-core and rust-tor, targets aarch64-linux-android,
# aarch64-apple-ios and the five desktop targets (macOS arm64 and x64, Windows x64, Linux x64 and
# arm64), and for rust-call (the desktop call library) on the five desktop targets, normal
# dependencies only (build-time and test-only crates are not shipped).
# Go: the module table of go-pt/LICENSES.md (scripts/check-pt-licenses.sh --write makes it) and the
# files of those modules from the Go module cache.
#
# Modes:
#   --write   regenerate the files
#   --check   fail when a committed file differs from what the sources give (CI), or when a licence
#             named in a table has no text in THIRD_PARTY_NOTICES.md
#
# Usage: scripts/gen-third-party-notices.sh --write|--check
#
# Needs cargo, go and python3, and the dependencies in their caches (cargo fetch --locked, go mod
# download in go-pt). rust-call also needs its patched crates: rust-call/scripts/vendor.sh --crates-only.

set -euo pipefail

case "${1:-}" in
    --write|--check) ;;
    --help|-h)
        sed -n '3,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "usage: $0 --write|--check" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I "$SCRIPT_DIR/notices/generate.py" "$1"
