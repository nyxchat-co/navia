#!/bin/bash

# Fails when the committed Swift bindings differ from those of this source: stale bindings fail at the
# first FFI call with "UniFFI API checksum mismatch", and a doc-only edit on an export is enough to move
# its checksum.
#
# Usage: scripts/check-swift-bindings.sh [--from-host]
#
# Without an argument, run it after scripts/build-xcframework.sh and scripts/build-tor-xcframework.sh,
# which regenerate ios/Navia/Generated and ios/NaviaTor/Generated. With --from-host it first builds
# navia-core and navia-tor for this machine and regenerates them from those libraries, which gives the
# same files without a Mac (PR Validation runs it on Linux).

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

case "${1:-}" in
    "") ;;
    --from-host)
        ROOT="$PWD"
        WORK="$(mktemp -d)"
        trap 'rm -rf "$WORK"' EXIT
        EXT=so
        [ "$(uname -s)" != Darwin ] || EXT=dylib
        # generate <crate dir> <target dir> <library name> <Generated dir>
        generate() {
            (
                cd "$1"
                cargo build --locked --lib
                # Library mode finds a crate through the workspace of the working directory, hence the cd.
                cargo run --locked --manifest-path "$ROOT/rust/navia-core/Cargo.toml" --features cli --bin uniffi-bindgen -- \
                    generate --library "$2/debug/lib$3.$EXT" --language swift --no-format --out-dir "$WORK/$3"
            )
            cp "$WORK/$3/$3.swift" "$WORK/$3/$3FFI.h" "$4/"
        }
        generate rust/navia-core "${CARGO_TARGET_DIR:-$ROOT/rust/target}" navia_core ios/Navia/Generated
        generate rust-tor "${CARGO_TARGET_DIR:-$ROOT/rust-tor/target}" navia_tor ios/NaviaTor/Generated
        ;;
    *) echo "usage: $0 [--from-host]" >&2; exit 2 ;;
esac

DIRS=(ios/Navia/Generated ios/NaviaTor/Generated)
if [ -n "$(git status --porcelain --untracked-files=all -- "${DIRS[@]}")" ]; then
    echo "ERROR: ios/Navia/Generated or ios/NaviaTor/Generated differs from the bindings generated from the Rust source. Commit them with the Rust change. The changes follow." >&2
    git status --short --untracked-files=all -- "${DIRS[@]}"
    git --no-pager diff --stat -- "${DIRS[@]}"
    git --no-pager diff -- "${DIRS[@]}" | head -n 200 || true
    exit 1
fi
echo "ios/Navia/Generated and ios/NaviaTor/Generated match the bindings generated from the Rust source"
