#!/bin/bash

# Tests that scripts/build-tor-for-android.sh puts the libraries and the Kotlin bindings under a
# relative --output DIR, the one the caller named, and not partly under rust-tor/ (the script
# changes into it to build and to generate the bindings).
#
# Builds navia-tor for arm64-v8a, so it needs what the script needs (cargo-ndk, the NDK) and is
# quick only when CARGO_TARGET_DIR holds an earlier build.
#
# Usage: scripts/test-build-tor-for-android-output.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAVIA_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; rm -rf "$NAVIA_ROOT/rust-tor/relative-output-test"' EXIT

cd "$WORK"
"$SCRIPT_DIR/build-tor-for-android.sh" --abi arm64-v8a --output relative-output-test >/dev/null

FAILED=0
expect_file() {
    if [ ! -f "$1" ]; then
        echo "FAIL: $1 is missing" >&2
        FAILED=1
    fi
}
expect_file "$WORK/relative-output-test/jniLibs/arm64-v8a/libnavia_tor.so"
expect_file "$WORK/relative-output-test/java/uniffi/navia_tor/navia_tor.kt"
if [ -e "$NAVIA_ROOT/rust-tor/relative-output-test" ]; then
    echo "FAIL: output was written under rust-tor/" >&2
    FAILED=1
fi

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi
echo "OK: a relative --output holds the libraries and the bindings"
