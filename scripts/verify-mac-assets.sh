#!/bin/bash

# Checks a folder of the macOS and iOS release files (scripts/build-mac-assets.sh): exactly the
# expected files, COMMIT names the expected commit, and SHA256SUMS covers and matches all of them.
#
# Usage: scripts/verify-mac-assets.sh <dir> <commit> <version>

set -euo pipefail
export LC_ALL=C

[ $# -eq 3 ] || { echo "usage: $0 <dir> <commit> <version>" >&2; exit 2; }
DIR="$1" COMMIT="$2" VERSION="$3"

fail() {
    echo "ERROR: $DIR: $1" >&2
    exit 1
}

files() {
    printf '%s\n' COMMIT TESTED navia_core.swift navia_tor.swift
    local name
    for name in navia_coreFFI navia_torFFI NaviaPT; do
        printf '%s\n' "$name.xcframework.zip" "$name.xcframework.zip.checksum"
    done
    for name in navia-natives navia-call; do
        printf '%s\n' "$name-macos-arm64-$VERSION.zip" "$name-macos-arm64-$VERSION.zip.sha256" \
            "$name-macos-x64-$VERSION.zip" "$name-macos-x64-$VERSION.zip.sha256"
    done
}

cd "$DIR" || fail "no such folder"
DIFF=$(diff <({ files; echo SHA256SUMS; } | sort) <(find . -mindepth 1 -maxdepth 1 ! -name .build-mac-assets | sed 's|^\./||' | sort)) \
    || fail "not the expected files (< missing, > unexpected):"$'\n'"$DIFF"
[ "$(cat COMMIT)" = "$COMMIT" ] || fail "built from commit $(cat COMMIT), not $COMMIT"
[ "$(awk '{print $2}' SHA256SUMS | sort)" = "$(files | sort)" ] || fail "SHA256SUMS does not list exactly the files"
if command -v sha256sum >/dev/null; then SUM=sha256sum; else SUM="shasum -a 256"; fi
$SUM -c SHA256SUMS >&2 || fail "a file does not match SHA256SUMS"
echo "OK: the Mac assets of $COMMIT, version $VERSION"
