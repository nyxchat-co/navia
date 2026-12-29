#!/bin/bash

# Fails when the committed Swift bindings differ from those of this source. Run it after
# scripts/build-xcframework.sh and scripts/build-tor-xcframework.sh, which regenerate
# ios/Navia/Generated and ios/NaviaTor/Generated: stale bindings fail at the first FFI call with
# "UniFFI API checksum mismatch", and a doc-only edit on an export is enough to move its checksum.
#
# Usage: scripts/check-swift-bindings.sh

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

DIRS=(ios/Navia/Generated ios/NaviaTor/Generated)
if [ -n "$(git status --porcelain --untracked-files=all -- "${DIRS[@]}")" ]; then
    echo "ERROR: ios/Navia/Generated or ios/NaviaTor/Generated differs from the bindings generated from the Rust source. Commit them with the Rust change. The changes follow." >&2
    git status --short --untracked-files=all -- "${DIRS[@]}"
    git --no-pager diff --stat -- "${DIRS[@]}"
    git --no-pager diff -- "${DIRS[@]}" | head -n 200 || true
    exit 1
fi
echo "ios/Navia/Generated and ios/NaviaTor/Generated match the bindings generated from the Rust source"
