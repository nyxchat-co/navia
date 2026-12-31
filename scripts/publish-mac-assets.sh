#!/bin/bash

# Uploads a folder of scripts/build-mac-assets.sh to a draft GitHub release named mac-assets-<commit>,
# where the Release and Publish workflow takes it from. A draft creates no git tag and only people
# with write access to the repository see it.
#
# Usage: scripts/publish-mac-assets.sh <dir>      (needs gh, logged in with write access)
#
# GH_REPO overrides the repository.

set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <dir>" >&2; exit 2; }
DIR="$1"
REPO="${GH_REPO:-nyxchat-co/navia}"
COMMIT=$(cat "$DIR/COMMIT")
VERSION=$(ls "$DIR" | sed -n 's/^navia-natives-macos-arm64-\(.*\)\.zip$/\1/p')
"$(dirname "${BASH_SOURCE[0]}")/verify-mac-assets.sh" "$DIR" "$COMMIT" "$VERSION"

NOTES="macOS and iOS files of $COMMIT, version $VERSION. Release and Publish takes them and deletes this draft. Do not publish it."
if ! grep -qx macos-x64 "$DIR/TESTED"; then
    NOTES="$NOTES The macos-x64 natives were never run."
fi

TAG="mac-assets-$COMMIT"
EXISTING=$(gh api --paginate "repos/$REPO/releases?per_page=100" --jq ".[] | select(.tag_name == \"$TAG\") | .id")
if [ -n "$EXISTING" ]; then
    echo "ERROR: a release $TAG exists already. Delete it first: gh release delete $TAG --repo $REPO" >&2
    exit 1
fi
gh release create "$TAG" --repo "$REPO" --draft --target "$COMMIT" --title "$TAG" \
    --notes "$NOTES" \
    "$DIR"/*
