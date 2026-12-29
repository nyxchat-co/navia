#!/bin/bash

# Downloads the macOS and iOS release files of one commit from its draft release (see
# scripts/publish-mac-assets.sh) into <dir> and checks them.
#
# Usage: scripts/fetch-mac-assets.sh <owner/repo> <commit> <version> <dir>
#
# Needs gh with a token that may write to the repository: GitHub shows drafts to no one else.
# Files whose macos-x64 natives were never run are refused unless ALLOW_UNTESTED_MAC_X64 is <commit>.

set -euo pipefail

[ $# -eq 4 ] || { echo "usage: $0 <owner/repo> <commit> <version> <dir>" >&2; exit 2; }
REPO="$1" COMMIT="$2" VERSION="$3" DIR="$4"
TAG="mac-assets-$COMMIT"

fail() {
    echo "::error title=No Mac assets for this release::$1 Build and upload them (scripts/build-mac-assets.sh, scripts/publish-mac-assets.sh) for commit $COMMIT, then re-run this run (gh run rerun ${GITHUB_RUN_ID:-<run id>} --failed). No tag was pushed and nothing was published."
    exit 1
}

RELEASES=$(gh api --paginate "repos/$REPO/releases?per_page=100" --jq ".[] | select(.tag_name == \"$TAG\")") \
    || fail "Could not list the releases."
[ "$(jq -s length <<< "$RELEASES")" = 1 ] || fail "Expected one release $TAG, found $(jq -s length <<< "$RELEASES")."
# Uploaded by a person: a workflow's token, the one a pull request's events can reach, is not one.
jq -e '.draft and .author.type == "User" and all(.assets[]; .uploader.type == "User")' <<< "$RELEASES" >/dev/null \
    || fail "$TAG is not a draft that a person uploaded."
gh release download "$TAG" --repo "$REPO" --dir "$DIR" || fail "Could not download $TAG."
"$(dirname "${BASH_SOURCE[0]}")/verify-mac-assets.sh" "$DIR" "$COMMIT" "$VERSION" \
    || fail "The files of $TAG failed the check above."
if ! grep -qx macos-x64 "$DIR/TESTED"; then
    [ "${ALLOW_UNTESTED_MAC_X64:-}" = "$COMMIT" ] \
        || fail "The macos-x64 natives of $TAG were never run; to release them so, set the variable ALLOW_UNTESTED_MAC_X64 of the release environment to $COMMIT."
    echo "::warning::the macos-x64 natives of this release were never run (ALLOW_UNTESTED_MAC_X64)"
fi
