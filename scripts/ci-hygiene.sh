#!/bin/bash

# Repository hygiene checks for pull requests:
#
#   paths     no tracked file that belongs to local tooling or holds credentials (see DENIED below)
#   messages  no commit message in BASE..HEAD carries a tool trailer or footer
#
# Usage: scripts/ci-hygiene.sh paths
#        scripts/ci-hygiene.sh messages <base-ref> [head-ref]
#
# Prints file names or commit ids only, never matched text.

set -euo pipefail

DENIED='(^|/)(\.claude|\.cursor|\.codebase-memory|\.idea|\.session-artifact[s]|lessons|xcuserdata)(/|$)|(^|/)(CLAUDE\.md|HANDOF[F][^/]*|\.env|local\.properties|keystore\.properties|signing\.properties|google-services\.json|GoogleService-Info\.plist|processing-register\.md|\.DS_Store)$|\.(jks|keystore|p8|p12|mobileprovision)$'

paths() {
    local hits
    hits="$(git ls-files | grep -E "$DENIED" || true)"
    if [ -n "$hits" ]; then
        echo "FAIL: tracked files that must not be in the repository:" >&2
        echo "$hits" >&2
        return 1
    fi
    echo "OK: no denied paths"
}

messages() {
    local base="$1" head="${2:-HEAD}" bad="" sha
    for sha in $(git rev-list "$base..$head"); do
        if git log -1 --format=%B "$sha" | grep -qiE 'co-authored-b[y]:|claude-sessio[n]|generated wit[h]|anthropi[c]'; then
            bad="$bad$sha"$'\n'
        fi
    done
    if [ -n "$bad" ]; then
        echo "FAIL: commit messages with a tool trailer or footer:" >&2
        echo "$bad" >&2
        return 1
    fi
    echo "OK: commit messages are clean"
}

case "${1:-}" in
    paths) paths ;;
    messages) [ -n "${2:-}" ] || { echo "usage: $0 messages <base-ref> [head-ref]" >&2; exit 2; }; messages "$2" "${3:-HEAD}" ;;
    *) echo "usage: $0 paths | messages <base-ref> [head-ref]" >&2; exit 2 ;;
esac
