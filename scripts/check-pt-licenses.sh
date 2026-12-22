#!/bin/bash

# Licence gate for go-pt/ (the Snowflake and webtunnel pluggable transport clients). Every Go module
# that provides a package to any build of go-pt (the host build with its tests, and the Android and
# iOS builds including gomobile's runtime packages) is scanned in the module cache:
#
#   - Its LICENSE, LICENCE, COPYING or UNLICENSE file must classify as one of MIT, BSD-2-Clause,
#     BSD-3-Clause, Apache-2.0, ISC/0BSD or CC0. A module without such a file, or one that does not
#     classify, fails.
#   - No file in the module may carry a GNU (L/A)GPL, MPL, EPL, CDDL, EUPL or SSPL notice, in any
#     of the usual wordings: the licence title, `GPLv3`, `GPL v2 or later`, `AGPL`, `LGPL-2.1`, a
#     gnu.org/licenses link, an SPDX identifier, ShareAlike or Commons Clause. A header wrapped
#     over two lines still matches, because every fragment of a title is a pattern of its own. This
#     is a per-file scan, because Lyrebird's GPL-3.0 sat in file headers under a BSD top-level
#     licence. A grep that cannot read a file fails the scan; it never counts as a clean module.
#     Files whose own text classifies as CC0 are exempt: that licence calls itself a "Public
#     License" and the pion modules ship it as LICENSES/CC0-1.0.txt.
#
# Nyx ships no GPL code: obfs4 (Lyrebird, IPtProxy) is out, see go-pt/README.md.
#
# Modes:
#   (default)  print the table; exit 1 on a violation
#   --write    regenerate go-pt/LICENSES.md
#   --check    fail when go-pt/LICENSES.md differs from what the scan finds (CI)
#   --all      scan the whole module graph (`go list -m all`) instead of the modules the builds
#              use, and print only (needs every module of the graph in the module cache)
#   --scan DIR scan one module directory, print its row and exit 1 on a violation; needs no Go
#              (scripts/test-check-pt-licenses.sh uses it on fixtures)
#
# Usage: scripts/check-pt-licenses.sh [--write|--check|--all|--scan DIR]
#
# Needs Go and the modules in the module cache (go mod download). Honours GOFLAGS and GOPROXY.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_DIR="$(cd "$SCRIPT_DIR/../go-pt" && pwd)"
LICENSES_FILE="$GO_DIR/LICENSES.md"

MODE="print"
case "${1:-}" in
    "") ;;
    --write) MODE="write" ;;
    --check) MODE="check" ;;
    --all) MODE="all" ;;
    --scan)
        MODE="scan"
        SCAN_DIR="${2:-}"
        [ -d "$SCAN_DIR" ] || { echo "ERROR: --scan needs a directory" >&2; exit 2; }
        ;;
    --help|-h)
        sed -n '3,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "ERROR: unknown argument $1" >&2
        exit 2
        ;;
esac
if [ "$MODE" = "scan" ]; then
    if [ $# -ne 2 ]; then
        echo "ERROR: --scan takes exactly one directory" >&2
        exit 2
    fi
elif [ $# -gt 1 ]; then
    echo "ERROR: at most one argument" >&2
    exit 2
fi

COPYLEFT='gnu[ -]*(lesser|library|affero|general|gpl|lgpl|agpl)|lesser general|library general|general public licen|public licen[cs]e|gnu\.org/licenses|affero|\b(a|l)?gpl[ -]*(v|version)? ?[0-9]|\b(a|l)?gpl\b|\bmpl([ ,-]|version)*[0-9v]|mozilla public|eclipse public|\bepl[ -]*(v|version)? ?[0-9]|\bcddl\b|common development and distribution|\beupl\b|european union public|\bsspl\b|server side public|share-?alike|commons clause|spdx-license-identifier:.*(gpl|mpl|epl|cddl|eupl|sspl)'

# classify <file>: the SPDX-style class of a licence text, or "unclassified".
classify() {
    local text
    text="$(tr -s '[:space:]' ' ' < "$1" | tr '[:upper:]' '[:lower:]')"
    case "$text" in
        *"gnu general public"*|*"gnu lesser general public"*|*"gnu affero"*|*"mozilla public license"*)
            echo "copyleft" ;;
        *"apache license"*"version 2.0"*)
            echo "Apache-2.0" ;;
        *"permission is hereby granted, free of charge"*)
            echo "MIT" ;;
        *"redistribution and use in source and binary forms"*)
            case "$text" in
                *"advertising materials"*) echo "unclassified" ;;
                *"neither the name"*|*"endorse or promote"*) echo "BSD-3-Clause" ;;
                *) echo "BSD-2-Clause" ;;
            esac ;;
        *"permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"*)
            echo "ISC/0BSD" ;;
        *"cc0 1.0 universal"*|*"creative commons zero"*)
            echo "CC0-1.0" ;;
        *)
            echo "unclassified" ;;
    esac
}

FAILURES=0
fail() {
    echo "FAIL: $1" >&2
    FAILURES=$((FAILURES + 1))
}

# copyleft_hits <dir>: sets HITS to the files under dir that carry a copyleft notice, one per line.
# grep exits 1 for no match; any other failure (exit 2: unreadable file, bad option) stops the
# script, so an error never reads as a clean module.
copyleft_hits() {
    local out rc=0 file
    HITS=""
    out="$(grep -rIlE -i -e "$COPYLEFT" "$1")" || rc=$?
    if [ "$rc" -gt 1 ]; then
        echo "ERROR: grep failed in $1 (exit $rc)" >&2
        exit 1
    fi
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        [ "$(classify "$file")" = "CC0-1.0" ] && continue
        HITS="${HITS}${file#"$1"/}"$'\n'
    done <<< "$out"
}

# check_module <path> <version> <dir>: appends the module's row to $WORK_DIR/table.txt and counts a
# failure for a licence outside the allow-list or a copyleft notice in any file.
check_module() {
    local path="$1" version="$2" dir="$3" class="unclassified" found="" this file linked=""
    if [ -z "$dir" ] || [ ! -d "$dir" ]; then
        fail "$path $version is not in the module cache (go mod download)"
        return
    fi
    for file in "$dir"/*; do
        case "$(basename "$file")" in
            LICENSE*|LICENCE*|COPYING*|UNLICENSE*|license*|licence*|copying*) ;;
            *) continue ;;
        esac
        [ -f "$file" ] || continue
        found="yes"
        this="$(classify "$file")"
        if [ "$this" = "copyleft" ]; then
            class="copyleft"
            break
        fi
        # A file that classifies wins over one that does not (a NOTICE-like second file).
        if [ "$class" = "unclassified" ]; then
            class="$this"
        fi
    done
    [ -n "$found" ] || class="no licence file"
    case "$class" in
        MIT|BSD-2-Clause|BSD-3-Clause|Apache-2.0|ISC/0BSD|CC0-1.0) ;;
        *) fail "$path $version: licence is '$class', not in the allow-list" ;;
    esac
    # Per file, not only the top-level licence.
    copyleft_hits "$dir"
    if [ -n "$HITS" ]; then
        fail "$path $version: copyleft notice in $(echo "$HITS" | tr '\n' ' ')"
    fi
    if [ -f "$WORK_DIR/android.txt" ]; then
        grep -q "^$path " "$WORK_DIR/android.txt" && linked="android"
        if grep -q "^$path " "$WORK_DIR/ios.txt"; then
            linked="${linked:+$linked, }ios"
        fi
        if grep -q "^$path " "$WORK_DIR/desktop.txt"; then
            linked="${linked:+$linked, }desktop"
        fi
    fi
    echo "$path|$version|$class|${linked:--}" >> "$WORK_DIR/table.txt"
}

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
: > "$WORK_DIR/table.txt"

if [ "$MODE" = "scan" ]; then
    check_module "$(basename "$SCAN_DIR")" "-" "$SCAN_DIR"
    if [ "$FAILURES" -ne 0 ]; then
        exit 1
    fi
    cat "$WORK_DIR/table.txt"
    exit 0
fi

if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: go not found" >&2
    exit 1
fi

cd "$GO_DIR"

MODULE_FORMAT='{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}'

# The packages gomobile's generated code links besides go-pt itself.
ANDROID_RUNTIME="golang.org/x/mobile/bind/seq golang.org/x/mobile/bind/java"
IOS_RUNTIME="golang.org/x/mobile/bind/seq golang.org/x/mobile/bind/objc"

# path version dir, sorted and unique
modules_of() {
    # shellcheck disable=SC2086
    env "$@" go list -deps -f "$MODULE_FORMAT" . $EXTRA | grep -v '^$' | sort -u
}
EXTRA="$ANDROID_RUNTIME" modules_of GOOS=android GOARCH=arm64 CGO_ENABLED=1 > "$WORK_DIR/android.txt"
EXTRA="$IOS_RUNTIME" modules_of GOOS=ios GOARCH=arm64 CGO_ENABLED=1 > "$WORK_DIR/ios.txt"
# nyx-pt, the desktop child process, for each of the five desktop targets (no cgo).
: > "$WORK_DIR/desktop.txt"
for target in windows/amd64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
    env GOOS="${target%/*}" GOARCH="${target#*/}" CGO_ENABLED=0 \
        go list -deps -f "$MODULE_FORMAT" ./cmd/nyx-pt | grep -v '^$' >> "$WORK_DIR/desktop.txt"
done
sort -u -o "$WORK_DIR/desktop.txt" "$WORK_DIR/desktop.txt"
if [ "$MODE" = "all" ]; then
    go list -m -f '{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}' all | grep -v '^$' | sort -u > "$WORK_DIR/modules.txt"
else
    # The host build with its tests, the two mobile targets and the desktop binary.
    go list -deps -test -f "$MODULE_FORMAT" ./... | grep -v '^$' | sort -u > "$WORK_DIR/host.txt"
    cat "$WORK_DIR/host.txt" "$WORK_DIR/android.txt" "$WORK_DIR/ios.txt" "$WORK_DIR/desktop.txt" | sort -u > "$WORK_DIR/modules.txt"
fi

while read -r path version dir; do
    check_module "$path" "$version" "$dir"
done < "$WORK_DIR/modules.txt"

TOTAL="$(wc -l < "$WORK_DIR/table.txt" | tr -d ' ')"

version_of() {
    awk -F'|' -v m="$1" '$1 == m { print $2 }' "$WORK_DIR/table.txt"
}
SNOWFLAKE_VERSION="$(version_of gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2)"
WEBTUNNEL_VERSION="$(version_of gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel)"

render() {
    cat <<HEADER
# Licences of go-pt

Generated by \`scripts/check-pt-licenses.sh --write\`; CI runs \`--check\`. Do not edit by hand.

go-pt builds the Snowflake and webtunnel pluggable transport clients into an Android AAR, an iOS
XCFramework and the desktop child process nyx-pt. Nyx ships no GPL code: no Lyrebird, no IPtProxy,
no obfs4, no meek.

- **Snowflake** ${SNOWFLAKE_VERSION}, BSD-3-Clause. \`snowflake.go\` ports the accept loop and the argument
  handling of its \`client/snowflake.go\` and carries its licence text in the file header.
- **webtunnel** ${WEBTUNNEL_VERSION}, MIT. \`webtunnel.go\` ports \`main/client/main.go\` and
  \`main/client/transport.go\` (a \`package main\`, so it cannot be imported) and carries its licence
  text in the file header.
- Everything else is a dependency of those two, or gomobile's runtime, listed below.

The scan covers the ${TOTAL} modules that provide a package to a build of go-pt (host with tests,
Android arm64 and iOS arm64 with gomobile's runtime packages, and nyx-pt for macOS, Windows and Linux). "Linked" names the targets whose
binary contains at least one package of the module. Every module's licence file classifies as MIT,
BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC/0BSD or CC0-1.0, and no file in any module carries a
GPL, LGPL, AGPL, MPL, EPL, CDDL, EUPL or SSPL notice. An app that ships the binary must reproduce the notices of
these modules in its open-source licences screen; the Apache-2.0 modules' NOTICE files belong there
too.

| Module | Version | Licence | Linked |
|---|---|---|---|
HEADER
    awk -F'|' '{ printf "| %s | %s | %s | %s |\n", $1, $2, $3, $4 }' "$WORK_DIR/table.txt"
}

if [ "$FAILURES" -ne 0 ]; then
    echo "❌ $FAILURES licence problem(s)" >&2
    exit 1
fi

render > "$WORK_DIR/LICENSES.md"
case "$MODE" in
    write)
        cp "$WORK_DIR/LICENSES.md" "$LICENSES_FILE"
        echo "✅ $TOTAL modules, wrote $LICENSES_FILE"
        ;;
    check)
        if ! diff -u "$LICENSES_FILE" "$WORK_DIR/LICENSES.md" >&2; then
            echo "❌ go-pt/LICENSES.md is stale: run scripts/check-pt-licenses.sh --write" >&2
            exit 1
        fi
        echo "✅ $TOTAL modules, all licences allowed, LICENSES.md is current"
        ;;
    all)
        sort "$WORK_DIR/table.txt" | awk -F'|' '{ print $3 }' | sort | uniq -c
        echo "✅ $TOTAL modules of the whole graph, all licences allowed, no copyleft notice"
        ;;
    *)
        cat "$WORK_DIR/LICENSES.md"
        echo "✅ $TOTAL modules, all licences allowed, no copyleft notice"
        ;;
esac
