#!/bin/bash

# Tests the copyleft scan of scripts/check-pt-licenses.sh on fixture modules: a clean one that must
# pass, and one for each wording of a copyleft notice that must fail, so a pattern that stops
# matching fails here and not silently on a dependency bump. Every fixture has a permissive
# LICENSE, like Lyrebird's BSD top-level licence over GPL file headers.
#
# Usage: scripts/test-check-pt-licenses.sh      (needs no Go and no module cache)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$SCRIPT_DIR/check-pt-licenses.sh"

WORK="$(mktemp -d)"
trap 'chmod -R u+rwx "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

MIT_LICENSE='Permission is hereby granted, free of charge, to any person obtaining a copy of this software.'
FAILED=0

# fixture <name> <content of a source file>
fixture() {
    mkdir -p "$WORK/$1"
    printf '%s\n' "$MIT_LICENSE" > "$WORK/$1/LICENSE"
    printf '%s\n' "$2" > "$WORK/$1/file.go"
}

# expect_fail <name> <message that must be reported>
expect_fail() {
    local out
    if out="$("$CHECK" --scan "$WORK/$1" 2>&1)"; then
        echo "FAIL: $1 passed the scan"
        FAILED=1
    elif ! grep -q -- "$2" <<< "$out"; then
        echo "FAIL: $1 failed with the wrong message: $out"
        FAILED=1
    else
        echo "ok: $1 fails"
    fi
}

fixture clean '// Package clean has a plan to train, and sends plain text. MIT licensed.'
if "$CHECK" --scan "$WORK/clean" > /dev/null; then
    echo "ok: clean passes"
else
    echo "FAIL: clean did not pass"
    FAILED=1
fi

# The CC0 text calls itself a "Public License"; a module may ship it.
mkdir -p "$WORK/cc0/LICENSES"
printf '%s\n' "$MIT_LICENSE" > "$WORK/cc0/LICENSE"
printf '%s\n' 'Creative Commons Legal Code. CC0 1.0 Universal. Creative Commons Public Licenses.' > "$WORK/cc0/LICENSES/CC0-1.0.txt"
if "$CHECK" --scan "$WORK/cc0" > /dev/null; then
    echo "ok: a CC0 text passes"
else
    echo "FAIL: a CC0 text did not pass"
    FAILED=1
fi

fixture gpl-title '// This program is free software under the GNU General Public License.'
fixture gpl-v3 '// Licensed under the GPLv3.'
fixture gpl-v2-later '// GPL v2 or later.'
fixture gnu-gpl-version '// GNU GPL, version 3.'
fixture agpl-field '// License: AGPL'
fixture lgpl-21 '// LGPLv2.1+'
fixture lgpl-dash '// SPDX: LGPL-2.1-only'
fixture gnu-link '// See https://www.gnu.org/licenses/ for the terms.'
fixture wrapped-lesser $'// This library is under the GNU Lesser\n// General Public License.'
fixture wrapped-gnu $'// Under the GNU\n// General Public License.'
fixture epl-title '// Eclipse Public License - v 2.0'
fixture epl-id '// EPL-2.0'
fixture cddl-title '// Common Development and Distribution License (CDDL)'
fixture mpl-title '// Mozilla Public License, v. 2.0'
fixture mpl-short '// This file is under the MPL, v. 2.0.'
fixture mpl-id '// SPDX-License-Identifier: MPL-2.0'
fixture eupl '// Licensed under the EUPL v1.2.'
fixture sspl '// Server Side Public License.'
fixture sharealike '// Creative Commons Attribution-ShareAlike 4.0.'
fixture commons-clause '// Commons Clause License Condition v1.0.'

for name in gpl-title gpl-v3 gpl-v2-later gnu-gpl-version agpl-field lgpl-21 lgpl-dash gnu-link \
    wrapped-lesser wrapped-gnu epl-title epl-id cddl-title mpl-title mpl-short mpl-id eupl sspl \
    sharealike commons-clause; do
    expect_fail "$name" "copyleft notice in file.go"
done

# A copyleft top-level licence fails on the licence, an unclassifiable one too.
mkdir -p "$WORK/gpl-top" "$WORK/odd-top" "$WORK/no-licence"
printf '%s\n' 'GNU GENERAL PUBLIC LICENSE Version 3' > "$WORK/gpl-top/LICENSE"
printf '%s\n' 'Do what you like.' > "$WORK/odd-top/LICENSE"
printf '%s\n' 'package x' > "$WORK/no-licence/x.go"
expect_fail gpl-top "not in the allow-list"
expect_fail odd-top "not in the allow-list"
expect_fail no-licence "no licence file"

# A file grep cannot read is an error, never a clean module.
fixture unreadable '// nothing here'
chmod 000 "$WORK/unreadable/file.go"
if [ -r "$WORK/unreadable/file.go" ]; then
    echo "skip: unreadable file (running with privileges that read it)"
else
    expect_fail unreadable "grep failed"
fi

if [ "$FAILED" -ne 0 ]; then
    echo "❌ check-pt-licenses.sh tests failed"
    exit 1
fi
echo "✅ check-pt-licenses.sh tests passed"
