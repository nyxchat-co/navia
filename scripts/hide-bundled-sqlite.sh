#!/bin/bash

# Makes the SQLite that navia-core bundles private to libnavia_core.a, in place.
#
# sqlx's sqlite feature compiles SQLite 3 from source (libsqlite3-sys, "bundled") into the Rust
# static library, with every sqlite3_* function as a global symbol. An app that links the archive
# next to its own SQLite (SQLCipher under GRDB) then has two definitions of one name. Which one a
# caller gets depends on link order and on which archive member the linker loads first, so the
# app's encrypted database could bind to navia's plain SQLite and open unencrypted. Hidden
# visibility does not help here: the linker still resolves references between objects by name.
#
# The fix is to link the C code and the Rust objects that call it into one relocatable object
# (ld -r), which binds the calls between them, and then make the sqlite3_* names local in that
# object (nmedit -R), so nothing outside it can see them. Only these members change:
#
#   - the member that defines sqlite3_open_v2 (SQLite's amalgamation), and
#   - every member that refers to a symbol that member defines (the sqlx-sqlite objects).
#
# They are replaced by one member, navia_sqlite.o. Every other global symbol of the archive stays
# as it was: ld -r runs with -keep_private_externs, because rustc's hidden-visibility symbols
# (generic instances shared between codegen units) are referenced from other members and would
# otherwise become local too.
#
# Usage: scripts/hide-bundled-sqlite.sh <libnavia_core.a>
#
# Needs Xcode's command line tools (ld, nm, nmedit, ar, libtool, lipo) and a thin archive.

set -euo pipefail

if [ $# -ne 1 ] || [ ! -f "$1" ]; then
    echo "Usage: $0 <libnavia_core.a>" >&2
    exit 2
fi
LIB="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
ISLAND="navia_sqlite.o"

for tool in ld nm nmedit ar libtool lipo; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool not found" >&2
        exit 1
    fi
done

ARCH="$(lipo -archs "$LIB")"
case "$ARCH" in
    *" "*) echo "ERROR: $LIB is not a thin archive ($ARCH)" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/members"

ar t "$LIB" | grep -v '^__\.SYMDEF' > "$WORK/members.txt"
if [ "$(sort "$WORK/members.txt" | uniq -d | wc -l)" -ne 0 ]; then
    echo "ERROR: $LIB has members of the same name, which extraction would overwrite" >&2
    exit 1
fi
(cd "$WORK/members" && ar x "$LIB")

# nm -A prefixes each line with "<member>:". Members that are LLVM bitcode newer than Xcode's
# reader (compiler_builtins, for one) make nm fail; none of them touches SQLite, so they are
# skipped.
(cd "$WORK/members" && xargs nm -A -g < "$WORK/members.txt" 2>/dev/null || true) > "$WORK/symbols.txt"

SQLITE_MEMBER="$(awk '$(NF-1) == "T" && $NF == "_sqlite3_open_v2" { sub(/:$/, "", $1); print $1 }' "$WORK/symbols.txt")"
if [ -z "$SQLITE_MEMBER" ]; then
    echo "$LIB defines no sqlite3_open_v2; nothing to hide"
    exit 0
fi
if [ "$(wc -l <<< "$SQLITE_MEMBER" | tr -d ' ')" -ne 1 ]; then
    echo "ERROR: sqlite3_open_v2 is defined in more than one member of $LIB" >&2
    exit 1
fi

# The names to make local: all the globals the SQLite member defines.
nm -gU "$WORK/members/$SQLITE_MEMBER" | awk '{ print $NF }' | sort -u > "$WORK/hide.txt"

# The members that define or use them.
{
    echo "$SQLITE_MEMBER"
    awk -v list="$WORK/hide.txt" '
        BEGIN { while ((getline name < list) > 0) hide[name] = 1 }
        $(NF-1) == "U" && ($NF in hide) { sub(/:$/, "", $1); print $1 }
    ' "$WORK/symbols.txt"
} | sort -u > "$WORK/island.txt"

(cd "$WORK/members" && xargs ld -r -keep_private_externs -arch "$ARCH" -o "$WORK/$ISLAND" < "$WORK/island.txt")
nmedit -R "$WORK/hide.txt" "$WORK/$ISLAND" -o "$WORK/$ISLAND.hidden"
mv "$WORK/$ISLAND.hidden" "$WORK/$ISLAND"

if [ -n "$(nm -g "$WORK/$ISLAND" | awk '{ print $NF }' | grep -Fxf "$WORK/hide.txt" || true)" ]; then
    echo "ERROR: SQLite symbols are still global in $ISLAND" >&2
    exit 1
fi

DOUBLED="$(nm -m "$WORK/$ISLAND" | grep -v '(undefined)' | grep ' external ' | awk '{ print $NF }' | sort | uniq -d)"
if [ -n "$DOUBLED" ]; then
    echo "ERROR: $ISLAND defines $(wc -l <<< "$DOUBLED" | tr -d ' ') names more than once, which no app can link (see scripts/build-xcframework.sh)" >&2
    exit 1
fi

# Rebuild the archive: the other members in their order, then the island.
grep -vxFf "$WORK/island.txt" "$WORK/members.txt" > "$WORK/rest.txt"
cp "$WORK/$ISLAND" "$WORK/members/$ISLAND"
(cd "$WORK/members" && { cat "$WORK/rest.txt"; echo "$ISLAND"; } | xargs libtool -static -D -o "$WORK/rebuilt.a")
mv "$WORK/rebuilt.a" "$LIB"

echo "$LIB: $(wc -l < "$WORK/island.txt" | tr -d ' ') members linked into $ISLAND, $(wc -l < "$WORK/hide.txt" | tr -d ' ') SQLite symbols made local"
