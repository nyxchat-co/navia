#!/bin/bash

# Fails when a library exports a SQLite symbol (sqlite3_*, or any other name starting with
# sqlite3). navia-core bundles SQLite through sqlx; an app that also links SQLCipher must not see
# a second definition of its functions, or its encrypted database can bind to the plain one (see
# scripts/hide-bundled-sqlite.sh).
#
# Usage: scripts/verify-no-sqlite-symbols.sh <library>...
#   *.a, *.o, *.dylib   nm -gU (global symbols, private externs included)
#   *.so                readelf --dyn-syms (the defined dynamic symbols)
#   *.dll               the PE export table
#
# Needs nm on macOS, readelf on Linux, python3 for a DLL. Members of an archive that nm cannot
# read (LLVM bitcode newer than Xcode's reader) are skipped by nm itself; none of them has SQLite.

set -euo pipefail

if [ $# -eq 0 ]; then
    echo "Usage: $0 <library>..." >&2
    exit 2
fi

PATTERN='^_?sqlite3'
PYTHON="$(command -v python3 || command -v python || true)"

native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

exported_names() {
    case "$1" in
        *.a|*.o|*.dylib)
            { nm -gU "$1" 2>/dev/null || true; } | awk 'NF >= 2 { print $NF }'
            ;;
        *.so)
            readelf -W --dyn-syms "$1" | awk '$7 != "UND" && NF >= 8 { sub(/@.*/, "", $8); print $8 }'
            ;;
        *.dll)
            "$PYTHON" -I - "$(native_path "$1")" <<'PY'
import struct, sys

data = open(sys.argv[1], "rb").read()
pe = struct.unpack_from("<I", data, 0x3C)[0]
sections = struct.unpack_from("<H", data, pe + 6)[0]
optional_size = struct.unpack_from("<H", data, pe + 20)[0]
optional = pe + 24
magic = struct.unpack_from("<H", data, optional)[0]
directories = optional + (112 if magic == 0x20B else 96)
export_rva, export_size = struct.unpack_from("<II", data, directories)
if export_size == 0:
    sys.exit(0)
table = optional + optional_size
spans = []
for i in range(sections):
    virtual_size, base, raw_size, raw = struct.unpack_from("<IIII", data, table + 40 * i + 8)
    spans.append((max(virtual_size, raw_size), base, raw))


def offset(rva):
    for size, base, raw in spans:
        if base <= rva < base + size:
            return raw + rva - base
    raise ValueError(f"RVA {rva:#x} is in no section")


start = offset(export_rva)
count, names_rva = struct.unpack_from("<I", data, start + 24)[0], struct.unpack_from("<I", data, start + 32)[0]
names = offset(names_rva)
for i in range(count):
    at = offset(struct.unpack_from("<I", data, names + 4 * i)[0])
    print(data[at:data.index(b"\0", at)].decode("ascii"))
PY
            ;;
        *)
            echo "ERROR: $1 is not a .a, .o, .dylib, .so or .dll" >&2
            return 2
            ;;
    esac
}

STATUS=0
for lib in "$@"; do
    if [ ! -f "$lib" ]; then
        echo "ERROR: $lib not found" >&2
        exit 2
    fi
    names="$(exported_names "$lib")"
    if [ -z "$names" ]; then
        echo "ERROR: $lib exports no symbols at all; the check cannot see anything" >&2
        STATUS=1
        continue
    fi
    found="$(grep -E "$PATTERN" <<< "$names" || true)"
    if [ -n "$found" ]; then
        echo "ERROR: $lib exports $(wc -l <<< "$found" | tr -d ' ') SQLite symbols, among them $(head -n 3 <<< "$found" | tr '\n' ' ')" >&2
        STATUS=1
    else
        echo "$lib: no SQLite symbols exported"
    fi
done
exit "$STATUS"
