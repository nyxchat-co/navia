#!/bin/bash

# Checks a navia-natives-<platform>-<version>.zip, or a navia-call-<platform>-<version>.zip (libnavia_call
# alone, named by the zip's file name), before it ships:
#
#   - every library and nyx-pt is built for the platform's CPU (ELF machine, Mach-O cputype, PE
#     machine; `lipo -archs` too where it exists)
#   - Linux libraries need glibc 2.35 or older (the Ubuntu 22.04 floor), read from the versioned
#     symbols in the dynamic symbol table
#   - Linux libraries do not link libssl or libcrypto dynamically (OpenSSL is built in)
#   - no library exports a sqlite3_* symbol (scripts/verify-no-sqlite-symbols.sh)
#   - SHA256SUMS lists every file of the zip, and the hashes match
#
# Usage: scripts/verify-desktop-natives.sh <platform> <zip>
#   platform: macos-arm64 | macos-x64 | windows-x64 | linux-x64 | linux-arm64
#
# Needs python3; on Linux also readelf (binutils), which reads any architecture.

set -euo pipefail

PLATFORM="${1:-}"
ZIP="${2:-}"
[ -n "$PLATFORM" ] && [ -f "$ZIP" ] || { echo "usage: $0 <platform> <zip>" >&2; exit 2; }
GLIBC_FLOOR="2.35"

PYTHON="$(command -v python3 || command -v python)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

fail() {
    echo "ERROR: $PLATFORM: $1" >&2
    exit 1
}

"$PYTHON" -I -m zipfile -e "$(native_path "$ZIP")" "$(native_path "$WORK")"

case "$PLATFORM" in
    macos-arm64|linux-arm64) WANT="arm64" ;;
    macos-x64|windows-x64|linux-x64) WANT="x64" ;;
    *) fail "unknown platform" ;;
esac

case "$PLATFORM" in
    linux-*) LIBS="libnavia_core.so libnavia_tor.so"; EXE="nyx-pt" ;;
    macos-*) LIBS="libnavia_core.dylib libnavia_tor.dylib"; EXE="nyx-pt" ;;
    windows-*) LIBS="navia_core.dll navia_tor.dll"; EXE="nyx-pt.exe" ;;
esac
case "$(basename "$ZIP")" in
    navia-call-*) LIBS="${LIBS%% *}"; LIBS="${LIBS/navia_core/navia_call}"; EXE="" ;;
esac

# The CPU a binary was built for, as arm64 or x64, read from its header.
arch_of() {
    "$PYTHON" -I - "$(native_path "$1")" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read(4096)
if data[:4] == b"\x7fELF":
    machine = struct.unpack_from("<H", data, 18)[0]
    print({0x3E: "x64", 0xB7: "arm64"}.get(machine, "other"))
elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
    cpu = struct.unpack_from("<I", data, 4)[0]
    print({0x01000007: "x64", 0x0100000C: "arm64"}.get(cpu, "other"))
elif data[:2] == b"MZ":
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    print({0x8664: "x64", 0xAA64: "arm64"}.get(machine, "other"))
else:
    print("unknown")
PY
}

for file in $LIBS ${EXE:-}; do
    [ -f "$WORK/$file" ] || fail "$file is not in the zip"
    got="$(arch_of "$WORK/$file")"
    [ "$got" = "$WANT" ] || fail "$file is built for $got, not $WANT"
    if [ "${PLATFORM%%-*}" = "macos" ] && command -v lipo >/dev/null 2>&1; then
        archs="$(lipo -archs "$WORK/$file")"
        [ "$archs" = "$([ "$WANT" = arm64 ] && echo arm64 || echo x86_64)" ] || fail "$file: lipo -archs says '$archs'"
    fi
done

# nm reads a Mach-O library on macOS only. The release job runs on Linux and takes the macOS zips as
# the Desktop Natives job on a macOS runner checked them.
if [ "${PLATFORM%%-*}" != "macos" ] || [ "$(uname -s)" = "Darwin" ]; then
    for file in $LIBS; do
        "$(dirname "${BASH_SOURCE[0]}")/verify-no-sqlite-symbols.sh" "$WORK/$file" || fail "$file exports SQLite symbols"
    done
fi

if [ "${PLATFORM%%-*}" = "linux" ]; then
    command -v readelf >/dev/null 2>&1 || fail "readelf not found"
    for file in $LIBS; do
        newest="$(readelf -W --dyn-syms "$WORK/$file" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)"
        if [ -n "$newest" ] && [ "$(printf '%s\n%s\n' "$newest" "$GLIBC_FLOOR" | sort -V | tail -1)" != "$GLIBC_FLOOR" ]; then
            fail "$file needs glibc $newest, above the floor $GLIBC_FLOOR"
        fi
        if readelf -d "$WORK/$file" | grep -E 'NEEDED.*lib(ssl|crypto)'; then
            fail "$file links OpenSSL dynamically"
        fi
        case "$(basename "$ZIP")" in
            navia-call-*)
                for need in glib-2.0 gobject-2.0 gio-2.0; do
                    readelf -d "$WORK/$file" | grep -q "NEEDED.*lib$need" || fail "$file does not depend on lib$need"
                done
                ;;
        esac
        echo "$PLATFORM $file: ${WANT}, glibc ${newest:-none} (floor $GLIBC_FLOOR)"
    done
fi

# The checksums inside the zip cover every other file, and match.
"$PYTHON" -I - "$(native_path "$WORK")" <<'PY' || fail "SHA256SUMS does not match the files of the zip"
import hashlib, os, sys
root = sys.argv[1]
listed = {}
for line in open(os.path.join(root, "SHA256SUMS"), encoding="utf-8"):
    digest, name = line.rstrip("\n").split("  ", 1)
    listed[name] = digest
files = {n for n in os.listdir(root) if n != "SHA256SUMS"}
if set(listed) != files:
    sys.exit(1)
for name, digest in listed.items():
    if hashlib.sha256(open(os.path.join(root, name), "rb").read()).hexdigest() != digest:
        sys.exit(1)
PY

echo "OK: $PLATFORM natives verified"
