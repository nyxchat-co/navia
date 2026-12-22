#!/bin/bash

# Checks a libnavia_tor.so built for Android. Any failed check exits non-zero, so a build or a CI
# job that runs it fails (scripts/verify-16kb-alignment.sh, which this complements, only reports).
#
#   1. The ELF is the ABI's machine type.
#   2. Every PT_LOAD segment has p_align >= 16384 and a virtual address and file offset that are
#      multiples of 16384 (Android 15+ on 16 KB page devices). `-z max-page-size=16384` alone gives
#      the alignment but not the offsets; rust-tor/build.rs adds `-z separate-loadable-segments`.
#   3. It is stripped: no .symtab and no .debug_* section.
#   4. It needs system libraries only (no libc++_shared.so or another library the AAR would have to
#      carry).
#   5. It exports the UniFFI contract and checksum symbols of navia_tor, so the Kotlin bindings can
#      call it through JNA, and nothing but UniFFI symbols (uniffi_navia_tor_*, ffi_navia_tor_*,
#      UNIFFI_META_*): SQLite, ring and the Rust standard library stay private to the library, so
#      they cannot collide with libnavia_core.so's copies.
#   6. Its size is within the budget of its ABI (arm64-v8a 11 MiB, x86_64 12 MiB; measured
#      9.4 and 10.5 MB). A larger library
#      means an Arti feature or a dependency crept in: find out why before raising the number.
#
# Usage: scripts/verify-tor-android-lib.sh <path-to-libnavia_tor.so> <arm64-v8a|x86_64>
#
# Needs ANDROID_NDK_HOME (llvm-readelf and llvm-nm come from the NDK). NAVIA_TOR_SIZE_BUDGET
# overrides the budget in bytes.

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <path-to-libnavia_tor.so> <arm64-v8a|x86_64>" >&2
    exit 2
fi
LIBRARY="$1"
ABI="$2"

case "$ABI" in
    arm64-v8a)
        MACHINE="AArch64"
        BUDGET=$((11 * 1024 * 1024))
        ;;
    x86_64)
        MACHINE="Advanced Micro Devices X86-64"
        BUDGET=$((12 * 1024 * 1024))
        ;;
    *)
        echo "ERROR: unknown ABI $ABI (arm64-v8a or x86_64)" >&2
        exit 2
        ;;
esac
BUDGET="${NAVIA_TOR_SIZE_BUDGET:-$BUDGET}"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    echo "ERROR: ANDROID_NDK_HOME not set" >&2
    exit 1
fi
if [[ "$OSTYPE" == "darwin"* ]]; then
    NDK_HOST="darwin-x86_64"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    NDK_HOST="linux-x86_64"
else
    echo "ERROR: unsupported OS: $OSTYPE" >&2
    exit 1
fi
NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$NDK_HOST/bin"
READELF="$NDK_BIN/llvm-readelf"
NM="$NDK_BIN/llvm-nm"
for tool in "$READELF" "$NM"; do
    if [ ! -x "$tool" ]; then
        echo "ERROR: $tool not found" >&2
        exit 1
    fi
done
if [ ! -f "$LIBRARY" ]; then
    echo "ERROR: $LIBRARY not found" >&2
    exit 1
fi

FAILURES=0
fail() {
    echo "  FAIL: $1" >&2
    FAILURES=$((FAILURES + 1))
}

echo "Checking $LIBRARY ($ABI)"

# 1. Machine type
if ! "$READELF" -hW "$LIBRARY" | grep -E "^ *Machine:" | grep -q "$MACHINE"; then
    fail "not an $MACHINE ELF"
fi

# 2. 16 KB alignment of every LOAD segment: Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg... Align
LOADS=0
while read -r offset vaddr align; do
    LOADS=$((LOADS + 1))
    if [ $((offset % 16384)) -ne 0 ]; then
        fail "LOAD segment file offset $offset is not a multiple of 16384"
    fi
    if [ $((vaddr % 16384)) -ne 0 ]; then
        fail "LOAD segment virtual address $vaddr is not a multiple of 16384"
    fi
    if [ $((align)) -lt 16384 ]; then
        fail "LOAD segment p_align $((align)) is below 16384"
    fi
done < <("$READELF" -lW "$LIBRARY" | awk '$1 == "LOAD" { print $2, $3, $NF }')
if [ "$LOADS" -eq 0 ]; then
    fail "no LOAD segment found"
fi

# 3. Stripped
SECTIONS="$("$READELF" -SW "$LIBRARY")"
if grep -qE "\.symtab|\.debug_" <<< "$SECTIONS"; then
    fail "not stripped (.symtab or .debug_* section present)"
fi

# 4. NEEDED libraries are all system libraries
NEEDED="$("$READELF" -dW "$LIBRARY" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
for lib in $NEEDED; do
    case "$lib" in
        libc.so|libm.so|libdl.so|liblog.so) ;;
        *) fail "needs $lib, which is not a system library of every device" ;;
    esac
done

# 5. UniFFI exports
EXPORTS="$("$NM" -D --defined-only "$LIBRARY")"
for symbol in ffi_navia_tor_uniffi_contract_version ffi_navia_tor_rustbuffer_alloc; do
    if ! grep -q " $symbol$" <<< "$EXPORTS"; then
        fail "does not export $symbol"
    fi
done
if ! grep -q " uniffi_navia_tor_checksum_" <<< "$EXPORTS"; then
    fail "exports no uniffi_navia_tor_checksum_* symbol"
fi
UNEXPECTED="$(awk '{ print $NF }' <<< "$EXPORTS" \
    | grep -vE '^(uniffi_navia_tor_|ffi_navia_tor_|UNIFFI_META_(NAMESPACE_)?NAVIA_TOR(_|$))' || true)"
[ -z "$UNEXPECTED" ] || fail "exports symbols that are not UniFFI's: $(tr '\n' ' ' <<< "$UNEXPECTED")"

# 6. Size budget
SIZE="$(wc -c < "$LIBRARY" | tr -d ' ')"
echo "  size $SIZE bytes (budget $BUDGET)"
if [ "$SIZE" -gt "$BUDGET" ]; then
    fail "$SIZE bytes is over the budget of $BUDGET"
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "❌ $LIBRARY failed $FAILURES check(s)" >&2
    exit 1
fi
echo "✅ $ABI: $MACHINE, $LOADS LOAD segments 16 KB aligned, stripped, system libraries only, UniFFI exports present, within budget"
