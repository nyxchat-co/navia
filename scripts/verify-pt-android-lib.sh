#!/bin/bash

# Checks a libgojni.so built for Android by scripts/build-pt-android.sh (go-pt/: the Snowflake and
# webtunnel clients through gomobile). Any failed check exits non-zero, so a build or a CI job that
# runs it fails. The checks follow scripts/verify-tor-android-lib.sh.
#
#   1. The ELF is the ABI's machine type.
#   2. Every PT_LOAD segment has p_align >= 16384 and a virtual address and file offset that are
#      multiples of 16384 (Android 15+ on 16 KB page devices). Go's linker passes no page-size flag
#      and NDK 27 defaults to 4 KB, so build-pt-android.sh passes `-z max-page-size=16384` and
#      `-z separate-loadable-segments` in -extldflags.
#   3. It is stripped: no .symtab and no .debug_* section.
#   4. It needs system libraries only (the Go runtime is linked in; no libc++_shared.so).
#   5. It exports Java_ symbols: gomobile's JNI glue, which is how the app's JVM reaches the library
#      (it has no JNI_OnLoad; the Java class loads the library and calls Java_..._init).
#   6. It carries neither the builder's home directory nor a Go module cache path (-trimpath): a
#      user name must not ship in a library.
#   7. Its size is within the budget of its ABI: the measured size plus about 10 % (2026-11-26,
#      Go 1.27.4, NDK 27.1, Snowflake v2.15.4, webtunnel v0.0.7: arm64-v8a 18346104 bytes, x86_64
#      20742232 bytes; gzipped 6.4 and 7.2 MB). A larger library
#      means a dependency crept in (the AWS SDK is linked because Snowflake's SQS rendezvous sits
#      in the client package): find out why before raising the number.
#
# Usage: scripts/verify-pt-android-lib.sh <path-to-libgojni.so> <arm64-v8a|x86_64>
#
# Needs ANDROID_NDK_HOME (llvm-readelf and llvm-nm come from the NDK). NAVIA_PT_SIZE_BUDGET
# overrides the budget in bytes.

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <path-to-libgojni.so> <arm64-v8a|x86_64>" >&2
    exit 2
fi
LIBRARY="$1"
ABI="$2"

case "$ABI" in
    arm64-v8a)
        MACHINE="AArch64"
        BUDGET=20200000
        ;;
    x86_64)
        MACHINE="Advanced Micro Devices X86-64"
        BUDGET=22800000
        ;;
    *)
        echo "ERROR: unknown ABI $ABI (arm64-v8a or x86_64)" >&2
        exit 2
        ;;
esac
BUDGET="${NAVIA_PT_SIZE_BUDGET:-$BUDGET}"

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
        libc.so|libm.so|libdl.so|liblog.so|libandroid.so) ;;
        *) fail "needs $lib, which is not a system library of every device" ;;
    esac
done

# 5. JNI exports
EXPORTS="$("$NM" -D --defined-only "$LIBRARY")"
if ! grep -q " Java_.*_Naviapt_startSnowflake$" <<< "$EXPORTS"; then
    fail "does not export the Java_ symbol of Naviapt.startSnowflake"
fi
if ! grep -q " Java_.*_Naviapt_startWebtunnel$" <<< "$EXPORTS"; then
    fail "does not export the Java_ symbol of Naviapt.startWebtunnel"
fi

# 6. -trimpath: no builder paths (a home directory this short would match everything)
if [ "${#HOME}" -ge 4 ] && grep -aqF "$HOME" "$LIBRARY"; then
    fail "contains the builder's home directory $HOME (build without -trimpath?)"
fi
if grep -aqF "/go/pkg/mod/" "$LIBRARY"; then
    fail "contains a Go module cache path (build without -trimpath?)"
fi

# 7. Size budget
SIZE="$(wc -c < "$LIBRARY" | tr -d ' ')"
echo "  size $SIZE bytes (budget $BUDGET)"
if [ "$SIZE" -gt "$BUDGET" ]; then
    fail "$SIZE bytes is over the budget of $BUDGET"
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "❌ $LIBRARY failed $FAILURES check(s)" >&2
    exit 1
fi
echo "✅ $ABI: $MACHINE, $LOADS LOAD segments 16 KB aligned, stripped, system libraries only, JNI exports present, no builder paths, within budget"
