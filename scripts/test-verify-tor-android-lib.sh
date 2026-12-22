#!/bin/bash

# Tests scripts/verify-tor-android-lib.sh with small libraries built by the NDK's clang: one that
# passes, and one for each check, broken in that check only, so a check that stops looking fails
# here and not silently in a build.
#
# Usage: scripts/test-verify-tor-android-lib.sh      (needs ANDROID_NDK_HOME)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY="$SCRIPT_DIR/verify-tor-android-lib.sh"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    echo "ERROR: ANDROID_NDK_HOME not set" >&2
    exit 1
fi
if [[ "$OSTYPE" == "darwin"* ]]; then
    NDK_HOST="darwin-x86_64"
else
    NDK_HOST="linux-x86_64"
fi
NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$NDK_HOST/bin"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The three symbol families the real library exports, and one without them.
cat > "$WORK/exports.c" << 'EOF'
int ffi_navia_tor_uniffi_contract_version(void) { return 26; }
int ffi_navia_tor_rustbuffer_alloc(void) { return 0; }
int uniffi_navia_tor_checksum_func_pow_verify(void) { return 1; }
EOF
cat > "$WORK/extra_export.c" << 'EOF'
int ffi_navia_tor_uniffi_contract_version(void) { return 26; }
int ffi_navia_tor_rustbuffer_alloc(void) { return 0; }
int uniffi_navia_tor_checksum_func_pow_verify(void) { return 1; }
int sqlite3_open(void) { return 0; }
EOF
cat > "$WORK/no_exports.c" << 'EOF'
int uniffi_navia_tor_fn_func_other(void) { return 0; }
EOF

ALIGNED="-Wl,-z,max-page-size=16384 -Wl,-z,separate-loadable-segments"
FAILED=0

# build <abi> <name> <source> <flags...>
build() {
    local abi="$1" name="$2" source="$3"
    shift 3
    local triple
    case "$abi" in
        arm64-v8a) triple="aarch64-linux-android23" ;;
        x86_64) triple="x86_64-linux-android23" ;;
    esac
    # shellcheck disable=SC2068
    "$NDK_BIN/clang" --target="$triple" -shared -fPIC "$@" -o "$WORK/$abi-$name.so" "$WORK/$source"
}

# expect_fail <name> <abi> <library> <message that must be reported> <failed-check count, 0 for any>
expect_fail() {
    local name="$1" abi="$2" library="$3" message="$4" count="$5"
    shift 5
    local output
    if output="$(env "$@" "$VERIFY" "$library" "$abi" 2>&1)"; then
        echo "FAIL $name: the verifier accepted the library"
        FAILED=1
        return
    fi
    if ! grep -qF "$message" <<< "$output"; then
        echo "FAIL $name: no \"$message\" in:"
        echo "$output"
        FAILED=1
        return
    fi
    if [ "$count" -ne 0 ] && ! grep -qF "failed $count check(s)" <<< "$output"; then
        echo "FAIL $name: expected exactly $count failed check(s):"
        echo "$output"
        FAILED=1
        return
    fi
    echo "ok   $name"
}

for abi in arm64-v8a x86_64; do
    # shellcheck disable=SC2086
    build "$abi" good exports.c $ALIGNED -s
    if "$VERIFY" "$WORK/$abi-good.so" "$abi" >/dev/null 2>&1; then
        echo "ok   $abi: a library that meets every check passes"
    else
        echo "FAIL $abi: a library that meets every check was refused:"
        "$VERIFY" "$WORK/$abi-good.so" "$abi" || true
        FAILED=1
    fi
done

ABI="arm64-v8a"

# 1. machine type: an arm64 library checked as x86_64
expect_fail "machine type" x86_64 "$WORK/$ABI-good.so" "not an Advanced Micro Devices X86-64 ELF" 1 UNUSED=1

# 2. 16 KB alignment: linked for 4 KB pages (every part of the check fails), and linked with only
# max-page-size=16384, which sets p_align but leaves virtual addresses and offsets off the boundary
build "$ABI" aligned4k exports.c -Wl,-z,max-page-size=4096 -s
expect_fail "4 KB aligned segments: p_align" "$ABI" "$WORK/$ABI-aligned4k.so" "p_align" 0 UNUSED=1
expect_fail "4 KB aligned segments: file offset" "$ABI" "$WORK/$ABI-aligned4k.so" "file offset" 0 UNUSED=1
expect_fail "4 KB aligned segments: virtual address" "$ABI" "$WORK/$ABI-aligned4k.so" "virtual address" 0 UNUSED=1
build "$ABI" align_flag_only exports.c -Wl,-z,max-page-size=16384 -s
expect_fail "p_align 16 KB but virtual address off" "$ABI" "$WORK/$ABI-align_flag_only.so" "virtual address" 0 UNUSED=1

# 3. stripped: symbol table and debug sections kept
# shellcheck disable=SC2086
build "$ABI" unstripped exports.c $ALIGNED -g
expect_fail "not stripped" "$ABI" "$WORK/$ABI-unstripped.so" "not stripped" 1 UNUSED=1

# 4. system libraries only: a library that needs libz.so
# shellcheck disable=SC2086
build "$ABI" needs_libz exports.c $ALIGNED -s -lz
expect_fail "needs a non-system library" "$ABI" "$WORK/$ABI-needs_libz.so" "needs libz.so" 1 UNUSED=1

# 5. UniFFI exports: none of them
# shellcheck disable=SC2086
build "$ABI" no_exports no_exports.c $ALIGNED -s
expect_fail "UniFFI exports missing" "$ABI" "$WORK/$ABI-no_exports.so" "does not export ffi_navia_tor_uniffi_contract_version" 3 UNUSED=1

# 5b. UniFFI exports only: a symbol of another library leaks out
# shellcheck disable=SC2086
build "$ABI" extra_export extra_export.c $ALIGNED -s
expect_fail "exports a symbol that is not UniFFI's" "$ABI" "$WORK/$ABI-extra_export.so" "exports symbols that are not UniFFI's: sqlite3_open" 1 UNUSED=1

# 6. size budget: a budget below the library's size
expect_fail "over the size budget" "$ABI" "$WORK/$ABI-good.so" "is over the budget of 100" 1 NAVIA_TOR_SIZE_BUDGET=100

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi
echo "✅ verify-tor-android-lib.sh catches each broken check"
