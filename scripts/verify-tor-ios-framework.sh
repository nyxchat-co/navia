#!/bin/bash

# Checks one slice of navia_torFFI.framework, as scripts/build-tor-xcframework.sh assembles it. Any
# failed check exits non-zero.
#
#   1. The binary is built for the slice's platform (iOS device or iOS simulator) with a minimum
#      OS of 17.0, the minimum of Package.swift and of the static navia_coreFFI.xcframework.
#   2. Its install name is @rpath/navia_torFFI.framework/navia_torFFI, the path the framework
#      layout gives it inside an app.
#   3. It links system libraries only (/usr/lib, /System/Library/Frameworks).
#   4. It exports UniFFI symbols (_uniffi_navia_tor_*, _ffi_navia_tor_* and the _UNIFFI_META_*
#      metadata statics) and nothing else: SQLite, ring and the Rust standard library stay private
#      to the dylib, so they cannot collide with the copies inside the app's static
#      libnavia_core.a. The UniFFI contract version is there.
#   5. The binary is within the size budget.
#   6. The framework has its Info.plist (executable name, package type FMWK, the slice's
#      supported platform, MinimumOSVersion 17.0), Headers/navia_torFFI.h and
#      Modules/module.modulemap.
#
# Usage: scripts/verify-tor-ios-framework.sh <navia_torFFI.framework> <device|simulator>
#
# NAVIA_TOR_SIZE_BUDGET overrides the size budget of the binary in bytes (default 9 MiB: the
# dead-stripped static link measured about 5.2 MB; the dylib of a slice is 7.2 MiB).

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <navia_torFFI.framework> <device|simulator>" >&2
    exit 2
fi
FRAMEWORK="$1"
SLICE="$2"

MIN_IOS="17.0"
FFI_MODULE="navia_torFFI"
BINARY="$FRAMEWORK/$FFI_MODULE"
SIZE_BUDGET="${NAVIA_TOR_SIZE_BUDGET:-$((9 * 1024 * 1024))}"

case "$SLICE" in
    device)
        PLATFORM="IOS"
        PLIST_PLATFORM="iPhoneOS"
        ;;
    simulator)
        PLATFORM="IOSSIMULATOR"
        PLIST_PLATFORM="iPhoneSimulator"
        ;;
    *)
        echo "ERROR: unknown slice $SLICE (device or simulator)" >&2
        exit 2
        ;;
esac

for tool in vtool otool nm plutil; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool not found" >&2
        exit 1
    fi
done
if [ ! -f "$BINARY" ]; then
    echo "ERROR: $BINARY not found" >&2
    exit 1
fi

FAILURES=0
fail() {
    echo "  FAIL: $1" >&2
    FAILURES=$((FAILURES + 1))
}

echo "Checking the $SLICE slice $FRAMEWORK"

# 1. Platform and minimum OS
BUILD="$(vtool -show-build "$BINARY")"
grep -q "platform $PLATFORM\$" <<< "$BUILD" || fail "not built for platform $PLATFORM"
grep -q "minos $MIN_IOS\$" <<< "$BUILD" || fail "minos is not $MIN_IOS"

# 2. Install name
INSTALL_NAME="$(otool -D "$BINARY" | tail -n 1)"
[ "$INSTALL_NAME" = "@rpath/$FFI_MODULE.framework/$FFI_MODULE" ] || fail "install name is $INSTALL_NAME"

# 3. System libraries only
while read -r dependency; do
    case "$dependency" in
        /usr/lib/*|/System/Library/Frameworks/*) ;;
        "$INSTALL_NAME") ;; # the library's own entry in the list
        *) fail "links $dependency, which is not a system library" ;;
    esac
done < <(otool -L "$BINARY" | tail -n +2 | awk '{ print $1 }')

# 4. Exports
EXPORTS="$(nm -gU "$BINARY" | awk '{ print $NF }')"
UNEXPECTED="$(grep -vE '^_(uniffi_navia_tor_|ffi_navia_tor_|UNIFFI_META_(NAMESPACE_)?NAVIA_TOR(_|$))' <<< "$EXPORTS" || true)"
[ -z "$UNEXPECTED" ] || fail "exports symbols that are not UniFFI's: $(tr '\n' ' ' <<< "$UNEXPECTED")"
grep -qx '_ffi_navia_tor_uniffi_contract_version' <<< "$EXPORTS" \
    || fail "does not export ffi_navia_tor_uniffi_contract_version"

# 5. Size
SIZE="$(wc -c < "$BINARY" | tr -d ' ')"
echo "  size $SIZE bytes (budget $SIZE_BUDGET)"
[ "$SIZE" -le "$SIZE_BUDGET" ] || fail "$SIZE bytes is over the budget of $SIZE_BUDGET"

# 6. Framework layout
PLIST="$FRAMEWORK/Info.plist"
if [ ! -f "$PLIST" ]; then
    fail "no Info.plist"
else
    plist_value() { plutil -extract "$1" raw -o - "$PLIST" 2>/dev/null || true; }
    [ "$(plist_value CFBundleExecutable)" = "$FFI_MODULE" ] || fail "Info.plist CFBundleExecutable is not $FFI_MODULE"
    [ "$(plist_value CFBundlePackageType)" = "FMWK" ] || fail "Info.plist CFBundlePackageType is not FMWK"
    [ "$(plist_value MinimumOSVersion)" = "$MIN_IOS" ] || fail "Info.plist MinimumOSVersion is not $MIN_IOS"
    [ "$(plist_value CFBundleSupportedPlatforms.0)" = "$PLIST_PLATFORM" ] \
        || fail "Info.plist CFBundleSupportedPlatforms is not $PLIST_PLATFORM"
fi
[ -f "$FRAMEWORK/Headers/$FFI_MODULE.h" ] || fail "no Headers/$FFI_MODULE.h"
[ -f "$FRAMEWORK/Modules/module.modulemap" ] || fail "no Modules/module.modulemap"

if [ "$FAILURES" -ne 0 ]; then
    echo "❌ the $SLICE slice failed $FAILURES check(s)" >&2
    exit 1
fi
echo "✅ $SLICE: platform $PLATFORM, iOS $MIN_IOS, install name, system libraries only, UniFFI exports only, within budget, framework layout"
