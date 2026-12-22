#!/bin/bash

# Tests scripts/verify-tor-ios-framework.sh with small frameworks built by Xcode's clang: one that
# passes, and one for each check, broken in that check only, so a check that stops looking fails
# here and not silently in a build.
#
# Usage: scripts/test-verify-tor-ios-framework.sh      (needs Xcode with the iOS SDKs)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY="$SCRIPT_DIR/verify-tor-ios-framework.sh"
INSTALL_NAME="@rpath/navia_torFFI.framework/navia_torFFI"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/exports.c" << 'EOF'
int ffi_navia_tor_uniffi_contract_version(void) { return 26; }
int uniffi_navia_tor_checksum_func_pow_verify(void) { return 1; }
EOF
cat > "$WORK/no_contract.c" << 'EOF'
int uniffi_navia_tor_checksum_func_pow_verify(void) { return 1; }
EOF
cat > "$WORK/extra_export.c" << 'EOF'
int ffi_navia_tor_uniffi_contract_version(void) { return 26; }
int sqlite3_open(void) { return 0; }
EOF
cat > "$WORK/other.c" << 'EOF'
int other_library_function(void) { return 0; }
EOF

FAILED=0

# framework <name> <platform: iphoneos|iphonesimulator> <min-os> <install-name> <source> [clang args...]
# Builds $WORK/<name>/navia_torFFI.framework with its Info.plist, header and module map.
framework() {
    local name="$1" sdk="$2" min="$3" install_name="$4" source="$5"
    shift 5
    local dir="$WORK/$name/navia_torFFI.framework"
    local flag platform
    case "$sdk" in
        iphoneos) flag="-miphoneos-version-min=$min"; platform="iPhoneOS" ;;
        iphonesimulator) flag="-mios-simulator-version-min=$min"; platform="iPhoneSimulator" ;;
    esac
    mkdir -p "$dir/Headers" "$dir/Modules"
    xcrun --sdk "$sdk" clang -arch arm64 "$flag" -dynamiclib -install_name "$install_name" \
        "$@" -o "$dir/navia_torFFI" "$WORK/$source"
    : > "$dir/Headers/navia_torFFI.h"
    : > "$dir/Modules/module.modulemap"
    cat > "$dir/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>navia_torFFI</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
    <key>CFBundleSupportedPlatforms</key>
    <array>
        <string>$platform</string>
    </array>
    <key>MinimumOSVersion</key>
    <string>$min</string>
</dict>
</plist>
EOF
}

# expect_pass <name> <slice> <framework dir>
expect_pass() {
    if "$VERIFY" "$3" "$2" >/dev/null 2>&1; then
        echo "ok   $1"
    else
        echo "FAIL $1: a framework that meets every check was refused:"
        "$VERIFY" "$3" "$2" || true
        FAILED=1
    fi
}

# expect_fail <name> <slice> <framework dir> <message that must be reported> <env assignment>
# The one failed check is the whole point: exactly one check may fail.
expect_fail() {
    local name="$1" slice="$2" dir="$3" message="$4"
    shift 4
    local output
    if output="$(env "$@" "$VERIFY" "$dir" "$slice" 2>&1)"; then
        echo "FAIL $name: the verifier accepted the framework"
        FAILED=1
        return
    fi
    if ! grep -qF "$message" <<< "$output" || ! grep -qF "failed 1 check(s)" <<< "$output"; then
        echo "FAIL $name: expected \"$message\" as the only failed check:"
        echo "$output"
        FAILED=1
        return
    fi
    echo "ok   $name"
}

NAME="$INSTALL_NAME"
framework good_device iphoneos 17.0 "$NAME" exports.c
framework good_simulator iphonesimulator 17.0 "$NAME" exports.c
expect_pass "device framework that meets every check passes" device "$WORK/good_device/navia_torFFI.framework"
expect_pass "simulator framework that meets every check passes" simulator "$WORK/good_simulator/navia_torFFI.framework"

# 1. platform and minimum OS
# the plists say the slice they are checked as, so only the binary's platform is wrong
for pair in "good_simulator device iPhoneOS IOS" "good_device simulator iPhoneSimulator IOSSIMULATOR"; do
    read -r from slice plist_platform platform <<< "$pair"
    copy="$WORK/wrong_platform_$slice/navia_torFFI.framework"
    mkdir -p "$(dirname "$copy")"
    cp -R "$WORK/$from/navia_torFFI.framework" "$copy"
    plutil -replace CFBundleSupportedPlatforms.0 -string "$plist_platform" "$copy/Info.plist"
    expect_fail "binary built for another platform than the $slice slice" "$slice" "$copy" \
        "not built for platform $platform" UNUSED=1
done
framework old_min iphoneos 16.0 "$NAME" exports.c
plutil -replace MinimumOSVersion -string 17.0 "$WORK/old_min/navia_torFFI.framework/Info.plist"
expect_fail "binary with minimum iOS 16" device "$WORK/old_min/navia_torFFI.framework" \
    "minos is not 17.0" UNUSED=1

# 2. install name
framework bad_name iphoneos 17.0 "@rpath/libnavia_tor.dylib" exports.c
expect_fail "wrong install name" device "$WORK/bad_name/navia_torFFI.framework" \
    "install name is @rpath/libnavia_tor.dylib" UNUSED=1

# 3. system libraries only: link a second dylib that lives outside the system
mkdir -p "$WORK/lib"
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=17.0 -dynamiclib \
    -install_name "$WORK/lib/libother.dylib" -o "$WORK/lib/libother.dylib" "$WORK/other.c"
framework needs_other iphoneos 17.0 "$NAME" exports.c -L"$WORK/lib" -lother
expect_fail "links a non-system library" device "$WORK/needs_other/navia_torFFI.framework" \
    "libother.dylib, which is not a system library" UNUSED=1

# 4. exports: a symbol that is not UniFFI's, and a library without the contract version
framework extra_export iphoneos 17.0 "$NAME" extra_export.c
expect_fail "exports a symbol that is not UniFFI's" device "$WORK/extra_export/navia_torFFI.framework" \
    "exports symbols that are not UniFFI's: _sqlite3_open" UNUSED=1
framework no_contract iphoneos 17.0 "$NAME" no_contract.c
expect_fail "does not export the contract version" device "$WORK/no_contract/navia_torFFI.framework" \
    "does not export ffi_navia_tor_uniffi_contract_version" UNUSED=1

# 5. size
expect_fail "over the size budget" device "$WORK/good_device/navia_torFFI.framework" \
    "is over the budget of 100" NAVIA_TOR_SIZE_BUDGET=100

# 6. framework layout: each part on its own
for part in Info.plist Headers/navia_torFFI.h Modules/module.modulemap; do
    copy="$WORK/missing/$(echo "$part" | tr '/' '_')/navia_torFFI.framework"
    mkdir -p "$(dirname "$copy")"
    cp -R "$WORK/good_device/navia_torFFI.framework" "$copy"
    rm "$copy/$part"
    expect_fail "missing $part" device "$copy" "no $part" UNUSED=1
done

# 6. Info.plist values: each key on its own
plist_case() {
    local name="$1" key="$2" value="$3" message="$4"
    local copy="$WORK/plist_$name/navia_torFFI.framework"
    mkdir -p "$(dirname "$copy")"
    cp -R "$WORK/good_device/navia_torFFI.framework" "$copy"
    plutil -replace "$key" -string "$value" "$copy/Info.plist"
    expect_fail "Info.plist $key is wrong" device "$copy" "$message" UNUSED=1
}
plist_case executable CFBundleExecutable libnavia_tor "CFBundleExecutable is not navia_torFFI"
plist_case package CFBundlePackageType APPL "CFBundlePackageType is not FMWK"
plist_case minos MinimumOSVersion 16.0 "MinimumOSVersion is not 17.0"
plist_case platform CFBundleSupportedPlatforms.0 iPhoneSimulator "CFBundleSupportedPlatforms is not iPhoneOS"

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi
echo "✅ verify-tor-ios-framework.sh catches each broken check"
