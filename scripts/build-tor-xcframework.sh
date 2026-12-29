#!/bin/bash

# Builds navia-tor (Arti behind a loopback SOCKS5 port, rust-tor/) for iOS as a dynamic
# XCFramework, with the Swift bindings generated from the same build. It sits beside the static
# navia_coreFFI.xcframework of scripts/build-xcframework.sh and writes, under ios/build:
#
# - navia_torFFI.xcframework: navia_torFFI.framework, a dynamic framework (libnavia_tor.dylib,
#   install name @rpath/navia_torFFI.framework/navia_torFFI) for iOS devices (aarch64-apple-ios)
#   and Apple Silicon simulators (aarch64-apple-ios-sim), each with Headers/navia_torFFI.h,
#   Modules/module.modulemap and an Info.plist (MinimumOSVersion 17.0, as Package.swift)
# - navia_torFFI.xcframework.zip, the XCFramework zipped, and
#   navia_torFFI.xcframework.zip.checksum, the zip's SwiftPM checksum
# - navia_tor.swift, the Swift bindings
#
# A dynamic framework, not a second Rust staticlib: an app already links libnavia_core.a, and two
# Rust staticlibs in one binary duplicate the Rust standard library's symbols and, here, SQLite
# (Arti's directory manager bundles its own). Inside a dylib they stay private to it;
# scripts/verify-tor-ios-framework.sh checks that each slice exports only the UniFFI symbols and
# links only system libraries, and its platform, minimum OS, install name, size and layout.
#
# The bindings, the header and the module map are also written to ios/NaviaTor/Generated, which the
# root Package.swift compiles as the NaviaTor target and scripts/check-swift-bindings.sh compares. They
# come from the device library of this build, so their UniFFI API checksums match the binary;
# bindings from any other build fail at the first call with "UniFFI API checksum mismatch".
#
# Usage: scripts/build-tor-xcframework.sh
#
# Needs Xcode with the iOS SDKs. Honours CARGO_TARGET_DIR; with CARGO_NET_OFFLINE=true cargo,
# including the `cargo metadata` that uniffi-bindgen runs, builds from the fetched dependencies
# only. NAVIA_TOR_SIZE_BUDGET overrides the size budget of one slice's binary, in bytes.

set -euo pipefail

# Colors (disabled in CI)
if [ -t 1 ] && [ -z "${CI:-}" ]; then
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    NC='\033[0m'
else
    GREEN=''
    YELLOW=''
    NC=''
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAVIA_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TOR_DIR="$NAVIA_ROOT/rust-tor"
BINDGEN_DIR="$NAVIA_ROOT/rust/navia-core"
GENERATED_DIR="$NAVIA_ROOT/ios/NaviaTor/Generated"
OUTPUT_DIR="$NAVIA_ROOT/ios/build"
STAGING_DIR="$OUTPUT_DIR/xcframework-tor-staging"

# Keep in step with `platforms` in Package.swift, scripts/build-xcframework.sh and
# scripts/verify-tor-ios-framework.sh.
MIN_IOS="17.0"
export IPHONEOS_DEPLOYMENT_TARGET="$MIN_IOS"
DEVICE_TARGET="aarch64-apple-ios"
SIMULATOR_TARGET="aarch64-apple-ios-sim"

FFI_MODULE="navia_torFFI"
FRAMEWORK="$FFI_MODULE.framework"
XCFRAMEWORK="$OUTPUT_DIR/$FFI_MODULE.xcframework"
ZIP="$XCFRAMEWORK.zip"
CHECKSUM_FILE="$ZIP.checksum"
BUNDLE_ID="com.nyx.navia.tor"

for tool in cargo xcrun xcodebuild swift ditto plutil; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool not found" >&2
        exit 1
    fi
done
for sdk in iphoneos iphonesimulator; do
    if ! xcrun --sdk "$sdk" --show-sdk-path >/dev/null 2>&1; then
        echo "ERROR: the active Xcode ($(xcode-select -p)) has no $sdk SDK" >&2
        exit 1
    fi
done

# Link with the active Xcode's clang.
CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$(xcrun --sdk iphoneos --find clang)"
CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER="$(xcrun --sdk iphonesimulator --find clang)"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER

# cargo resolves a relative CARGO_TARGET_DIR against its working directory, and this script
# changes directory, so pin it to the caller's.
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case "$CARGO_TARGET_DIR" in
        /*) ;;
        *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
    esac
    export CARGO_TARGET_DIR
    TARGET_DIR="$CARGO_TARGET_DIR"
else
    TARGET_DIR="$TOR_DIR/target"
fi

if command -v rustup >/dev/null 2>&1; then
    INSTALLED_TARGETS="$(rustup target list --installed)"
    for target in "$DEVICE_TARGET" "$SIMULATOR_TARGET"; do
        if ! grep -qx "$target" <<< "$INSTALLED_TARGETS"; then
            echo -e "${YELLOW}Installing Rust target $target...${NC}"
            rustup target add "$target"
        fi
    done
fi

# RUSTFLAGS would replace the link arguments rust-tor/build.rs sets (the install name).
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
# No builder path in the binaries. build.rs passes the install name apart from RUSTFLAGS.
export RUSTFLAGS="--remap-path-prefix=$NAVIA_ROOT=/navia --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"

echo -e "${GREEN}Building $FFI_MODULE.xcframework (iOS $MIN_IOS+)...${NC}"

cd "$TOR_DIR"
for target in "$DEVICE_TARGET" "$SIMULATOR_TARGET"; do
    echo -e "${YELLOW}Building libnavia_tor.dylib for $target...${NC}"
    cargo build --locked --release --lib --target "$target"
    for artifact in libnavia_tor.dylib libnavia_tor.a; do
        if [ ! -f "$TARGET_DIR/$target/release/$artifact" ]; then
            echo "ERROR: $TARGET_DIR/$target/release/$artifact was not built" >&2
            exit 1
        fi
    done
done
DEVICE_LIB="$TARGET_DIR/$DEVICE_TARGET/release/libnavia_tor.dylib"
SIMULATOR_LIB="$TARGET_DIR/$SIMULATOR_TARGET/release/libnavia_tor.dylib"
# The release profile strips the dylib. uniffi-bindgen's library mode reads the UniFFI metadata
# from the symbol table, which the staticlib of the same build keeps.
DEVICE_STATIC_LIB="$TARGET_DIR/$DEVICE_TARGET/release/libnavia_tor.a"

rm -rf "$STAGING_DIR"
mkdir -p "$STAGING_DIR/bindings"

echo -e "${YELLOW}Generating Swift bindings from $DEVICE_STATIC_LIB...${NC}"
# Run from rust-tor: library mode finds each crate's package through `cargo metadata` of the
# working directory's workspace, and finds no navia_tor in navia-core's (it generates nothing,
# without an error).
cd "$TOR_DIR"
# --no-format: uniffi-bindgen otherwise runs swiftformat when the machine has it, so the output
# would depend on the machine. The committed ios/NaviaTor/Generated is unformatted, and
# check-swift-bindings.sh fails when the build's output differs from it.
cargo run --locked --manifest-path "$BINDGEN_DIR/Cargo.toml" --features cli --bin uniffi-bindgen -- generate \
    --library "$DEVICE_STATIC_LIB" \
    --language swift \
    --no-format \
    --out-dir "$STAGING_DIR/bindings"

for file in navia_tor.swift "$FFI_MODULE.h"; do
    if [ ! -f "$STAGING_DIR/bindings/$file" ]; then
        echo "ERROR: uniffi-bindgen did not generate $file" >&2
        exit 1
    fi
done

VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$TOR_DIR/Cargo.toml" | head -n 1)"

# One framework per slice. A framework of an iOS platform is flat: the binary, Info.plist, Headers
# and Modules sit at its root.
assemble_framework() {
    local slice="$1" lib="$2" platform="$3"
    local framework="$STAGING_DIR/$slice/$FRAMEWORK"
    mkdir -p "$framework/Headers" "$framework/Modules"
    cp "$lib" "$framework/$FFI_MODULE"
    cp "$STAGING_DIR/bindings/$FFI_MODULE.h" "$framework/Headers/"
    cat > "$framework/Modules/module.modulemap" << EOF
framework module $FFI_MODULE {
    header "$FFI_MODULE.h"
    export *
}
EOF
    cat > "$framework/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>$FFI_MODULE</string>
    <key>CFBundleIdentifier</key>
    <string>$BUNDLE_ID</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>$FFI_MODULE</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
    <key>CFBundleShortVersionString</key>
    <string>$VERSION</string>
    <key>CFBundleVersion</key>
    <string>$VERSION</string>
    <key>CFBundleSupportedPlatforms</key>
    <array>
        <string>$platform</string>
    </array>
    <key>MinimumOSVersion</key>
    <string>$MIN_IOS</string>
</dict>
</plist>
EOF
    plutil -lint "$framework/Info.plist" >/dev/null
}

assemble_framework device "$DEVICE_LIB" iPhoneOS
assemble_framework simulator "$SIMULATOR_LIB" iPhoneSimulator
# What an app gets must be what the design says (platform, iOS 17, install name, system
# libraries only, only UniFFI symbols exported, size budget, framework layout).
"$SCRIPT_DIR/verify-tor-ios-framework.sh" "$STAGING_DIR/device/$FRAMEWORK" device
"$SCRIPT_DIR/verify-tor-ios-framework.sh" "$STAGING_DIR/simulator/$FRAMEWORK" simulator

mkdir -p "$GENERATED_DIR"
cp "$STAGING_DIR/bindings/navia_tor.swift" "$GENERATED_DIR/"
cp "$STAGING_DIR/bindings/$FFI_MODULE.h" "$GENERATED_DIR/"
cat > "$GENERATED_DIR/module.modulemap" << EOF
module $FFI_MODULE {
    header "$FFI_MODULE.h"
    export *
}
EOF

echo -e "${YELLOW}Creating $XCFRAMEWORK...${NC}"
rm -rf "$XCFRAMEWORK" "$ZIP" "$CHECKSUM_FILE" "$OUTPUT_DIR/navia_tor.swift"
xcodebuild -create-xcframework \
    -framework "$STAGING_DIR/device/$FRAMEWORK" \
    -framework "$STAGING_DIR/simulator/$FRAMEWORK" \
    -output "$XCFRAMEWORK"

cp "$GENERATED_DIR/navia_tor.swift" "$OUTPUT_DIR/"

cd "$OUTPUT_DIR"
ditto -c -k --sequesterRsrc --keepParent "$FFI_MODULE.xcframework" "$ZIP"
swift package compute-checksum "$ZIP" > "$CHECKSUM_FILE"

rm -rf "$STAGING_DIR"

echo -e "${GREEN}✅ $FFI_MODULE.xcframework built${NC}"
echo "XCFramework: $XCFRAMEWORK"
echo "Zip:         $ZIP"
echo "Checksum:    $CHECKSUM_FILE ($(cat "$CHECKSUM_FILE"))"
echo "Swift:       $OUTPUT_DIR/navia_tor.swift"
