#!/bin/bash

# Builds go-pt/ (the Snowflake and webtunnel pluggable transport clients, package naviapt) for iOS
# with gomobile bind: a static NaviaPT.xcframework with an iOS device slice (arm64) and an Apple
# Silicon simulator slice (arm64), the same two as navia_coreFFI and navia_torFFI. The Objective-C
# API (Naviapt.objc.h: NaviaptStartSnowflake, NaviaptStartWebtunnel, ...) imports into Swift as
# `import NaviaPT`. It is a separate artifact from the other frameworks (see go-pt/README.md).
#
# After the build the framework is checked: both slices present, arm64 only, the two start
# functions declared in the header, no builder paths in the binary, the device binary within the
# size budget. The sizes are printed. NaviaPT.xcframework.zip and its SwiftPM checksum
# (.zip.checksum) are written beside it.
#
# gomobile writes `MinimumOSVersion 100.0` into the framework's Info.plist on purpose (a SwiftPM
# workaround, bind_iosapp.go); this script does not change it.
#
# Usage: scripts/build-pt-ios.sh [--output DIR]
#
# Needs macOS with Xcode and the iOS SDKs, and Go (the version in go-pt/go.mod). gomobile and
# gobind are installed from the version pinned in go-pt/go.mod into a temporary directory. Honours
# GOFLAGS and GOPROXY. NAVIA_PT_IOS_SIZE_BUDGET overrides the size budget of the device binary in
# bytes.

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
GO_DIR="$NAVIA_ROOT/go-pt"
OUTPUT_DIR="$GO_DIR/build/ios"

# Keep in step with `platforms` in Package.swift and scripts/build-tor-xcframework.sh.
MIN_IOS="17.0"

# The device binary's budget: the measured size plus about 10 % (see the measurement below).
SIZE_BUDGET="${NAVIA_PT_IOS_SIZE_BUDGET:-24700000}"

while [ $# -gt 0 ]; do
    case "$1" in
        --output)
            [ $# -ge 2 ] || { echo "ERROR: --output needs a value" >&2; exit 2; }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --help|-h)
            sed -n '3,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$OSTYPE" != "darwin"* ]]; then
    echo "ERROR: the iOS build needs macOS with Xcode" >&2
    exit 1
fi
for tool in go xcodebuild lipo xcrun swift ditto; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool not found" >&2
        exit 1
    fi
done

echo -e "${GREEN}Building go-pt for iOS (device arm64, simulator arm64)...${NC}"

# Absolute before the script changes directory: --output is relative to the caller's.
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
FRAMEWORK="$OUTPUT_DIR/NaviaPT.xcframework"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# gomobile records the directory of the module it binds in the binary's build info, so bind from a
# copy in the temporary directory: the builder's home directory must not ship (checked below).
mkdir -p "$WORK_DIR/src"
tar -C "$GO_DIR" --exclude=./build -cf - . | tar -C "$WORK_DIR/src" -xf -
cd "$WORK_DIR/src"

# gomobile bind lists every module of the build list (`go list -m all`), which needs the go.mod of
# every module version in the graph, including old versions no package comes from. When that fails
# gomobile reports a missing module declaration and hides the cause, so check it first.
if ! go list -m all > /dev/null; then
    echo "ERROR: the module graph of go-pt does not resolve (see above). gomobile bind needs the go.mod" >&2
    echo "of every module version in the graph: the module proxy, or a module cache filled by an" >&2
    echo "online 'go mod download all'. Remove stub go.mod files from the module cache if there are any." >&2
    exit 1
fi

# gomobile and gobind at the x/mobile version of go.mod, never @latest.
echo -e "${YELLOW}Installing gomobile and gobind from go.mod...${NC}"
GOBIN="$WORK_DIR/bin" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
export PATH="$WORK_DIR/bin:$PATH"

# Into a fresh directory, then moved: a leftover framework must not satisfy the checks below.
echo -e "${YELLOW}gomobile bind -target ios/arm64,iossimulator/arm64...${NC}"
gomobile bind \
    -target "ios/arm64,iossimulator/arm64" \
    -iosversion "$MIN_IOS" \
    -trimpath \
    -ldflags "-s -w" \
    -o "$WORK_DIR/NaviaPT.xcframework" \
    .
if [ ! -d "$WORK_DIR/NaviaPT.xcframework" ]; then
    echo "ERROR: gomobile bind did not produce NaviaPT.xcframework" >&2
    exit 1
fi

FAILURES=0
fail() {
    echo "  FAIL: $1" >&2
    FAILURES=$((FAILURES + 1))
}

# One directory per slice: ios-arm64 (device) and ios-arm64-simulator.
DEVICE_BINARY=""
for slice in ios-arm64 ios-arm64-simulator; do
    dir="$WORK_DIR/NaviaPT.xcframework/$slice/NaviaPT.framework"
    binary="$dir/NaviaPT"
    if [ ! -f "$binary" ]; then
        fail "the $slice slice has no NaviaPT.framework/NaviaPT"
        continue
    fi
    archs="$(lipo -archs "$binary")"
    [ "$archs" = "arm64" ] || fail "$slice has architectures '$archs', expected arm64"
    header="$dir/Headers/Naviapt.objc.h"
    if [ ! -f "$header" ]; then
        fail "$slice has no Headers/Naviapt.objc.h"
    else
        for symbol in NaviaptStartSnowflake NaviaptStartWebtunnel; do
            grep -q "$symbol" "$header" || fail "$slice header does not declare $symbol"
        done
    fi
    if [ "${#HOME}" -ge 4 ] && grep -aqF "$HOME" "$binary"; then
        fail "$slice binary contains the builder's home directory $HOME"
    fi
    if grep -aqF "/go/pkg/mod/" "$binary"; then
        fail "$slice binary contains a Go module cache path"
    fi
    size="$(wc -c < "$binary" | tr -d ' ')"
    echo "  $slice: $size bytes raw, $(gzip -9 -c "$binary" | wc -c | tr -d ' ') bytes gzipped"
    if [ "$slice" = "ios-arm64" ]; then
        DEVICE_BINARY="$binary"
        if [ "$size" -gt "$SIZE_BUDGET" ]; then
            fail "the device binary is $size bytes, over the budget of $SIZE_BUDGET"
        fi
    fi
done
[ -n "$DEVICE_BINARY" ] || fail "no device slice"

if [ "$FAILURES" -ne 0 ]; then
    echo "❌ NaviaPT.xcframework failed $FAILURES check(s)" >&2
    exit 1
fi

rm -rf "$FRAMEWORK" "$FRAMEWORK.zip" "$FRAMEWORK.zip.checksum"
mv "$WORK_DIR/NaviaPT.xcframework" "$FRAMEWORK"
cd "$OUTPUT_DIR"
ditto -c -k --sequesterRsrc --keepParent NaviaPT.xcframework "$FRAMEWORK.zip"
swift package compute-checksum "$FRAMEWORK.zip" > "$FRAMEWORK.zip.checksum"

echo -e "${GREEN}✅ go-pt built for iOS${NC}"
echo "XCFramework: $FRAMEWORK"
echo "Zip:         $FRAMEWORK.zip"
echo "Checksum:    $(cat "$FRAMEWORK.zip.checksum")"
