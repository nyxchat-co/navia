#!/bin/bash

# Builds go-pt/ (the Snowflake and webtunnel pluggable transport clients, package naviapt) for
# Android with gomobile bind: one AAR with libgojni.so for arm64-v8a and x86_64, the Java class
# com.nyx.navia.pt.naviapt.Naviapt, and the AAR's own manifest and proguard rules. The AAR is a
# separate artifact from the navia AAR (see go-pt/README.md): an app can hold one gomobile library.
#
# Every libgojni.so is checked by scripts/verify-pt-android-lib.sh (16 KB page alignment, stripped,
# system libraries only, JNI exports, no builder paths, size budget); a failed check fails the
# build. The sizes are printed, raw and gzipped.
#
# Link flags: -s -w strip the library. -checklinkname=0 is needed because pion/transport's
# interface lookup (through github.com/wlynxg/anet) links to net.zoneCache with go:linkname, which
# the Go linker refuses otherwise. The -extldflags make every LOAD segment 16 KB aligned: Go's
# linker passes no page-size flag, and the NDK defaults to 16 KB only from r28.
#
# Usage: scripts/build-pt-android.sh [--abi arm64-v8a|x86_64|all] [--output DIR]
#
# Needs Go (the version in go-pt/go.mod), a JDK (javac), the Android SDK with a platform
# (ANDROID_HOME) and an NDK (ANDROID_NDK_HOME). gomobile and gobind are installed from the version
# pinned in go-pt/go.mod into a temporary directory. Honours GOFLAGS and GOPROXY. The bind loads the
# whole module graph, so it needs the go.mod of every module version in it (the module proxy, or a
# module cache filled by an online `go mod download all`), not only the modules the build links.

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
OUTPUT_DIR="$GO_DIR/build/android"

# The AAR's minSdk (android/build.gradle.kts).
ANDROID_PLATFORM="23"
JAVA_PACKAGE="com.nyx.navia.pt"

ABIS="arm64-v8a x86_64"

while [ $# -gt 0 ]; do
    case "$1" in
        --abi)
            [ $# -ge 2 ] || { echo "ERROR: --abi needs a value" >&2; exit 2; }
            case "$2" in
                all) ABIS="arm64-v8a x86_64" ;;
                arm64-v8a|x86_64) ABIS="$2" ;;
                *) echo "ERROR: unknown ABI $2 (arm64-v8a, x86_64 or all)" >&2; exit 2 ;;
            esac
            shift 2
            ;;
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

go_target() {
    case "$1" in
        arm64-v8a) echo "android/arm64" ;;
        x86_64) echo "android/amd64" ;;
    esac
}

echo -e "${GREEN}Building go-pt for Android ($ABIS)...${NC}"

for tool in go javac unzip gzip; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool not found" >&2
        exit 1
    fi
done

# Android SDK: gomobile compiles the Java glue against a platform's android.jar.
if [ -z "${ANDROID_HOME:-}" ]; then
    for SDK_PATH in "$HOME/Library/Android/sdk" "$HOME/Android/Sdk" "/usr/local/android-sdk"; do
        if [ -d "$SDK_PATH/platforms" ]; then
            export ANDROID_HOME="$SDK_PATH"
            echo -e "${YELLOW}Using Android SDK: $SDK_PATH${NC}"
            break
        fi
    done
fi
if [ -z "${ANDROID_HOME:-}" ] || ! ls -d "$ANDROID_HOME"/platforms/android-* >/dev/null 2>&1; then
    echo "ERROR: Android SDK with a platform not found! Set ANDROID_HOME" >&2
    exit 1
fi

# Setup Android NDK, the same search as build-tor-for-android.sh.
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    for NDK_PATH in \
        "$HOME/Library/Android/sdk/ndk/28."* \
        "$HOME/Android/Sdk/ndk/28."* \
        "$HOME/Library/Android/sdk/ndk/"* \
        "$HOME/Android/Sdk/ndk/"* \
        "/usr/local/android-sdk/ndk/"*
    do
        if [ -d "$NDK_PATH" ]; then
            export ANDROID_NDK_HOME="$NDK_PATH"
            echo -e "${YELLOW}Using NDK: $NDK_PATH${NC}"
            break
        fi
    done
fi
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    echo "ERROR: Android NDK not found! Install an NDK and set ANDROID_NDK_HOME" >&2
    exit 1
fi

# Absolute before the script changes directory: --output is relative to the caller's.
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
AAR="$OUTPUT_DIR/navia-pt.aar"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

TARGETS=""
for abi in $ABIS; do
    TARGETS="${TARGETS:+$TARGETS,}$(go_target "$abi")"
done

# gomobile records the directory of the module it binds in the library's build info, so bind from
# a copy in the temporary directory: the builder's home directory must not ship (the verify script
# checks it).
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

LDFLAGS="-s -w -checklinkname=0 -extldflags=-Wl,-z,max-page-size=16384,-z,separate-loadable-segments"

# Into a fresh directory, then moved: a leftover AAR must not satisfy the checks below.
echo -e "${YELLOW}gomobile bind -target $TARGETS...${NC}"
gomobile bind \
    -target "$TARGETS" \
    -androidapi "$ANDROID_PLATFORM" \
    -javapkg "$JAVA_PACKAGE" \
    -trimpath \
    -ldflags "$LDFLAGS" \
    -o "$WORK_DIR/navia-pt.aar" \
    .
if [ ! -f "$WORK_DIR/navia-pt.aar" ]; then
    echo "ERROR: gomobile bind did not produce navia-pt.aar" >&2
    exit 1
fi

mkdir -p "$WORK_DIR/aar"
unzip -q "$WORK_DIR/navia-pt.aar" -d "$WORK_DIR/aar"
for abi in $ABIS; do
    LIB="$WORK_DIR/aar/jni/$abi/libgojni.so"
    if [ ! -f "$LIB" ]; then
        echo "ERROR: the AAR has no jni/$abi/libgojni.so" >&2
        exit 1
    fi
    "$SCRIPT_DIR/verify-pt-android-lib.sh" "$LIB" "$abi"
    echo "  $abi: $(wc -c < "$LIB" | tr -d ' ') bytes raw, $(gzip -9 -c "$LIB" | wc -c | tr -d ' ') bytes gzipped"
done

rm -f "$AAR"
mv "$WORK_DIR/navia-pt.aar" "$AAR"

echo -e "${GREEN}✅ go-pt built for Android${NC}"
echo "AAR: $AAR ($(wc -c < "$AAR" | tr -d ' ') bytes)"
