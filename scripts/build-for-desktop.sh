#!/bin/bash

# Builds navia for the desktop apps (JVM on macOS, Windows and Linux). Two release artefacts:
#
#   navia-natives-<os>-<arch>-<version>.zip   libnavia_core and libnavia_tor (navia-core and the Tor
#                                             client), the pluggable-transport child process nyx-pt
#                                             (go-pt/cmd/nyx-pt), SHA256SUMS of the files, and the
#                                             licence texts. Flat: JNA loads the libraries by path.
#                                             A .sha256 file sits beside the zip.
#   navia-desktop-<version>.jar               the UniFFI Kotlin classes of navia_core and navia_tor
#                                             (uniffi.navia_core, uniffi.navia_tor) for the JVM; the
#                                             same on every OS, so one host builds it (--jar)
#
# With --call the same script builds the call library instead (rust-call, navia_call: 1:1 and group calls),
# which is released apart from the two above because it carries libwebrtc and is several times their size:
#
#   navia-call-<os>-<arch>-<version>.zip      libnavia_call, SHA256SUMS of the files, the licence texts
#                                             (LICENSE, THIRD_PARTY_NOTICES.md and the libwebrtc LICENSE.md).
#                                             A .sha256 file sits beside the zip.
#   navia-call-<version>.jar                  the UniFFI Kotlin classes of navia_call (uniffi.navia_call)
#
# It downloads the pinned crates and the pinned libwebrtc of the target (rust-call/scripts/vendor.sh, every
# download checked against a SHA-256), so it needs curl, unzip, patch and shasum as well.
#
# Targets (--target, default the host's):
#
#   aarch64-apple-darwin      macos-arm64      libnavia_core.dylib   libnavia_tor.dylib   nyx-pt
#   x86_64-apple-darwin       macos-x64        libnavia_core.dylib   libnavia_tor.dylib   nyx-pt
#   x86_64-pc-windows-msvc    windows-x64      navia_core.dll        navia_tor.dll        nyx-pt.exe
#   x86_64-unknown-linux-gnu  linux-x64        libnavia_core.so      libnavia_tor.so      nyx-pt
#   aarch64-unknown-linux-gnu linux-arm64      libnavia_core.so      libnavia_tor.so      nyx-pt
#
# A target that is not the host's is cross-compiled: x86_64 macOS on Apple Silicon needs only the
# Rust target; Linux arm64 on x86_64 Linux needs gcc-aarch64-linux-gnu. nyx-pt is plain Go with
# cgo off, so it cross-compiles everywhere.
#
# The Kotlin bindings are generated from the unstripped host library of the target being built, with
# navia-core's uniffi-bindgen in library mode (the same as scripts/build-tor-for-android.sh), so run
# --jar on Linux or macOS. Every target's library carries the same UniFFI checksums.
#
# Licences: nyx-pt links the Snowflake and webtunnel clients and nothing else; there is no obfs4,
# meek or Lyrebird (scripts/check-pt-licenses.sh enforces it, THIRD_PARTY_NOTICES.md lists the
# crates of every desktop target).
#
# Usage: scripts/build-for-desktop.sh [--call] [--target TRIPLE] [--output DIR] [--version X.Y.Z] [--jar] [--no-natives]
#
#   --call           build the call library and its jar instead of the natives and their jar
#   --output DIR     where the artefacts go (default desktop/dist)
#   --version X.Y.Z  the version in the file names (default: rust/navia-core/Cargo.toml)
#   --jar            also build navia-desktop-<version>.jar, or navia-call-<version>.jar with --call (needs a JDK
#                    and the Gradle wrapper of android/)
#   --no-natives     with --jar: build only the jar (the libraries are still built, for the bindings)
#
# Honours CARGO_TARGET_DIR, CARGO_BUILD_JOBS, SOURCE_DATE_EPOCH (file times in the zip; default 1980-01-01),
# MACOSX_DEPLOYMENT_TARGET (default 12.0) and GRADLE (default android/gradlew).
# With CARGO_NET_OFFLINE=true cargo builds from the fetched dependencies only.

set -euo pipefail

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
RUST_DIR="$NAVIA_ROOT/rust"
TOR_DIR="$NAVIA_ROOT/rust-tor"
CALL_DIR="$NAVIA_ROOT/rust-call"
GO_DIR="$NAVIA_ROOT/go-pt"
DESKTOP_DIR="$NAVIA_ROOT/desktop"
OUTPUT_DIR="$DESKTOP_DIR/dist"

HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
TARGET="$HOST_TRIPLE"
VERSION=""
BUILD_JAR="false"
BUILD_NATIVES="true"
CALL="false"

while [ $# -gt 0 ]; do
    case "$1" in
        --target|--output|--version)
            [ $# -ge 2 ] || { echo "ERROR: $1 needs a value" >&2; exit 2; }
            case "$1" in
                --target) TARGET="$2" ;;
                --output) OUTPUT_DIR="$2" ;;
                --version) VERSION="$2" ;;
            esac
            shift 2
            ;;
        --call) CALL="true"; shift ;;
        --jar) BUILD_JAR="true"; shift ;;
        --no-natives) BUILD_NATIVES="false"; shift ;;
        --help|-h)
            sed -n '3,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "ERROR: unknown argument $1" >&2; exit 2 ;;
    esac
done

if [ "$BUILD_NATIVES" = "false" ] && [ "$BUILD_JAR" = "false" ]; then
    echo "ERROR: --no-natives needs --jar" >&2
    exit 2
fi

case "$TARGET" in
    aarch64-apple-darwin)      PLATFORM="macos-arm64";   GOOS="darwin";  GOARCH="arm64"; PREFIX="lib"; SUFFIX="dylib"; EXE=""; WEBRTC="mac-arm64" ;;
    x86_64-apple-darwin)       PLATFORM="macos-x64";     GOOS="darwin";  GOARCH="amd64"; PREFIX="lib"; SUFFIX="dylib"; EXE=""; WEBRTC="mac-x64" ;;
    x86_64-pc-windows-msvc)    PLATFORM="windows-x64";   GOOS="windows"; GOARCH="amd64"; PREFIX="";    SUFFIX="dll";   EXE=".exe"; WEBRTC="win-x64" ;;
    x86_64-unknown-linux-gnu)  PLATFORM="linux-x64";     GOOS="linux";   GOARCH="amd64"; PREFIX="lib"; SUFFIX="so";    EXE=""; WEBRTC="linux-x64" ;;
    aarch64-unknown-linux-gnu) PLATFORM="linux-arm64";   GOOS="linux";   GOARCH="arm64"; PREFIX="lib"; SUFFIX="so";    EXE=""; WEBRTC="linux-arm64" ;;
    *) echo "ERROR: unsupported target $TARGET (see --help)" >&2; exit 2 ;;
esac

if [ -z "$VERSION" ]; then
    VERSION="$(grep -E '^version = ' "$RUST_DIR/navia-core/Cargo.toml" | head -1 | cut -d'"' -f2)"
fi
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: version '$VERSION' is not X.Y.Z" >&2; exit 2; }

for tool in cargo go; do
    [ "$CALL" = "true" ] && [ "$tool" = "go" ] && continue
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool not found" >&2; exit 1; }
done
PYTHON="$(command -v python3 || command -v python || true)"
[ -n "$PYTHON" ] || { echo "ERROR: python3 not found" >&2; exit 1; }

# Windows paths for the tools that are not MSYS programs (python, gradle, java).
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

# cargo resolves a relative CARGO_TARGET_DIR against its working directory and this script changes
# directory, so pin it to the caller's.
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case "$CARGO_TARGET_DIR" in
        /*|[A-Za-z]:*) ;;
        *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
    esac
    export CARGO_TARGET_DIR
    CORE_TARGET_DIR="$CARGO_TARGET_DIR"
    TOR_TARGET_DIR="$CARGO_TARGET_DIR"
    CALL_TARGET_DIR="$CARGO_TARGET_DIR"
else
    CORE_TARGET_DIR="$RUST_DIR/target"
    TOR_TARGET_DIR="$TOR_DIR/target"
    CALL_TARGET_DIR="$CALL_DIR/target"
fi

if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx "$TARGET"; then
    echo -e "${YELLOW}Installing Rust target $TARGET...${NC}"
    rustup target add "$TARGET"
fi

case "$TARGET" in
    *-apple-darwin) export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}" ;;
esac

# Linux arm64 from an x86_64 Linux host: the cross gcc links and compiles the C of the dependencies.
STRIP_TOOL="strip"
if [ "$TARGET" = "aarch64-unknown-linux-gnu" ] && [ "$HOST_TRIPLE" != "$TARGET" ]; then
    command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 \
        || { echo "ERROR: aarch64-linux-gnu-gcc not found (apt install gcc-aarch64-linux-gnu)" >&2; exit 1; }
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}"
    export CC_aarch64_unknown_linux_gnu="${CC_aarch64_unknown_linux_gnu:-aarch64-linux-gnu-gcc}"
    export AR_aarch64_unknown_linux_gnu="${AR_aarch64_unknown_linux_gnu:-aarch64-linux-gnu-ar}"
    STRIP_TOOL="aarch64-linux-gnu-strip"
fi

# No builder path in the binaries.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$(native_path "$NAVIA_ROOT")=/navia --remap-path-prefix=$(native_path "${CARGO_HOME:-$HOME/.cargo}")=/cargo"

# uniffi-bindgen's library mode reads the UniFFI metadata from the library's symbol table, which
# strip removes. With --jar the libraries keep their symbols until the bindings are generated, and
# are stripped afterwards; without it cargo strips them.
if [ "$BUILD_JAR" = "true" ]; then
    export CARGO_PROFILE_RELEASE_STRIP=debuginfo
else
    export CARGO_PROFILE_RELEASE_STRIP=symbols
fi

# Zips $1 (a directory of files) into $2: SHA256SUMS of the files inside, then a deterministic zip with sorted names,
# a fixed time and no extra fields, and a .sha256 file beside it.
pack_zip() {
    local stage="$1" zip="$2"
    rm -f "$zip" "$zip.sha256"
    "$PYTHON" -I - "$(native_path "$stage")" "$(native_path "$zip")" "${SOURCE_DATE_EPOCH:-315532800}" <<'PY'
import hashlib, os, sys, time, zipfile

stage, zip_path, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
names = sorted(os.listdir(stage))
sums = ""
for name in names:
    with open(os.path.join(stage, name), "rb") as f:
        sums += "{}  {}\n".format(hashlib.sha256(f.read()).hexdigest(), name)
with open(os.path.join(stage, "SHA256SUMS"), "w", newline="\n") as f:
    f.write(sums)
stamp = time.gmtime(max(epoch, 315532800))[:6]
with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name in sorted(os.listdir(stage)):
        path = os.path.join(stage, name)
        info = zipfile.ZipInfo(name, stamp)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        runnable = name.startswith("nyx-pt") or name.endswith((".so", ".dylib", ".dll"))
        info.external_attr = (0o755 if runnable else 0o644) << 16
        with open(path, "rb") as f:
            z.writestr(info, f.read())
with open(zip_path, "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
with open(zip_path + ".sha256", "w", newline="\n") as f:
    f.write("{}  {}\n".format(digest, os.path.basename(zip_path)))
PY
}

# Strips the libraries of a --jar build, which kept their symbols for the bindings. A macOS library also
# gets a neutral install name: the linker records the path it wrote to, which names the builder's folders,
# and JNA loads by path.
strip_libs() {
    if [ "$BUILD_JAR" = "true" ] && [ "$SUFFIX" = "so" ]; then
        "$STRIP_TOOL" --strip-unneeded "$@"
    elif [ "$SUFFIX" = "dylib" ]; then
        local lib
        if [ "$BUILD_JAR" = "true" ]; then strip -x "$@"; fi
        for lib in "$@"; do
            install_name_tool -id "@rpath/$(basename "$lib")" "$lib"
        done
        # Both invalidate the linker's ad-hoc signature, which arm64 macOS requires.
        codesign --force --sign - "$@"
        codesign --verify "$@"
    fi
}

if [ "$CALL" = "true" ]; then
    CALL_LIB="$CALL_TARGET_DIR/$TARGET/release/${PREFIX}navia_call.$SUFFIX"
    echo -e "${GREEN}Building navia-call for desktop ($PLATFORM, $TARGET), version $VERSION${NC}"

    # The libwebrtc build for Windows is linked against the static C runtime (/MT), so the whole library is.
    case "$TARGET" in
        *-windows-msvc) export RUSTFLAGS="$RUSTFLAGS -C target-feature=+crt-static" ;;
    esac

    # libwebrtc's screen capturer needs GLib and GIO, which rust-call/build.rs links on Linux. An arm64 library built
    # on an x86_64 host has no arm64 GLib to link against, so it links empty stand-ins with the same names; the real
    # libraries are found where the library runs.
    if [ "$TARGET" = "aarch64-unknown-linux-gnu" ] && [ "$HOST_TRIPLE" != "$TARGET" ]; then
        GLIB_STUBS="$CALL_TARGET_DIR/glib-stubs"
        mkdir -p "$GLIB_STUBS"
        for lib in glib-2.0 gobject-2.0 gio-2.0; do
            aarch64-linux-gnu-gcc -shared -nostdlib -x c /dev/null -Wl,-soname,"lib$lib.so.0" -o "$GLIB_STUBS/lib$lib.so"
        done
        export NAVIA_GLIB_LIBDIR="$GLIB_STUBS"
    fi

    echo -e "${YELLOW}Fetching the pinned crates and the libwebrtc of $WEBRTC...${NC}"
    "$CALL_DIR/scripts/vendor.sh" --platform "$WEBRTC"
    echo -e "${YELLOW}Building navia_call...${NC}"
    (cd "$CALL_DIR" && cargo build --locked --release --lib --target "$TARGET")
    [ -f "$CALL_LIB" ] || { echo "ERROR: $CALL_LIB was not built" >&2; exit 1; }

    if [ "$BUILD_JAR" = "true" ]; then
        BINDINGS_DIR="$DESKTOP_DIR/build/bindings-call"
        rm -rf "$BINDINGS_DIR"
        mkdir -p "$BINDINGS_DIR"
        echo -e "${YELLOW}Generating Kotlin bindings...${NC}"
        (cd "$CALL_DIR" && cargo run --locked --manifest-path "$RUST_DIR/navia-core/Cargo.toml" --features cli --bin uniffi-bindgen -- generate \
            --library "$CALL_LIB" --language kotlin --no-format --out-dir "$BINDINGS_DIR")
        [ -f "$BINDINGS_DIR/uniffi/navia_call/navia_call.kt" ] \
            || { echo "ERROR: uniffi-bindgen did not generate uniffi/navia_call/navia_call.kt" >&2; exit 1; }

        echo -e "${YELLOW}Building navia-call-$VERSION.jar...${NC}"
        GRADLE="${GRADLE:-$NAVIA_ROOT/android/gradlew}"
        "$GRADLE" -p "$(native_path "$DESKTOP_DIR")" jar --no-daemon --quiet \
            "-Pnavia.bindings=$(native_path "$BINDINGS_DIR")" "-Pnavia.version=$VERSION" "-Pnavia.artifact=navia-call"
        JAR="$DESKTOP_DIR/build/libs/navia-call-$VERSION.jar"
        [ -f "$JAR" ] || { echo "ERROR: gradle did not produce $JAR" >&2; exit 1; }
        JAR_LIST="$(unzip -l "$JAR")"
        grep -q "uniffi/navia_call/" <<< "$JAR_LIST" || { echo "ERROR: the jar has no uniffi/navia_call classes" >&2; exit 1; }
        cp "$JAR" "$OUTPUT_DIR/navia-call-$VERSION.jar"
        echo "Jar:     $OUTPUT_DIR/navia-call-$VERSION.jar"
    fi

    if [ "$BUILD_NATIVES" = "true" ]; then
        STAGE="$(mktemp -d)"
        trap 'rm -rf "$STAGE"' EXIT
        cp "$CALL_LIB" "$STAGE/"
        strip_libs "$STAGE/$(basename "$CALL_LIB")"
        cp "$NAVIA_ROOT/LICENSE" "$STAGE/LICENSE"
        cp "$NAVIA_ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/THIRD_PARTY_NOTICES.md"
        cp "$CALL_DIR/vendor/webrtc/current/LICENSE.md" "$STAGE/libwebrtc-LICENSE.md"
        ZIP="$OUTPUT_DIR/navia-call-$PLATFORM-$VERSION.zip"
        pack_zip "$STAGE" "$ZIP"
        echo -e "${GREEN}✅ navia-call built for $PLATFORM${NC}"
        echo "Library: $ZIP ($(wc -c < "$ZIP" | tr -d ' ') bytes)"
        echo "Sum:     $ZIP.sha256"
    fi
    exit 0
fi

CORE_LIB="$CORE_TARGET_DIR/$TARGET/release/${PREFIX}navia_core.$SUFFIX"
TOR_LIB="$TOR_TARGET_DIR/$TARGET/release/${PREFIX}navia_tor.$SUFFIX"

echo -e "${GREEN}Building navia for desktop ($PLATFORM, $TARGET), version $VERSION${NC}"

# OpenSSL linked statically on Linux (see the vendored-openssl feature of navia-core); this needs
# perl and make, which every Linux builder has.
CORE_FEATURES=()
case "$TARGET" in
    *-linux-gnu) CORE_FEATURES=(--features vendored-openssl) ;;
esac

echo -e "${YELLOW}Building navia_core...${NC}"
(cd "$RUST_DIR" && cargo build --locked --release -p navia-core ${CORE_FEATURES[@]+"${CORE_FEATURES[@]}"} --target "$TARGET")
echo -e "${YELLOW}Building navia_tor...${NC}"
(cd "$TOR_DIR" && cargo build --locked --release --lib --target "$TARGET")
for lib in "$CORE_LIB" "$TOR_LIB"; do
    [ -f "$lib" ] || { echo "ERROR: $lib was not built" >&2; exit 1; }
done

if [ "$BUILD_JAR" = "true" ]; then
    BINDINGS_DIR="$DESKTOP_DIR/build/bindings"
    rm -rf "$BINDINGS_DIR"
    mkdir -p "$BINDINGS_DIR"
    echo -e "${YELLOW}Generating Kotlin bindings...${NC}"
    BINDGEN_MANIFEST="$RUST_DIR/navia-core/Cargo.toml"
    # From each crate's own workspace: library mode finds a crate's package through the
    # `cargo metadata` of the working directory, and finds no navia_tor in navia-core's.
    (cd "$RUST_DIR/navia-core" && cargo run --locked --manifest-path "$BINDGEN_MANIFEST" --features cli --bin uniffi-bindgen -- generate \
        --library "$CORE_LIB" --language kotlin --no-format --out-dir "$BINDINGS_DIR")
    (cd "$TOR_DIR" && cargo run --locked --manifest-path "$BINDGEN_MANIFEST" --features cli --bin uniffi-bindgen -- generate \
        --library "$TOR_LIB" --language kotlin --no-format --out-dir "$BINDINGS_DIR")
    for pkg in navia_core navia_tor; do
        [ -f "$BINDINGS_DIR/uniffi/$pkg/$pkg.kt" ] \
            || { echo "ERROR: uniffi-bindgen did not generate uniffi/$pkg/$pkg.kt" >&2; exit 1; }
    done

    echo -e "${YELLOW}Building navia-desktop-$VERSION.jar...${NC}"
    GRADLE="${GRADLE:-$NAVIA_ROOT/android/gradlew}"
    "$GRADLE" -p "$(native_path "$DESKTOP_DIR")" jar --no-daemon --quiet \
        "-Pnavia.bindings=$(native_path "$BINDINGS_DIR")" "-Pnavia.version=$VERSION"
    JAR="$DESKTOP_DIR/build/libs/navia-desktop-$VERSION.jar"
    [ -f "$JAR" ] || { echo "ERROR: gradle did not produce $JAR" >&2; exit 1; }
    # a variable, not a pipe: grep -q ends early and pipefail would count unzip's SIGPIPE as a failure
    JAR_LIST="$(unzip -l "$JAR")"
    for pkg in navia_core navia_tor; do
        grep -q "uniffi/$pkg/" <<< "$JAR_LIST" || { echo "ERROR: the jar has no uniffi/$pkg classes" >&2; exit 1; }
    done
    cp "$JAR" "$OUTPUT_DIR/navia-desktop-$VERSION.jar"
    echo "Jar:     $OUTPUT_DIR/navia-desktop-$VERSION.jar"
fi

if [ "$BUILD_NATIVES" = "false" ]; then
    echo -e "${GREEN}Done${NC}"
    exit 0
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

cp "$CORE_LIB" "$STAGE/"
cp "$TOR_LIB" "$STAGE/"
strip_libs "$STAGE/$(basename "$CORE_LIB")" "$STAGE/$(basename "$TOR_LIB")"

echo -e "${YELLOW}Building nyx-pt ($GOOS/$GOARCH)...${NC}"
(cd "$GO_DIR" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$STAGE/nyx-pt$EXE" ./cmd/nyx-pt)

cp "$NAVIA_ROOT/LICENSE" "$STAGE/LICENSE"
cp "$NAVIA_ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/THIRD_PARTY_NOTICES.md"
cp "$GO_DIR/LICENSES.md" "$STAGE/go-pt-LICENSES.md"
cp "$GO_DIR/LICENSE-TEXTS.txt" "$STAGE/go-pt-LICENSE-TEXTS.txt"

ZIP="$OUTPUT_DIR/navia-natives-$PLATFORM-$VERSION.zip"
pack_zip "$STAGE" "$ZIP"

echo -e "${GREEN}✅ navia natives built for $PLATFORM${NC}"
echo "Natives: $ZIP ($(wc -c < "$ZIP" | tr -d ' ') bytes)"
echo "Sum:     $ZIP.sha256"
