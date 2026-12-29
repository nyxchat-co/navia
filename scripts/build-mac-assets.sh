#!/bin/bash

# Builds and tests the macOS and iOS files of a release on a Mac, for the checked-out commit, which
# must be clean and on origin/main: navia_coreFFI, navia_torFFI and NaviaPT as XCFramework zips with
# their checksums and the Swift bindings, and the navia-natives and navia-call zips of macos-arm64
# and macos-x64. Beside them it writes COMMIT, TESTED (the macOS platforms whose natives were run) and
# SHA256SUMS. scripts/publish-mac-assets.sh uploads the folder; the Release and Publish workflow takes
# these files from there.
#
# Usage: scripts/build-mac-assets.sh [--output DIR] [--skip-x64-tests] [--dry-run]
#
#   --output DIR       where the files go (default desktop/dist/mac-assets); a folder that is not empty
#                      must be one this script made, and is emptied first
#   --dry-run          build a commit that is not on origin/main; the folder cannot be published
#   --skip-x64-tests   do not run the macos-x64 natives: they need Rosetta and an x64 JDK 17
#                      (NAVIA_X64_JAVA_HOME, else /usr/libexec/java_home -a x86_64). The release then
#                      refuses the files unless it is told to take them untested.
#
# Needs an Apple silicon Mac with Xcode and an iPhone simulator, rustup, Go, a JDK 17, jq and python3.
# Rust and Go are used at the versions CI pins.

set -euo pipefail

NAVIA_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT_DIR="$NAVIA_ROOT/desktop/dist/mac-assets"
MARKER=.build-mac-assets
X64_TESTS=true
DRY_RUN=false

while [ $# -gt 0 ]; do
    case "$1" in
        --output)
            [ $# -ge 2 ] && [ -n "$2" ] || { echo "ERROR: --output needs a value" >&2; exit 2; }
            case "$2" in /*) OUTPUT_DIR="$2" ;; *) OUTPUT_DIR="$PWD/$2" ;; esac
            shift 2 ;;
        --skip-x64-tests) X64_TESTS=false; shift ;;
        --dry-run) DRY_RUN=true; shift ;;
        --help|-h) sed -n '3,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "ERROR: unknown argument $1" >&2; exit 2 ;;
    esac
done

fail() {
    echo "ERROR: $1" >&2
    exit 1
}

is_jdk17() {
    [[ "$("$1" -version 2>&1)" == *'version "17'* ]]
}

cd "$NAVIA_ROOT"
if [ -e "$OUTPUT_DIR" ] && [ ! -f "$OUTPUT_DIR/$MARKER" ]; then
    [ -d "$OUTPUT_DIR" ] && [ -z "$(ls -A "$OUTPUT_DIR")" ] || fail "$OUTPUT_DIR exists and this script did not make it"
fi
[ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ] || fail "needs an Apple silicon Mac"
for tool in git cargo rustup go jq python3 xcodebuild swift; do
    command -v "$tool" >/dev/null || fail "$tool not found"
done
is_jdk17 "${JAVA_HOME:+$JAVA_HOME/bin/}java" || fail "needs a JDK 17 (JAVA_HOME, else java on the PATH)"
[ -z "$(git status --porcelain)" ] || fail "the working tree is not clean"
COMMIT=$(git rev-parse HEAD)
if [ "$DRY_RUN" = false ]; then
    git fetch -q origin main
    git merge-base --is-ancestor "$COMMIT" FETCH_HEAD || fail "$COMMIT is not on origin/main"
fi
if [ "$X64_TESTS" = true ]; then
    X64_JAVA_HOME="${NAVIA_X64_JAVA_HOME:-$(/usr/libexec/java_home -F -a x86_64 -v 17 2>/dev/null || true)}"
    arch -x86_64 /usr/bin/true 2>/dev/null && is_jdk17 "$X64_JAVA_HOME/bin/java" \
        || fail "the macos-x64 tests need Rosetta and an x64 JDK 17; install them or pass --skip-x64-tests"
fi

RUSTUP_TOOLCHAIN=$(sed -n 's/^ *toolchain: //p' .github/actions/setup-rust-env/action.yml)
GOTOOLCHAIN="go$(awk '$1 == "go" { print $2 }' go-pt/go.mod)"
export RUSTUP_TOOLCHAIN GOTOOLCHAIN
VERSION=$(grep -E '^version = ' rust/navia-core/Cargo.toml | cut -d'"' -f2)

echo "Mac assets of $COMMIT, version $VERSION"
xcodebuild -version
rustc --version
go version

rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"
touch "$OUTPUT_DIR/$MARKER"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

step() {
    echo
    echo "=== $* (at ${SECONDS}s)"
    "$@"
}

step scripts/test-hide-bundled-sqlite.sh
step scripts/build-xcframework.sh
step scripts/verify-no-sqlite-symbols.sh ios/build/navia_coreFFI.xcframework/ios-arm64/libnavia_core.a ios/build/navia_coreFFI.xcframework/ios-arm64-simulator/libnavia_core.a
step scripts/test-verify-tor-ios-framework.sh
step scripts/build-tor-xcframework.sh
step scripts/build-pt-ios.sh
step scripts/check-swift-bindings.sh
step scripts/test-spm-smoke.sh
cp ios/build/navia_coreFFI.xcframework.zip ios/build/navia_coreFFI.xcframework.zip.checksum ios/build/navia_core.swift \
    ios/build/navia_torFFI.xcframework.zip ios/build/navia_torFFI.xcframework.zip.checksum ios/build/navia_tor.swift \
    go-pt/build/ios/NaviaPT.xcframework.zip go-pt/build/ios/NaviaPT.xcframework.zip.checksum "$OUTPUT_DIR/"

for platform in macos-arm64:aarch64-apple-darwin macos-x64:x86_64-apple-darwin; do
    target=${platform#*:} platform=${platform%:*}
    step scripts/build-for-desktop.sh --target "$target" --output "$OUTPUT_DIR"
    step scripts/verify-desktop-natives.sh "$platform" "$OUTPUT_DIR/navia-natives-$platform-$VERSION.zip"
    step scripts/build-for-desktop.sh --call --target "$target" --output "$OUTPUT_DIR"
    step scripts/verify-desktop-natives.sh "$platform" "$OUTPUT_DIR/navia-call-$platform-$VERSION.zip"
done

# The release takes its jar from the Linux build; this one is only for the tests here.
step scripts/build-for-desktop.sh --jar --no-natives --output "$WORK/jar"
step scripts/test-desktop-natives.sh macos-arm64 "$OUTPUT_DIR" "$WORK/jar"
echo macos-arm64 > "$OUTPUT_DIR/TESTED"
if [ "$X64_TESTS" = true ]; then
    JAVA_HOME="$X64_JAVA_HOME" step scripts/test-desktop-natives.sh macos-x64 "$OUTPUT_DIR" "$WORK/jar"
    echo macos-x64 >> "$OUTPUT_DIR/TESTED"
else
    echo "WARNING: the macos-x64 natives were not run (--skip-x64-tests)"
fi

# No file may name the home folder of whoever built it.
mkdir "$WORK/unpacked"
for zip in "$OUTPUT_DIR"/*.zip; do
    unzip -q "$zip" -d "$WORK/unpacked/$(basename "$zip" .zip)"
done
if NAMED=$(grep -rlaF "$HOME/" "$WORK/unpacked"); then
    fail "these files contain the builder's home folder:"$'\n'"$NAMED"
elif [ $? -ne 1 ]; then
    fail "could not search the built files for the builder's home folder"
fi

[ -z "$(git status --porcelain)" ] || fail "the build changed the working tree"
echo "$COMMIT" > "$OUTPUT_DIR/COMMIT"
(cd "$OUTPUT_DIR" && shasum -a 256 -- * > "$WORK/SHA256SUMS")
mv "$WORK/SHA256SUMS" "$OUTPUT_DIR/"
scripts/verify-mac-assets.sh "$OUTPUT_DIR" "$COMMIT" "$VERSION"
if [ "$DRY_RUN" = true ]; then
    mv "$OUTPUT_DIR/COMMIT" "$OUTPUT_DIR/DRY-RUN"
    echo "Dry run of $COMMIT: these files cannot be published"
fi
echo "Done in ${SECONDS}s: $OUTPUT_DIR"
