#!/bin/bash

# android/jvm-tests against the artefacts the release ships, not against a build of the sources:
# RatchetVectorTest (ratchet-v3.json through the jar's navia_core bindings), the navia_tor bindings,
# the interop driver, nyx-pt, and the tor-socks OkHttp test (it needs a running navia-tor listener
# from the environment, so it skips without one; it is compiled and started on each OS). On macOS it also
# loads libnavia_call from the call zip in the same folder.
#
# Usage: scripts/test-desktop-natives.sh <platform> <dir of the natives zip and its .sha256> <dir of navia-desktop-<version>.jar>
#
# Needs a JDK for the CPU of the natives (JAVA_HOME), and python3.

set -euo pipefail

[ $# -eq 3 ] || { echo "usage: $0 <platform> <zip-dir> <jar-dir>" >&2; exit 2; }
PLATFORM="$1"
ZIP_DIR="$(cd "$2" && pwd)"
JAR_DIR="$(cd "$3" && pwd)"
ANDROID_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../android" && pwd)"
EXE=""
case "$PLATFORM" in windows-*) EXE=".exe" ;; esac

# absolute, in the form the JVM takes on every OS (D:/a/... on Windows)
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}
if command -v sha256sum >/dev/null; then SUM="sha256sum -c"; else SUM="shasum -a 256 -c"; fi
PYTHON=$(command -v python3 || command -v python)

NATIVES="$(mktemp -d)"
trap 'rm -rf "$NATIVES"' EXIT

# The zip as the release ships it: its own checksum, then the checksums inside it.
(cd "$ZIP_DIR" && $SUM navia-natives-"$PLATFORM"-*.zip.sha256)
"$PYTHON" -I -m zipfile -e "$(native_path "$(ls "$ZIP_DIR"/navia-natives-"$PLATFORM"-*.zip)")" "$(native_path "$NATIVES")"
cd "$NATIVES"
$SUM SHA256SUMS
ls -la
for f in libnavia_core.* libnavia_tor.* navia_core.* navia_tor.* nyx-pt*; do
    if [ -f "$f" ]; then chmod +x "$f"; fi
done
test -f "nyx-pt$EXE"

# Nothing else here loads the call library: the system must at least accept its signature and load it.
case "$PLATFORM" in
    macos-*)
        ARCH=arm64
        [ "$PLATFORM" != macos-x64 ] || ARCH=x86_64
        (cd "$ZIP_DIR" && $SUM navia-call-"$PLATFORM"-*.zip.sha256)
        "$PYTHON" -I -m zipfile -e "$(ls "$ZIP_DIR"/navia-call-"$PLATFORM"-*.zip)" call
        codesign --verify call/libnavia_call.dylib
        arch -"$ARCH" /usr/bin/python3 -I -c 'import ctypes, sys; ctypes.CDLL(sys.argv[1])' "$PWD/call/libnavia_call.dylib"
        ;;
esac

# nyx-pt prints its ports and ends with its stdin
out=$(printf '' | "./nyx-pt$EXE")
echo "$out"
grep -Eq '^\{"v":1,"snowflake":[0-9]+,"webtunnel":[0-9]+\}$' <<< "$(tr -d '\r' <<< "$out")"

JAR=$(ls "$JAR_DIR"/navia-desktop-*.jar | head -1)
cd "$ANDROID_DIR"
# --rerun-tasks: a second platform on the same machine must run the tests again
./gradlew -p jvm-tests test interopSmoke --no-daemon --rerun-tasks \
    "-Pnavia.desktopJar=$(native_path "$JAR")" "-Pnavia.natives=$(native_path "$NATIVES")"
./gradlew -p jvm-tests/tor-socks test --no-daemon --rerun-tasks
