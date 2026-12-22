#!/usr/bin/env bash
# Prepares everything cargo needs that is not on crates.io as-is, every download checked against a pinned SHA-256:
#   - vendor/<crate>: livekit 0.13.0, libwebrtc 0.5.0 and webrtc-sys 0.4.0 from crates.io, patches/*.patch applied;
#   - vendor/webrtc/current: the prebuilt libwebrtc `webrtc-a6e4448` (webrtc-sdk/webrtc m150_release) for this host,
#     which .cargo/config.toml hands to webrtc-sys-build as LK_CUSTOM_WEBRTC, so its own unchecked download never runs.
# Run it once before any cargo command in this directory. It starts from scratch each time.
#
#   vendor.sh                     the libwebrtc of this host
#   vendor.sh --platform NAME     the libwebrtc of NAME (mac-arm64, mac-x64, linux-x64, linux-arm64, win-x64), for a cross build
#   vendor.sh --crates-only       stop after the crates: enough for `cargo metadata` (the third-party notices)
set -euo pipefail
cd "$(dirname "$0")/.."

TAG=webrtc-a6e4448
CRATES="webrtc-sys-0.4.0 libwebrtc-0.5.0 livekit-0.13.0"
sum_of() {
  case "$1" in
    webrtc-sys-0.4.0) echo 18083241b90ba273fb00d16629897f0dffb5614b5cc7e0a2f9efe4e628d4799b ;;
    libwebrtc-0.5.0) echo 43f12fcb6710cb7c0bbe86c016d1bd81a05197a8174dad3a2f8b37c2cbdb1aa0 ;;
    livekit-0.13.0) echo f165c34523d3ce90c548da82a3cea4f8380524c6758bf9d84b4b4fa3b7e02398 ;;
    mac-arm64) echo 60a360bf5789ba95d3291b5f6686c4356cf64592f4bd41373ee59c6f45044546 ;;
    mac-x64) echo 201fcf2792e0a76bb8a33d3d64f455fbb1984b1da48dadb3ae812352966f229a ;;
    linux-x64) echo f132b5744dc5b3d0a4a5cf5e06b8331a0a71fc955e73901cacb9f0ca027031fa ;;
    linux-arm64) echo a64d2f14e125e51ceb7a855527401df0d3fce21772c67e2aef95afff0caebdf3 ;;
    win-x64) echo 464c2aff2ff84f78e08c205a21cff82ef093a2532cf0bd800bb34347a0f0360c ;;
    win-arm64) echo c261d5a05b6f9ae0daca9dcfd2e55cf64ea34a013f452c14f923c71c9120c030 ;;
    *) echo "no pinned hash for $1" >&2; exit 1 ;;
  esac
}
check_sum() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c -; else sha256sum -c -; fi
}
fetch() { # url file name-in-sum_of
  curl -fsSL "$1" -o "$2"
  echo "$(sum_of "$3")  $2" | check_sum >/dev/null || { echo "SHA-256 mismatch: $2" >&2; exit 1; }
}

rm -rf vendor
mkdir -p vendor/.dl vendor/webrtc
for crate in $CRATES; do
  fetch "https://static.crates.io/crates/${crate%-*}/$crate.crate" "vendor/.dl/$crate.crate" "$crate"
  tar -xzf "vendor/.dl/$crate.crate" -C vendor
  patch -s --fuzz=0 --forward -p1 -d "vendor/$crate" < "patches/$crate.patch"
done
if [ "${1:-}" = "--crates-only" ]; then
  rm -rf vendor/.dl
  exit 0
fi

if [ "${1:-}" = "--platform" ]; then
  TRIPLE="${2:?--platform needs a name}"
else
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) TRIPLE=mac-arm64 ;;
    Darwin-x86_64) TRIPLE=mac-x64 ;;
    Linux-x86_64) TRIPLE=linux-x64 ;;
    Linux-aarch64) TRIPLE=linux-arm64 ;;
    MINGW*-x86_64 | MSYS*-x86_64) TRIPLE=win-x64 ;;
    *) echo "no libwebrtc build pinned for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
fi

fetch "https://github.com/livekit/rust-sdks/releases/download/$TAG/webrtc-$TRIPLE-release.zip" \
  "vendor/.dl/webrtc.zip" "$TRIPLE"
"$(command -v python3 || command -v python)" -I -m zipfile -e vendor/.dl/webrtc.zip vendor/webrtc
mv "vendor/webrtc/$TRIPLE-release" vendor/webrtc/current
rm -rf vendor/.dl
