#!/usr/bin/env bash
# Builds the four drivers of the cross-runtime ratchet check into tests/interop/out:
#   rust-driver           navia-ratchet example, native
#   kotlin/               the generated Kotlin bindings of navia-core on the host JVM (gradle installDist)
#   swift-driver          the generated Swift bindings of navia-core, swiftc on the host (no simulator)
#   wasm-pkg/             navia-wasm for Node (wasm-pack --target nodejs)
#   lib/                  libnavia_core for the Kotlin and Swift drivers
# Needs a Rust toolchain, gradle, swiftc, wasm-pack and the pinned 1.98.0 toolchain of navia-wasm/build.sh.
#
#   tests/interop/build.sh [rust kotlin swift wasm]
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd -P)
out="$root/tests/interop/out"
mkdir -p "$out/lib"
what=${*:-rust kotlin swift wasm}

free=$(df -g /System/Volumes/Data 2>/dev/null | awk 'NR==2 {print $4}' || echo 99)
[ "${free:-99}" -ge 8 ] || { echo "less than 8 GB free" >&2; exit 1; }

export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/rust/target}
case $(uname) in Darwin) dylib=libnavia_core.dylib ;; *) dylib=libnavia_core.so ;; esac

has() { [[ " $what " == *" $1 "* ]]; }
host_library() {
  (cd "$root/rust" && cargo build --locked -p navia-core)
  cp "$CARGO_TARGET_DIR/debug/$dylib" "$out/lib/$dylib"
}

if has rust; then
  (cd "$root/rust" && cargo build --locked -p navia-ratchet --example interop_driver)
  cp "$CARGO_TARGET_DIR/debug/examples/interop_driver" "$out/rust-driver"
fi

if has kotlin; then
  host_library
  (cd "$root/android/jvm-tests" && gradle --no-daemon -q installDist)
  rm -rf "$out/kotlin"
  cp -R "$root/android/jvm-tests/build/install/navia-jvm-tests" "$out/kotlin"
fi

if has swift; then
  host_library
  gen="$out/swift-gen"
  rm -rf "$gen"
  (cd "$root/rust/navia-core" && cargo run --locked --features cli --bin uniffi-bindgen \
    generate --library "$out/lib/$dylib" --language swift --out-dir "$gen")
  # swiftc wants the module map under the name module.modulemap, next to the header
  cp "$gen/navia_coreFFI.modulemap" "$gen/module.modulemap"
  # the driver is top-level code, so it cannot share a module with -parse-as-library
  mkdir -p "$gen/src"
  cp "$gen/navia_core.swift" "$gen/src/navia_core.swift"
  cp "$root/tests/interop/drivers/swift-driver.swift" "$gen/src/main.swift"
  swiftc -O -swift-version 5 -I "$gen" -L "$out/lib" -lnavia_core \
    -Xlinker -rpath -Xlinker "$out/lib" -o "$out/swift-driver" "$gen/src/navia_core.swift" "$gen/src/main.swift"
fi

if has wasm; then
  rm -rf "$out/wasm-pkg"
  (cd "$root/rust/navia-wasm" && RUSTUP_TOOLCHAIN=1.98.0 wasm-pack build --target nodejs --release --no-opt \
    --out-dir "$out/wasm-pkg" --out-name navia_wasm -- --locked)
fi
