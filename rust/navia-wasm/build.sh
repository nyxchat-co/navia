#!/usr/bin/env bash
# Builds navia-wasm for the browser into rust/navia-wasm/pkg (wasm-bindgen --target web), with the
# size-tuned `wasm-release` profile of rust/Cargo.toml and wasm-opt -Oz, then prints the digests
# the web build pins: the SRI value of the .wasm and a build hash for Settings -> About.
#
# Needs: rustup toolchain install 1.98.0 --profile minimal -t wasm32-unknown-unknown; cargo install wasm-pack --locked --version 0.15.1.
# The compiler, wasm-pack (so wasm-bindgen and binaryen) and the path prefixes are pinned, so two clean builds
# give the same bytes: see the digests printed at the end.
set -euo pipefail

cd "$(dirname "$0")"

# Reproducible: the same sources give the same bytes on any machine that has these pinned. The
# versions are the tools of the build; bump them together with a re-vendor of the web app.
RUST_VERSION=1.98.0
WASM_PACK_VERSION=0.15.1
# wasm-bindgen is the one Cargo.lock resolves (wasm-pack downloads the CLI of that version).
WASM_BINDGEN_VERSION=$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/[^0-9.]/, "", $0); print; exit}' ../Cargo.lock)
# binaryen's wasm-opt is the one wasm-pack WASM_PACK_VERSION fetches.
BINARYEN_VERSION=130

command -v wasm-pack >/dev/null || {
  echo "wasm-pack is missing: cargo install wasm-pack --locked --version ${WASM_PACK_VERSION}" >&2
  exit 1
}
[ "$(wasm-pack --version | awk '{print $2}')" = "$WASM_PACK_VERSION" ] || {
  echo "wasm-pack $(wasm-pack --version | awk '{print $2}') found, ${WASM_PACK_VERSION} is pinned: cargo install wasm-pack --locked --version ${WASM_PACK_VERSION}" >&2
  exit 1
}
# The pin is this build's alone: it is not a rust-toolchain file, which would also move navia-core
# (Android and iOS) off the compiler their CI picks.
rustup toolchain list | grep -q "^${RUST_VERSION}-" || {
  echo "rust ${RUST_VERSION} is missing: rustup toolchain install ${RUST_VERSION} --profile minimal -t wasm32-unknown-unknown" >&2
  exit 1
}
export RUSTUP_TOOLCHAIN="$RUST_VERSION"
rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown || {
  echo "the wasm32-unknown-unknown target is missing: rustup target add wasm32-unknown-unknown --toolchain ${RUST_VERSION}" >&2
  exit 1
}

# No machine path goes into the artifact: the cargo home (registry and git sources), the sysroot,
# the workspace and, last so the narrower prefixes win, the home directory.
SYSROOT=$(rustc --print sysroot)
WORKSPACE=$(cd .. && pwd -P)
export RUSTFLAGS="${RUSTFLAGS:-} \
  --remap-path-prefix=${HOME}=/home \
  --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo \
  --remap-path-prefix=${SYSROOT}=/sysroot \
  --remap-path-prefix=${WORKSPACE}=/src"
# A debug-info-free, timestamp-free build: nothing else varies.
export SOURCE_DATE_EPOCH=0

# wasm-bindgen emits its `__wbindgen_cast_*` imports in an order that differs from run to run (its
# CLI walks a hash map seeded per process), which renumbers functions and changes a few dozen
# bytes. Bumping wasm-bindgen would also move navia-core's lock, so instead the bindgen step is
# repeated, which is cheap (cargo has built everything already), until the imports come out in
# name order. The result is then the same module on every machine.
ordered() {
  node --input-type=module -e '
    import { readFileSync } from "node:fs";
    const module = new WebAssembly.Module(readFileSync("pkg/navia_wasm_bg.wasm"));
    const names = WebAssembly.Module.imports(module).map((entry) => entry.name).filter((name) => name.startsWith("__wbindgen_cast_"));
    process.exit(names.every((name, index) => index === 0 || names[index - 1] <= name) ? 0 : 1);
  '
}
command -v node >/dev/null || {
  echo "node is needed to check the import order of the module" >&2
  exit 1
}
attempt=0
while :; do
  attempt=$((attempt + 1))
  rm -rf pkg
  # --locked: the browser build is the one that must not drift from the lock file.
  wasm-pack build --target web --profile wasm-release --out-dir pkg --out-name navia_wasm -- --locked
  if ordered; then break; fi
  if [ "$attempt" -ge 60 ]; then
    echo "the imports of the module never came out in order after ${attempt} runs" >&2
    exit 1
  fi
  echo "wasm-bindgen put its imports in another order (run ${attempt}); running it again" >&2
done

# What was actually used, so a drifted tool does not pass for the pinned one.
bindgen_used=$(ls -d "${HOME}"/Library/Caches/.wasm-pack/wasm-bindgen-*/ "${HOME}"/.cache/.wasm-pack/wasm-bindgen-*/ 2>/dev/null | head -1 || true)
if [ -n "$bindgen_used" ] && [ "$("$bindgen_used"wasm-bindgen --version | awk '{print $2}')" != "$WASM_BINDGEN_VERSION" ]; then
  echo "wasm-bindgen in the wasm-pack cache is not ${WASM_BINDGEN_VERSION}" >&2
  exit 1
fi
opt_used=$(ls -d "${HOME}"/Library/Caches/.wasm-pack/wasm-opt-*/bin/wasm-opt "${HOME}"/.cache/.wasm-pack/wasm-opt-*/bin/wasm-opt 2>/dev/null | head -1 || true)
if [ -n "$opt_used" ] && ! "$opt_used" --version | grep -q "version_${BINARYEN_VERSION}"; then
  echo "wasm-opt in the wasm-pack cache is not binaryen version_${BINARYEN_VERSION}" >&2
  exit 1
fi

# The optimised artifact, not the debug build the tests use, must still work.
if command -v node >/dev/null; then
  node js/smoke.mjs
else
  echo "node is missing: skipping js/smoke.mjs" >&2
fi

wasm=pkg/navia_wasm_bg.wasm
size=$(wc -c <"$wasm" | tr -d ' ')
sri="sha384-$(openssl dgst -sha384 -binary "$wasm" | openssl base64 -A)"
hash=$(openssl dgst -sha256 "$wasm" | awk '{print $NF}')
echo
echo "navia_wasm_bg.wasm: ${size} bytes"
echo "  integrity: ${sri}"
echo "  sha256:    ${hash}"
