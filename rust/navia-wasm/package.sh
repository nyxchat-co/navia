#!/usr/bin/env bash
# Packages the build of build.sh for the release: the npm package @nyxchat-co/navia-wasm at the release
# version, `npm pack` of it, and the SRI digests of the .wasm and of each JS file.
#
#   rust/navia-wasm/package.sh X.Y.Z [out-dir]
#
# Writes <out-dir>/navia-wasm-X.Y.Z.tgz and <out-dir>/navia-wasm-X.Y.Z.sha384 (default out-dir: dist).
# Each line of the .sha384 file is `sha384-<base64>  <file>`, the same digest form as `sri` in the
# operator web's integrity.json. Nothing committed is edited: only pkg/package.json, which build.sh
# regenerates, takes the name, version, registry and repository.
set -euo pipefail

cd "$(dirname "$0")"

version=${1:?usage: package.sh X.Y.Z [out-dir]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "version must be X.Y.Z, got: $version" >&2
  exit 1
}
out=${2:-dist}
[ -f pkg/navia_wasm_bg.wasm ] || {
  echo "pkg/ is missing: run build.sh first" >&2
  exit 1
}

# wasm-pack leaves a `*` .gitignore in pkg, which must not keep files out of the tarball.
rm -f pkg/.gitignore pkg/README.md
cp js/loader.mjs pkg/loader.mjs

NAVIA_WASM_VERSION=$version node --input-type=module -e '
  import { readFileSync, writeFileSync } from "node:fs";
  const pkg = JSON.parse(readFileSync("pkg/package.json", "utf8"));
  pkg.name = "@nyxchat-co/navia-wasm";
  pkg.version = process.env.NAVIA_WASM_VERSION;
  pkg.license = "AGPL-3.0-only";
  pkg.repository = { type: "git", url: "git+https://github.com/nyxchat-co/navia.git", directory: "rust/navia-wasm" };
  pkg.publishConfig = { registry: "https://npm.pkg.github.com" };
  pkg.files = ["navia_wasm.js", "navia_wasm.d.ts", "navia_wasm_bg.wasm", "navia_wasm_bg.wasm.d.ts", "loader.mjs"];
  writeFileSync("pkg/package.json", `${JSON.stringify(pkg, null, 2)}\n`);
'

mkdir -p "$out"
out=$(cd "$out" && pwd -P)
rm -f "$out/navia-wasm-$version.tgz" "$out/navia-wasm-$version.sha384"

: >"$out/navia-wasm-$version.sha384"
for file in loader.mjs navia_wasm.js navia_wasm_bg.wasm; do
  echo "sha384-$(openssl dgst -sha384 -binary "pkg/$file" | openssl base64 -A)  $file" >>"$out/navia-wasm-$version.sha384"
done

# npm names the tarball nyxchat-co-navia-wasm-X.Y.Z.tgz; the release asset is navia-wasm-X.Y.Z.tgz.
tarball=$(cd pkg && npm pack --silent --pack-destination "$out")
mv "$out/$tarball" "$out/navia-wasm-$version.tgz"
cat "$out/navia-wasm-$version.sha384"
ls -l "$out"
