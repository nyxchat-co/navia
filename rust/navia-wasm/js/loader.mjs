// A loader stub for the web app: the page (or its worker) imports this, not the wasm-pack output
// directly.
//
// The module holds key material in its linear memory, so the loader insists on one thing the
// generated glue does not: the .wasm is fetched with a Subresource Integrity value the build
// published, so a tampered file does not instantiate. The gateway serves the SPA, so this narrows
// what a swapped file can do; it does not stop a host that serves different JavaScript.
//
//   import { loadNavia } from "./loader.mjs";
//   const navia = await loadNavia({ integrity: "sha384-..." });   // from `build.sh`
//   const vault = navia.Vault.generate();
//   const { did, sealed_secrets } = navia.generate_did(uri, "[]", vault);
//
// Call it from a worker. A panic inside the module traps the instance (there is no unwinding on
// wasm32): the call that hit it throws a WebAssembly.RuntimeError, and the instance must be thrown
// away and loaded again; see `isTrap`.

/**
 * @param {{ jsUrl?: string | URL, wasmUrl?: string | URL, integrity: string }} options
 *   `jsUrl` and `wasmUrl` default to the wasm-pack output next to this folder. `integrity` is the
 *   `sha384-...` the build printed, and is required: a loader that skips the check when it is
 *   missing is a loader that gets configured without it.
 * @returns {Promise<typeof import("../pkg/navia_wasm.js")>} the module's exports.
 */
export async function loadNavia(options) {
  if (typeof options?.integrity !== "string" || !options.integrity.startsWith("sha384-")) {
    throw new TypeError("navia-wasm: loadNavia needs the sha384-... integrity value of the build");
  }
  const jsUrl = options.jsUrl ?? new URL("../pkg/navia_wasm.js", import.meta.url);
  const wasmUrl = options.wasmUrl ?? new URL("../pkg/navia_wasm_bg.wasm", import.meta.url);
  const navia = await import(/* @vite-ignore */ jsUrl.toString());
  const response = await fetch(wasmUrl, {
    credentials: "same-origin",
    integrity: options.integrity,
  });
  if (!response.ok) {
    throw new Error(`navia-wasm: ${wasmUrl} answered ${response.status}`);
  }
  await navia.default({ module_or_path: response });
  return navia;
}

/**
 * Whether `error` means the wasm instance trapped (a panic or an out-of-bounds access) and has to
 * be re-instantiated. An ordinary failed call throws an `Error` whose message starts with `[kind]`.
 * @param {unknown} error
 */
export function isTrap(error) {
  return error instanceof WebAssembly.RuntimeError;
}
