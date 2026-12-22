//! libwebrtc's screen capturer (the PipeWire portal path) calls GLib and GIO, and nothing in the prebuilt library or
//! in `webrtc-sys` links them. Linux therefore links them here, so a build, a test binary and the shipped library
//! all name them as dependencies. `NAVIA_GLIB_LIBDIR` adds a directory to search: the cross build for arm64 puts
//! empty stubs there, since the real arm64 libraries exist only on the machine that runs the library.
use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=NAVIA_GLIB_LIBDIR");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    if let Ok(dir) = env::var("NAVIA_GLIB_LIBDIR") {
        println!("cargo:rustc-link-arg=-L{dir}");
    }
    // Not as-needed, so that the stubs of the cross build still become dependencies of the library.
    println!(
        "cargo:rustc-link-arg=-Wl,--push-state,--no-as-needed,-lglib-2.0,-lgobject-2.0,-lgio-2.0,--pop-state"
    );
}
