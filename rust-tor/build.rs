// Same 16 KB page alignment rule as navia-core/build.rs (Android 15+).
fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("android") {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
        // Pack every LOAD segment on its own 16 KB boundary so verify-16kb-alignment.sh (which
        // demands vaddr % 16384 == 0) passes; navia CI passes the same flag via RUSTFLAGS.
        println!("cargo:rustc-link-arg=-Wl,-z,separate-loadable-segments");
    }
    // The dynamic library ships as navia_torFFI.framework/navia_torFFI inside an XCFramework
    // (scripts/build-tor-xcframework.sh), and an app finds it through @rpath. Set the install name
    // here: install_name_tool afterwards would invalidate the linker's ad-hoc signature.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("ios") {
        println!(
            "cargo:rustc-link-arg-cdylib=-Wl,-install_name,@rpath/navia_torFFI.framework/navia_torFFI"
        );
    }
}
