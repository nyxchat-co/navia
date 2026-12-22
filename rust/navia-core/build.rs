fn main() {
    // The moment this library was built, in seconds since the Unix epoch: the earliest time a
    // device clock can honestly show while the library runs (`DidComInterface::wire_message`).
    // SOURCE_DATE_EPOCH keeps a reproducible build reproducible.
    let built_at = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|secs| secs.parse::<u64>().ok())
        .or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|since| since.as_secs())
        })
        .unwrap_or(0);
    println!("cargo:rustc-env=NAVIA_BUILT_AT={built_at}");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=build.rs");

    // Android 15 maps libraries on 16 KB pages; the NDK's default is 4 KB before r28.
    if std::env::var("TARGET").is_ok_and(|target| target.contains("android")) {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
    }
}
