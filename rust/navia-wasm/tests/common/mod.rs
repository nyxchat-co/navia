//! Shared by the integration tests: one async test body that runs under tokio natively and under
//! wasm-bindgen-test in the browser.

/// `both_targets! { async fn name() { .. } async fn other() { .. } }`: one or more tests.
#[allow(unused_macros)] // each test crate uses some of what is shared
macro_rules! both_targets {
    ($($(#[$meta:meta])* async fn $name:ident() $body:block)+) => {
        $(
            $(#[$meta])*
            #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
            #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
            async fn $name() $body
        )+
    };
}

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);
