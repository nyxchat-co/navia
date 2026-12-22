//! The API that wraps the vault key has no way to name a recipient by bytes alone.
//!
//! `Vault::wrap_to` takes a `VerifiedOperatorKey`, and the only constructors of one check
//! something (a key of its own, a signature, a typed code, an invite's tag). This checks the sources and the contract, natively;
//! `js/smoke.mjs` checks the built module.

/// The sources of the `vault` module, without its tests, as one text. Every file under
/// `src/vault/` counts, so a new one is scanned without anyone listing it.
fn vault_source() -> String {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<_> = std::fs::read_dir(src.join("vault"))
        .expect("the vault directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "rs") && !path.ends_with("tests.rs")
        })
        .collect();
    files.sort();
    files.insert(0, src.join("vault.rs"));
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).expect("a vault source file"))
        .collect()
}

/// The lines of `source` that declare a function.
fn fn_lines(source: &str) -> Vec<&str> {
    source.lines().filter(|line| line.contains("fn ")).collect()
}

/// A function the scan found: its visibility prefix, its name, its return type, and the header of
/// the `impl` block it sits in (empty for a free function).
struct Item {
    vis: String,
    name: String,
    returns: String,
    impl_header: String,
}

/// Every function in `source`, with the signature joined across lines. An `impl` header is any
/// line that starts at column 0 with `impl`; it holds until a `}` at column 0.
fn items(source: &str) -> Vec<Item> {
    let mut out = Vec::new();
    let mut impl_header = String::new();
    let mut lines = source.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with("impl") {
            impl_header = line.to_owned();
            continue;
        }
        if line.starts_with('}') {
            impl_header.clear();
        }
        let trimmed = line.trim_start();
        let Some(at) = trimmed.find("fn ") else {
            continue;
        };
        let vis = trimmed[..at].trim();
        if !(vis.is_empty() || vis.starts_with("pub") || vis == "const" || vis == "unsafe") {
            continue;
        }
        let mut signature = trimmed[at + 3..].to_owned();
        while !signature.contains('{') && !signature.contains(';') {
            let Some(next) = lines.next() else { break };
            signature.push(' ');
            signature.push_str(next.trim());
        }
        let header = signature.split(['{', ';']).next().unwrap_or_default();
        let name = header
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next()
            .unwrap_or_default()
            .to_owned();
        let returns = header
            .rsplit_once("->")
            .map(|(_, r)| r.trim().to_owned())
            .unwrap_or_default();
        out.push(Item {
            vis: vis.to_owned(),
            name,
            returns,
            impl_header: impl_header.clone(),
        });
    }
    out
}

/// The `(visibility, name)` of every function in `source` that hands back a handle: one whose
/// return type names `VerifiedOperatorKey`, or `Self` inside an impl for it.
fn constructors(source: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = items(source)
        .into_iter()
        .filter(|item| {
            item.returns.contains("VerifiedOperatorKey")
                || (item.returns.contains("Self")
                    && item.impl_header.contains("VerifiedOperatorKey"))
        })
        .map(|item| (item.vis, item.name))
        .collect();
    found.sort_unstable();
    found
}

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(vis, name)| ((*vis).to_owned(), (*name).to_owned()))
        .collect()
}

#[test]
fn nothing_wraps_to_a_public_key_given_as_bytes() {
    for (name, source) in [
        ("src/vault", vault_source().as_str()),
        ("src/wasm.rs", include_str!("../src/wasm.rs")),
        ("API.md", include_str!("../API.md")),
    ] {
        for needle in [
            "recipient_pk: &[u8]",
            "wrap_to(pk",
            "fn public_key",
            "public_key()",
        ] {
            assert!(!source.contains(needle), "{name} still has {needle}");
        }
    }
}

#[test]
fn the_only_exports_that_name_a_fingerprint_are_the_own_code_and_the_typed_in_check() {
    let mut named: Vec<&str> = fn_lines(include_str!("../src/wasm.rs"))
        .into_iter()
        .filter(|line| line.contains("fingerprint"))
        .map(str::trim)
        .collect();
    named.sort_unstable();
    assert_eq!(named.len(), 2, "{named:?}");
    assert!(
        named[0].starts_with("pub fn fingerprint(&self, org_id: &str, operator_id: &str)"),
        "{named:?}"
    );
    assert!(
        named[1].starts_with("pub fn from_fingerprint("),
        "{named:?}"
    );
}

#[test]
fn a_verified_key_has_no_way_in_but_its_constructors() {
    // wasm.rs builds a handle only by wrapping what a checking call returned.
    assert!(!include_str!("../src/wasm.rs").contains("VerifiedOperatorKey::new"));

    let vault = vault_source();
    let declaration = vault
        .split("pub struct VerifiedOperatorKey")
        .next()
        .expect("the declaration");
    // Nothing derived on the struct, and no impl that would let a caller copy or conjure one.
    assert!(
        !declaration.trim_end().ends_with(")]"),
        "a derive on VerifiedOperatorKey"
    );
    for forbidden in [
        "Clone for VerifiedOperatorKey",
        "Default for VerifiedOperatorKey",
        "Debug for VerifiedOperatorKey",
        "for VerifiedOperatorKey {\n    fn from(",
        "Deserialize<'de> for VerifiedOperatorKey",
    ] {
        assert!(!vault.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn the_core_type_is_handed_out_by_exactly_five_checked_functions() {
    let vault = vault_source();
    // `new` is the one place a handle is built, and it is visible only inside `vault`; the rest
    // each check something first. A `pub fn new` or `pub(crate) fn new`, or any other function
    // returning a handle, changes this list.
    assert_eq!(
        constructors(&vault),
        owned(&[
            ("pub", "from_fingerprint"),
            ("pub", "from_invite_tag"),
            ("pub", "verified"),
            ("pub", "verify_endorsed"),
            ("pub", "verify_invited"),
            ("pub(super)", "new"),
        ])
    );
}

#[test]
fn the_wasm_class_is_handed_out_by_the_same_five_and_has_no_js_constructor() {
    let wasm = include_str!("../src/wasm.rs");
    assert_eq!(
        constructors(wasm),
        owned(&[
            ("pub", "from_fingerprint"),
            ("pub", "from_invite_tag"),
            ("pub", "verified"),
            ("pub", "verify_endorsed"),
            ("pub", "verify_invited"),
        ])
    );
    let (_, class) = wasm
        .split_once("impl VerifiedOperatorKey {")
        .expect("the impl of the class");
    let class = class.split("\n}\n").next().expect("the impl body");
    assert!(
        !class.contains("constructor"),
        "`new navia.VerifiedOperatorKey()` would build a handle from nothing"
    );
}

#[test]
fn no_other_source_file_builds_or_names_a_handle() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    assert!(files.len() > 3, "{files:?}");
    for path in files {
        let name = path.file_name().and_then(|n| n.to_str()).expect("a name");
        if matches!(name, "vault.rs" | "wasm.rs" | "lib.rs") || path.starts_with(src.join("vault"))
        {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("a source file");
        for name in ["VerifiedOperatorKey", "KeyGiver"] {
            assert!(!source.contains(name), "{} names {name}", path.display());
        }
    }
}

#[test]
fn a_key_giver_is_built_by_exactly_one_checked_function_and_cannot_be_copied_or_converted() {
    let vault = vault_source();
    let wasm = include_str!("../src/wasm.rs");
    for (name, source) in [("src/vault", vault.as_str()), ("src/wasm.rs", wasm)] {
        let made: Vec<(String, String)> = items(source)
            .into_iter()
            .filter(|item| {
                item.returns.contains("KeyGiver")
                    || (item.returns.contains("Self") && item.impl_header.contains("KeyGiver"))
            })
            .map(|item| (item.vis, item.name))
            .collect();
        assert_eq!(made, owned(&[("pub", "verify_key_giver")]), "{name}");
    }
    assert!(!wasm.contains("KeyGiver::new") && !wasm.contains("core_vault::KeyGiver("));

    // The field is private to `operator.rs`, so only a function there builds one, and nothing is
    // derived on the struct or implemented for it that would copy, convert or conjure one.
    assert!(vault.contains("pub struct KeyGiver(VerifiedOperatorKey);"));
    let declaration = vault
        .split("pub struct KeyGiver")
        .next()
        .expect("the declaration");
    assert!(
        !declaration.trim_end().ends_with(")]"),
        "a derive on KeyGiver"
    );
    for forbidden in [
        "Clone for KeyGiver",
        "Default for KeyGiver",
        "Debug for KeyGiver",
        "for KeyGiver {\n    fn from(",
        "From<VerifiedOperatorKey> for KeyGiver",
        "Deserialize<'de> for KeyGiver",
    ] {
        assert!(!vault.contains(forbidden), "{forbidden}");
    }
    let (_, class) = wasm
        .split_once("impl KeyGiver {")
        .expect("the impl of the class");
    let class = class.split("\n}\n").next().expect("the impl body");
    assert!(
        !class.contains("constructor"),
        "`new navia.KeyGiver()` would build a key giver from nothing"
    );
}

/// The names of the functions in `source` that hand back a vault key, as `(visibility, name)`: a
/// return type that is `Vault`, `Self` inside `impl Vault`, or one of those in a `Result`.
fn vault_makers(source: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = items(source)
        .into_iter()
        .filter(|item| {
            let returns = item.returns.replace(' ', "");
            returns == "Vault"
                || returns.starts_with("Result<Vault,")
                || returns == "Result<Vault>"
                || ((returns == "Self" || returns.starts_with("Result<Self"))
                    && item.impl_header.starts_with("impl Vault"))
        })
        .map(|item| (item.vis, item.name))
        .collect();
    found.sort_unstable();
    found
}

#[test]
fn a_vault_key_comes_out_of_exactly_these_functions_and_no_wrap_opener_is_public() {
    let vault = vault_source();
    // `open_wrapped` checks nothing about the wrapper and is visible only inside `vault`;
    // `open_signed` is the one call that reaches it, after the sender's signature has checked, and
    // `open_rotation` and `open_wrap` are the two public calls that reach that. Any other function returning a vault key, public or not, changes this list.
    assert_eq!(
        vault_makers(&vault),
        owned(&[
            ("", "open_signed"),
            ("pub", "generate"),
            ("pub", "open_child"),
            ("pub", "open_rotation"),
            ("pub", "open_vault"),
            ("pub", "open_wrap"),
            ("pub(super)", "open_wrapped"),
        ])
    );
    assert_eq!(
        vault.matches("open_wrapped(").count(),
        2,
        "open_wrapped is called from somewhere but open_signed"
    );
    assert_eq!(
        vault.matches("open_signed(").count(),
        3,
        "open_signed is called from somewhere but open_rotation and open_wrap"
    );
    assert!(vault.contains("check_signature(&verifying, &message, &signature)"));

    // The same in the wasm layer: no call opens a wrap without naming a sender or rotator handle,
    // and the sender is a handle, never bytes.
    let wasm = include_str!("../src/wasm.rs");
    assert_eq!(
        vault_makers(wasm),
        owned(&[
            ("pub", "generate"),
            ("pub", "open_child"),
            ("pub", "open_rotation"),
            ("pub", "open_vault"),
            ("pub", "open_wrap"),
        ])
    );
    for source in [vault.as_str(), wasm] {
        assert!(source.contains("rotator: &VerifiedOperatorKey,"));
        assert!(!source.contains("rotator: &[u8]"));
        assert!(source.contains("sender: &KeyGiver,"));
        assert!(!source.contains("sender: &VerifiedOperatorKey"));
        assert!(!source.contains("sender: &[u8]"));
    }
    // What a seat opens a vault key with: its own seal, a signed rotation, a signed vault wrap, and a
    // child sealed under a vault key it already holds.
    assert!(wasm.contains("pub fn open_vault("));
    assert!(wasm.contains("pub fn seal_vault("));
}

#[test]
fn the_rotation_calls_hand_back_only_sealed_or_wrapped_bytes_or_a_handle() {
    // No plaintext crosses the boundary: `wrap_rotation` returns bytes of a wrap, `open_rotation`
    // a handle, `reseal_secrets` the JSON of sealed blobs (`{id, sealed}`), in both layers.
    let vault = vault_source();
    for (name, source) in [
        ("src/vault.rs", vault.as_str()),
        ("src/secrets.rs", include_str!("../src/secrets.rs")),
        ("src/wasm.rs", include_str!("../src/wasm.rs")),
    ] {
        let wasm = name == "src/wasm.rs";
        let returns_of = |function: &str| -> Option<String> {
            items(source)
                .into_iter()
                .find(|item| item.name == function)
                .map(|item| item.returns.replace(' ', ""))
        };
        // The core half of `reseal_secrets` is in secrets.rs; the other two are in vault.rs.
        let expect = |function: &str, core: &str, js: &str| {
            let home = if function == "reseal_secrets" {
                "src/secrets.rs"
            } else {
                "src/vault.rs"
            };
            let found = returns_of(function);
            if wasm || name == home {
                assert_eq!(
                    found.as_deref(),
                    Some(if wasm { js } else { core }),
                    "{function} in {name}"
                );
            } else {
                assert_eq!(found, None, "{function} in {name}");
            }
        };
        expect(
            "wrap_rotation",
            "Result<Vec<u8>>",
            "Result<Uint8Array,JsError>",
        );
        expect("open_rotation", "Result<Vault>", "Result<Vault,JsError>");
        expect("reseal_secrets", "Result<String>", "Result<String,JsError>");
    }
}

#[test]
fn the_rotation_call_takes_a_handle_for_the_recipient_and_a_vault_not_bytes() {
    let wasm = include_str!("../src/wasm.rs");
    for needle in [
        "current_vault: &Vault,\n        new_vault: &Vault,\n        recipient: &VerifiedOperatorKey,\n        epoch: JsValue,",
        "current_vault: &Vault,\n        org_id: &str,\n        operator_id: &str,\n        rotator: &VerifiedOperatorKey,\n        epoch: JsValue,\n        wrapped: &[u8],",
        "did: &str,\n        sealed_secrets_json: &str,\n        to: &Vault,",
    ] {
        assert!(wasm.contains(needle), "{needle}");
    }
}

#[test]
fn an_epoch_is_checked_in_wasm_not_reduced_by_the_call() {
    // A wasm-bindgen `u32` argument is reduced modulo 2^32 by the WebAssembly call, so 4294967298
    // would open an epoch-2 wrap or seal. The epoch arrives as a value and goes through
    // `epoch_of`: the two rotation calls and the two own-vault seal calls.
    let wasm = include_str!("../src/wasm.rs");
    assert!(
        !wasm.contains("epoch: u32"),
        "an epoch crosses the boundary as a u32"
    );
    assert!(wasm.contains("let epoch = epoch_of(&epoch)"));
    assert_eq!(wasm.matches("epoch_of(&epoch)").count(), 4);
}

#[test]
fn no_export_takes_did_secrets_as_a_string_other_than_the_sealed_ones() {
    // DID secrets are minted in the module and come back sealed under the vault; a JS caller
    // never hands in private keys as JSON. A string parameter that names secrets must be the
    // sealed array. (`invite_secret` is a `Uint8Array`, not a string, and is not a DID key.)
    let mut found = 0;
    for (name, source) in [
        ("src/wasm.rs", include_str!("../src/wasm.rs")),
        (
            "src/ratchet/wasm.rs",
            include_str!("../src/ratchet/wasm.rs"),
        ),
        ("src/blob/wasm.rs", include_str!("../src/blob/wasm.rs")),
    ] {
        for line in source.lines().map(str::trim) {
            let Some((param, kind)) = line.split_once(':') else {
                continue;
            };
            let is_string =
                kind.trim_start().starts_with("&str") || kind.trim_start().starts_with("String");
            if param.contains("secret")
                && param.chars().all(|c| c.is_alphanumeric() || c == '_')
                && is_string
            {
                assert_eq!(param, "sealed_secrets_json", "{name}: {line}");
                found += 1;
            }
        }
    }
    assert!(
        found >= 4,
        "the scan found {found} sealed-secrets parameters"
    );
}
