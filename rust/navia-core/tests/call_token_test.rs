//! The call ring token through `DidComInterface`, against `fixtures/call_token_kat.json`.
//!
//! The fixture is shared with both apps. Its two parties are the X25519 keys of RFC 7748 section
//! 6.1 put into `did:peer:2` DIDs, so the shared secret is the RFC's `K`, and its tokens were
//! computed outside this crate (Python `cryptography`: X25519, HKDF-SHA-256 and SHA-256).

use futures::executor::block_on;
use navia_core::core::call_token::{derive_token, verifier_of, CallTokenError};
use navia_core::ffi::types::{NaviaSecretBytes, RawEntry};
use navia_core::{DidComInterface, DidCommError};
use navia_didcomm::secrets::{Secret, SecretMaterial, SecretType};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const KAT: &str = include_str!("fixtures/call_token_kat.json");

fn kat() -> Value {
    serde_json::from_str(KAT).expect("the fixture is JSON")
}

fn hex32(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().expect("a hex string"))
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn b64url(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(bytes)
}

fn x25519_secret(id: &Value, secret_hex: &Value, public_hex: &Value) -> Secret {
    Secret {
        id: text(id).to_string(),
        type_: SecretType::JsonWebKey2020,
        secret_material: SecretMaterial::JWK {
            private_key_jwk: json!({
                "kty": "OKP",
                "crv": "X25519",
                "d": b64url(&hex32(secret_hex)),
                "x": b64url(&hex32(public_hex)),
            }),
        },
    }
}

/// An open store that holds the `#key-2` secrets of `secrets`.
fn store_with(secrets: &[Secret]) -> (DidComInterface, TempDir) {
    let dir = TempDir::new().expect("a temp dir");
    let db_path = dir.path().join("party.db").to_string_lossy().to_string();
    let interface = DidComInterface::new(db_path.clone());
    block_on(interface.open(db_path, vec![7; 32])).expect("open the store");
    let entries = secrets
        .iter()
        .map(|secret| RawEntry {
            key: secret.id.clone(),
            value: NaviaSecretBytes::new(serde_json::to_vec(secret).expect("a secret is JSON")),
        })
        .collect();
    block_on(interface.import_entries("secret".to_string(), entries)).expect("import the secrets");
    (interface, dir)
}

fn alice_and_bob() -> (Value, Value, DidComInterface, DidComInterface, [TempDir; 2]) {
    let kat = kat();
    let (alice, bob) = (kat["alice"].clone(), kat["bob"].clone());
    let (a_store, a_dir) = store_with(&[x25519_secret(
        &alice["secret_id"],
        &alice["x25519_secret"],
        &alice["x25519_public"],
    )]);
    let (b_store, b_dir) = store_with(&[x25519_secret(
        &bob["secret_id"],
        &bob["x25519_secret"],
        &bob["x25519_public"],
    )]);
    (alice, bob, a_store, b_store, [a_dir, b_dir])
}

#[test]
fn the_interface_gives_the_vectors_of_the_fixture() {
    let (alice, bob, a_store, b_store, _dirs) = alice_and_bob();
    let (a_did, b_did) = (text(&alice["did"]), text(&bob["did"]));
    let kat = kat();

    let rings_bob = &kat["alice_rings_bob"];
    let rings_alice = &kat["bob_rings_alice"];

    let token = block_on(a_store.call_token(a_did.to_string(), b_did.to_string())).expect("token");
    assert_eq!(hex::encode(&token), text(&rings_bob["token"]));
    assert_eq!(b64url(&token), text(&rings_bob["token_b64url"]));

    let verifier =
        block_on(b_store.call_verifier(b_did.to_string(), a_did.to_string())).expect("verifier");
    assert_eq!(hex::encode(&verifier), text(&rings_bob["verifier"]));
    assert_eq!(b64url(&verifier), text(&rings_bob["verifier_b64url"]));

    let token = block_on(b_store.call_token(b_did.to_string(), a_did.to_string())).expect("token");
    assert_eq!(hex::encode(&token), text(&rings_alice["token"]));
    let verifier =
        block_on(a_store.call_verifier(a_did.to_string(), b_did.to_string())).expect("verifier");
    assert_eq!(hex::encode(&verifier), text(&rings_alice["verifier"]));
}

#[test]
fn a_token_hashes_to_the_verifier_of_the_other_side_and_differs_by_direction() {
    let (alice, bob, a_store, b_store, _dirs) = alice_and_bob();
    let (a_did, b_did) = (
        text(&alice["did"]).to_string(),
        text(&bob["did"]).to_string(),
    );

    let a_to_b = block_on(a_store.call_token(a_did.clone(), b_did.clone())).expect("a to b");
    let b_to_a = block_on(b_store.call_token(b_did.clone(), a_did.clone())).expect("b to a");
    let b_verifies = block_on(b_store.call_verifier(b_did.clone(), a_did.clone())).expect("b");
    let a_verifies = block_on(a_store.call_verifier(a_did, b_did)).expect("a");

    let label = text(&kat()["verifier_label"]).as_bytes().to_vec();
    let hashed = |token: &[u8]| {
        Sha256::new()
            .chain_update(&label)
            .chain_update(token)
            .finalize()
            .to_vec()
    };
    assert_eq!(hashed(&a_to_b), b_verifies);
    assert_eq!(hashed(&b_to_a), a_verifies);
    assert_ne!(a_to_b, b_to_a);
    assert_ne!(b_verifies, a_verifies);
    assert_eq!(a_to_b.len(), 32);
}

#[test]
fn a_low_order_peer_key_is_refused() {
    let (alice, _bob, a_store, _b_store, _dirs) = alice_and_bob();
    let a_did = text(&alice["did"]).to_string();
    let a_secret = hex32(&alice["x25519_secret"]);

    for point in kat()["low_order_public_keys"].as_array().expect("a list") {
        let name = text(&point["name"]);
        let public = hex32(&point["x25519_public"]);
        assert_eq!(
            derive_token(&a_secret, &public, "did:peer:2.callee", "did:peer:2.caller").map(|_| ()),
            Err(CallTokenError::LowOrderPeerKey),
            "{name}"
        );

        let peer_did = did_with_agreement_key(&alice["did"], &public);
        for result in [
            block_on(a_store.call_token(a_did.clone(), peer_did.clone())),
            block_on(a_store.call_verifier(a_did.clone(), peer_did.clone())),
        ] {
            match result {
                Err(DidCommError::PackingError { message }) => {
                    assert!(message.contains("low-order"), "{name}: {message}");
                }
                other => panic!("{name}: {other:?}"),
            }
        }
    }
}

/// The DID of `template` with its key agreement key replaced by `public`.
fn did_with_agreement_key(template: &Value, public: &[u8; 32]) -> String {
    let template = text(template);
    let mut parts: Vec<String> = template.split('.').map(str::to_string).collect();
    let mut multikey = vec![0xec, 0x01];
    multikey.extend_from_slice(public);
    parts[2] = format!("Ez{}", bs58::encode(multikey).into_string());
    parts.join(".")
}

#[test]
fn an_unknown_own_did_is_an_error() {
    let (alice, bob, _a_store, b_store, _dirs) = alice_and_bob();
    let (a_did, b_did) = (
        text(&alice["did"]).to_string(),
        text(&bob["did"]).to_string(),
    );

    // b_store holds Bob's key only, so Alice's DID is unknown to it.
    for result in [
        block_on(b_store.call_token(a_did.clone(), b_did.clone())),
        block_on(b_store.call_verifier(a_did, b_did)),
    ] {
        match result {
            Err(DidCommError::PackingError { message }) => {
                assert!(message.contains("not found"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_malformed_did_or_a_closed_store_is_refused() {
    let (alice, _bob, a_store, _b_store, _dirs) = alice_and_bob();
    let a_did = text(&alice["did"]).to_string();

    for (own, peer) in [
        (a_did.clone(), "not-a-did".to_string()),
        (a_did.clone(), format!("{a_did}#key-2")),
        (String::new(), a_did.clone()),
    ] {
        assert!(matches!(
            block_on(a_store.call_token(own, peer)),
            Err(DidCommError::ValidationError { .. })
        ));
    }

    let closed = DidComInterface::new(String::new());
    assert!(matches!(
        block_on(closed.call_token(a_did.clone(), a_did)),
        Err(DidCommError::GeneralError { .. })
    ));
}

#[test]
fn the_pure_derivation_matches_the_fixture_and_the_verifier_label() {
    let kat = kat();
    let a_secret = hex32(&kat["alice"]["x25519_secret"]);
    let b_public = hex32(&kat["bob"]["x25519_public"]);
    let rings_bob = &kat["alice_rings_bob"];

    let token = derive_token(
        &a_secret,
        &b_public,
        text(&rings_bob["callee"]),
        text(&rings_bob["caller"]),
    )
    .expect("a token");
    assert_eq!(hex::encode(*token), text(&rings_bob["token"]));
    assert_eq!(
        hex::encode(verifier_of(&token)),
        text(&rings_bob["verifier"])
    );
}
