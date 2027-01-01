//! The closing of a DID through `DidComInterface`, against `fixtures/closing_kat.json`, which the
//! mediator's tests read too. Its DID and key are the root of `devices_kat.json`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures::executor::block_on;
use navia_core::ffi::types::{NaviaSecretBytes, RawEntry};
use navia_core::{DidComInterface, DidCommError};
use navia_didcomm::secrets::{Secret, SecretMaterial, SecretType};
use serde_json::{json, Value};
use tempfile::TempDir;

const KAT: &str = include_str!("fixtures/closing_kat.json");
const DEVICES: &str = include_str!("fixtures/devices_kat.json");
const SYNC: &str = include_str!("fixtures/sync_v1.json");

fn kat() -> Value {
    serde_json::from_str(KAT).expect("the fixture is JSON")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).expect("hex")
}

fn closed_did(kat: &Value) -> String {
    text(&kat["did"]["did"]).to_string()
}

/// An open store that holds the `#key-1` secret of the fixture's DID.
fn store_with_the_key() -> (DidComInterface, TempDir) {
    let kat = kat();
    let did = &kat["did"];
    let secret = Secret {
        id: text(&did["secret_id"]).to_string(),
        type_: SecretType::JsonWebKey2020,
        secret_material: SecretMaterial::JWK {
            private_key_jwk: json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "d": URL_SAFE_NO_PAD.encode(unhex(&did["ed25519_secret"])),
                "x": URL_SAFE_NO_PAD.encode(unhex(&did["ed25519_public"])),
            }),
        },
    };
    let dir = TempDir::new().expect("a temp dir");
    let db_path = dir.path().join("closing.db").to_string_lossy().to_string();
    let interface = DidComInterface::new(db_path.clone());
    block_on(interface.open(db_path, vec![7; 32])).expect("open the store");
    let entries = vec![RawEntry {
        key: secret.id.clone(),
        value: NaviaSecretBytes::new(serde_json::to_vec(&secret).expect("a secret is JSON")),
    }];
    block_on(interface.import_entries("secret".to_string(), entries)).expect("import");
    (interface, dir)
}

#[test]
fn signing_gives_the_blob_of_the_fixture() {
    let (store, _dir) = store_with_the_key();
    let kat = kat();
    let blob = block_on(store.sign_did_closing(closed_did(&kat))).expect("sign");
    assert_eq!(hex::encode(&blob), text(&kat["closing"]["blob_hex"]));
    assert_eq!(
        URL_SAFE_NO_PAD.encode(&blob),
        text(&kat["closing"]["blob_b64url"])
    );
    assert_eq!(
        &blob[blob.len() - 64..],
        unhex(&kat["closing"]["signature"])
    );
}

#[test]
fn verifying_the_fixture_gives_its_did() {
    let (store, _dir) = store_with_the_key();
    let kat = kat();
    let did =
        block_on(store.verify_did_closing(unhex(&kat["closing"]["blob_hex"]))).expect("a closing");
    assert_eq!(did, closed_did(&kat));
}

#[test]
fn every_blob_the_fixture_refuses_is_refused() {
    let (store, _dir) = store_with_the_key();
    let kat = kat();
    let refused = kat["refused"].as_array().expect("refused");
    assert!(!refused.is_empty());
    for case in refused {
        assert!(
            matches!(
                block_on(store.verify_did_closing(unhex(&case["blob_hex"]))),
                Err(DidCommError::ValidationError { .. })
            ),
            "{}",
            case["why"]
        );
    }
}

#[test]
fn a_device_list_and_a_closing_never_verify_as_each_other() {
    let (store, _dir) = store_with_the_key();
    let kat = kat();
    let devices: Value = serde_json::from_str(DEVICES).expect("the fixture is JSON");
    assert_eq!(
        devices["root"]["did"], kat["did"]["did"],
        "one key for both"
    );
    for list in ["list", "empty_list"] {
        assert!(block_on(store.verify_did_closing(unhex(&devices[list]["blob_hex"]))).is_err());
    }
    assert!(block_on(
        store.verify_device_list(unhex(&kat["closing"]["blob_hex"]), closed_did(&kat))
    )
    .is_err());
}

#[test]
fn a_did_without_a_key_here_or_no_peer_did_is_not_signed() {
    let (store, _dir) = store_with_the_key();
    let kat = kat();
    assert!(matches!(
        block_on(store.sign_did_closing(text(&kat["other_did"]["did"]).to_string())),
        Err(DidCommError::PackingError { .. })
    ));
    for did in [
        "did:web:mediator.example".to_string(),
        format!("{}#key-1", closed_did(&kat)),
    ] {
        assert!(matches!(
            block_on(store.sign_did_closing(did)),
            Err(DidCommError::ValidationError { .. })
        ));
    }
}

#[test]
fn every_closing_of_the_sync_fixture_verifies_for_the_did_it_is_given_for() {
    let (store, _dir) = store_with_the_key();
    let sync: Value = serde_json::from_str(SYNC).expect("the fixture is JSON");
    let items = sync["sync"]["body"]["items"].as_array().expect("items");
    let item = |kind: &str| {
        items
            .iter()
            .find(|item| item["t"] == kind)
            .expect("an item of the fixture")
    };
    let closed = |value: &Value| {
        let blob = URL_SAFE_NO_PAD.decode(text(value)).expect("b64url");
        block_on(store.verify_did_closing(blob)).expect("a closing")
    };
    let keys = item("device-keys");
    assert_eq!(closed(&keys["close"]), text(&keys["did"]));
    let closings = item("closings");
    let rows = closings["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(closed(&rows[0]), text(&keys["did"]));
    let account = closed(&closings["account"]);
    let link = closed(&closings["link"]);
    assert!(account != link && account != text(&keys["did"]) && link != text(&keys["did"]));
}

#[test]
fn a_closed_store_signs_nothing_and_a_did_without_keys_is_no_closing() {
    let closed = DidComInterface::new("never-opened.db".to_string());
    let kat = kat();
    assert!(matches!(
        block_on(closed.sign_did_closing(closed_did(&kat))),
        Err(DidCommError::GeneralError { .. })
    ));

    let did = b"did:peer:2.Vz6MkClosed";
    let mut blob = b"NYXC\x01".to_vec();
    blob.extend_from_slice(&u16::try_from(did.len()).expect("short").to_be_bytes());
    blob.extend_from_slice(did);
    blob.extend_from_slice(&[0; 64]);
    assert!(matches!(
        block_on(closed.verify_did_closing(blob)),
        Err(DidCommError::PackingError { .. })
    ));
}
