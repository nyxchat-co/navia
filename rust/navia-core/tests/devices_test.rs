//! The signed device list through `DidComInterface`, against `fixtures/devices_kat.json`, and the
//! body fixtures of `fixtures/sync_v1.json`.
//!
//! Both fixtures are shared with the apps. The root key of the list is the RFC 8032 section 7.1
//! test 2 key put into a `did:peer:2` DID, and its signature was computed outside this crate
//! (Python `cryptography`).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures::executor::block_on;
use navia_core::core::devices::{self, Device, DeviceList};
use navia_core::ffi::devices::{device_list_tag, LinkedDevice};
use navia_core::ffi::types::{NaviaSecretBytes, RawEntry};
use navia_core::{DidComInterface, DidCommError};
use navia_didcomm::secrets::{Secret, SecretMaterial, SecretType};
use serde_json::{json, Value};
use tempfile::TempDir;

const KAT: &str = include_str!("fixtures/devices_kat.json");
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

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn devices_of(kat: &Value) -> Vec<LinkedDevice> {
    kat["list"]["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|d| LinkedDevice {
            did: text(&d["did"]).to_string(),
            ik: unhex(&d["ik"]),
        })
        .collect()
}

fn root_did(kat: &Value) -> String {
    text(&kat["root"]["did"]).to_string()
}

/// The authentication key part (`V...`) of a `did:peer:2`.
fn auth_key_of(did: &str) -> &str {
    did.split('.').nth(1).expect("a did:peer:2 has a V part")
}

/// An open store that holds the `#key-1` secret of the fixture's root.
fn store_with_root_key() -> (DidComInterface, TempDir) {
    let kat = kat();
    let root = &kat["root"];
    let secret = Secret {
        id: text(&root["secret_id"]).to_string(),
        type_: SecretType::JsonWebKey2020,
        secret_material: SecretMaterial::JWK {
            private_key_jwk: json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "d": b64url(&unhex(&root["ed25519_secret"])),
                "x": b64url(&unhex(&root["ed25519_public"])),
            }),
        },
    };
    let dir = TempDir::new().expect("a temp dir");
    let db_path = dir.path().join("root.db").to_string_lossy().to_string();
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
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let blob = block_on(store.sign_device_list(
        text(&kat["root"]["did"]).to_string(),
        7,
        devices_of(&kat),
    ))
    .expect("sign");
    assert_eq!(hex::encode(&blob), text(&kat["list"]["blob_hex"]));
    assert_eq!(b64url(&blob), text(&kat["list"]["blob_b64url"]));
    assert_eq!(&blob[blob.len() - 64..], unhex(&kat["list"]["signature"]));
}

#[test]
fn an_empty_list_signs_and_verifies() {
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let blob = block_on(store.sign_device_list(text(&kat["root"]["did"]).to_string(), 1, vec![]))
        .expect("sign");
    assert_eq!(hex::encode(&blob), text(&kat["empty_list"]["blob_hex"]));
    let list = block_on(store.verify_device_list(blob, root_did(&kat))).expect("verify");
    assert_eq!(list.version, 1);
    assert!(list.devices.is_empty());
}

#[test]
fn verifying_the_fixture_gives_its_list_and_tag() {
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let list = block_on(store.verify_device_list(unhex(&kat["list"]["blob_hex"]), root_did(&kat)))
        .expect("list");
    assert_eq!(list.version, 7);
    assert_eq!(list.root_did, text(&kat["root"]["did"]));
    assert_eq!(list.devices, devices_of(&kat));
    assert_eq!(list.tag, text(&kat["list"]["tag_b64url"]));
    assert_eq!(
        list.tag,
        device_list_tag(unhex(&kat["list"]["blob_hex"])).expect("tag")
    );
}

#[test]
fn the_tag_function_needs_no_store_and_refuses_a_malformed_blob() {
    let kat = kat();
    let blob = unhex(&kat["list"]["blob_hex"]);
    assert_eq!(
        device_list_tag(blob.clone()).expect("tag"),
        text(&kat["list"]["tag_b64url"])
    );
    assert!(matches!(
        device_list_tag(blob[..blob.len() - 1].to_vec()),
        Err(DidCommError::ValidationError { .. })
    ));
}

#[test]
fn a_changed_byte_a_truncated_blob_and_another_roots_signature_are_refused() {
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let blob = unhex(&kat["list"]["blob_hex"]);

    for index in [0, 6, 20, blob.len() / 2, blob.len() - 1] {
        let mut changed = blob.clone();
        changed[index] ^= 0x80;
        assert!(
            block_on(store.verify_device_list(changed, root_did(&kat))).is_err(),
            "byte {index}"
        );
    }
    assert!(
        block_on(store.verify_device_list(blob[..blob.len() - 1].to_vec(), root_did(&kat)))
            .is_err()
    );

    // The same list, signed by another root's key under the same root DID.
    let other_key: [u8; 32] = unhex(&kat["other_root"]["ed25519_secret"])
        .try_into()
        .expect("32 bytes");
    let list = DeviceList {
        version: 7,
        root_did: text(&kat["root"]["did"]).to_string(),
        devices: devices_of(&kat)
            .into_iter()
            .map(|d| Device {
                did: d.did,
                ik: d.ik.try_into().expect("32 bytes"),
            })
            .collect(),
    };
    let forged = devices::sign(&list, &other_key).expect("sign");
    assert!(matches!(
        block_on(store.verify_device_list(forged, root_did(&kat))),
        Err(DidCommError::ValidationError { .. })
    ));
}

#[test]
fn a_list_of_another_root_than_the_expected_one_is_refused() {
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let blob = unhex(&kat["list"]["blob_hex"]);
    let other = text(&kat["other_root"]["did"]).to_string();
    assert!(matches!(
        block_on(store.verify_device_list(blob, other)),
        Err(DidCommError::ValidationError { .. })
    ));
}

#[test]
fn the_fixture_devices_have_keys_of_their_own() {
    let kat = kat();
    let devices = devices_of(&kat);
    let keys = [
        auth_key_of(text(&kat["root"]["did"])),
        auth_key_of(&devices[0].did),
        auth_key_of(&devices[1].did),
    ];
    assert!(keys[0] != keys[1] && keys[0] != keys[2] && keys[1] != keys[2]);
}

#[test]
fn a_fifth_device_and_a_bad_key_length_are_refused_when_signing() {
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let root = text(&kat["root"]["did"]).to_string();
    let device = |n: u8| LinkedDevice {
        did: format!("did:peer:2.Vz6MkDevice{n}"),
        ik: vec![n; 32],
    };

    let five = (1..=5).map(device).collect();
    assert!(matches!(
        block_on(store.sign_device_list(root.clone(), 2, five)),
        Err(DidCommError::ValidationError { .. })
    ));
    let short = vec![LinkedDevice {
        ik: vec![1; 31],
        ..device(1)
    }];
    assert!(matches!(
        block_on(store.sign_device_list(root.clone(), 2, short)),
        Err(DidCommError::ValidationError { .. })
    ));
    let own_did = vec![LinkedDevice {
        did: root.clone(),
        ..device(1)
    }];
    assert!(matches!(
        block_on(store.sign_device_list(root, 2, own_did)),
        Err(DidCommError::ValidationError { .. })
    ));
}

#[test]
fn a_root_without_its_key_in_the_store_cannot_sign() {
    let (store, _dir) = store_with_root_key();
    let kat = kat();
    let other = text(&kat["other_root"]["did"]).to_string();
    assert!(matches!(
        block_on(store.sign_device_list(other, 1, vec![])),
        Err(DidCommError::PackingError { .. })
    ));
}

#[test]
fn the_devices_body_of_the_sync_fixture_carries_a_list_that_verifies_under_its_dl() {
    let (store, _dir) = store_with_root_key();
    let sync: Value = serde_json::from_str(SYNC).expect("the fixture is JSON");

    let list = URL_SAFE_NO_PAD
        .decode(text(&sync["devices"]["body"]["list"]))
        .expect("b64url");
    let verified =
        block_on(store.verify_device_list(list.clone(), root_did(&kat()))).expect("verified");
    assert_eq!(verified.tag, text(&sync["dl_of_list"]));
    assert_eq!(
        text(&sync["message_with_dl"]["dl"]),
        text(&sync["dl_of_list"])
    );
    assert_eq!(
        device_list_tag(list).expect("tag"),
        text(&sync["dl_of_list"])
    );

    let in_band = URL_SAFE_NO_PAD
        .decode(text(&sync["in_band"]["body"]["devices"]))
        .expect("b64url");
    assert_eq!(b64url(&in_band), text(&sync["devices"]["body"]["list"]));
}

#[test]
fn every_sync_item_of_the_fixture_has_a_known_type_and_a_unique_one() {
    const KNOWN: [&str; 19] = [
        "sent",
        "recv",
        "read",
        "conv",
        "local-delete",
        "settings",
        "contact",
        "device-keys",
        "lists",
        "unlink",
        "account-delete",
        "left",
        "snapshot",
        "ask",
        "answer",
        "tokens",
        "ring",
        "closings-want",
        "closings",
    ];
    let sync: Value = serde_json::from_str(SYNC).expect("the fixture is JSON");
    let items = sync["sync"]["body"]["items"].as_array().expect("items");
    let types: Vec<&str> = items.iter().map(|item| text(&item["t"])).collect();
    assert_eq!(types, KNOWN);
}
