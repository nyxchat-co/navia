//! Tests for the backup exports: `export_entries` and `derive_key_argon2id`.

use futures::executor::block_on;
use navia_core::ffi::interface::derive_key_argon2id;
use navia_core::ffi::types::{DIDCommMessage, KeyValue, RawEntry};
use navia_core::{DidComInterface, DidCommError};
use tempfile::TempDir;

fn open_db() -> (DidComInterface, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("export.db").to_string_lossy().to_string();
    let interface = DidComInterface::new(path.clone());
    block_on(interface.open(path, vec![7u8; 32])).expect("open");
    (interface, dir)
}

fn kv(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: value.to_string(),
        metadata: None,
    }
}

#[test]
fn export_entries_returns_every_entry_of_the_category_only() {
    let (interface, _dir) = open_db();
    block_on(interface.insert_batch(
        "contacts".to_string(),
        vec![kv("alice", "A"), kv("bob", "B")],
    ))
    .expect("insert contacts");
    block_on(interface.insert_batch("settings".to_string(), vec![kv("theme", "dark")]))
        .expect("insert settings");

    let mut got = block_on(interface.export_entries("contacts".to_string())).expect("export");
    got.sort_by(|a, b| a.key.cmp(&b.key));

    assert_eq!(got.len(), 2);
    assert_eq!(got[0].key, "alice");
    assert_eq!(got[1].key, "bob");
    // The stored form: `insert` stores the JSON encoding of the string.
    assert_eq!(&got[0].value[..], b"\"A\"");
    assert_eq!(&got[1].value[..], b"\"B\"");

    let none = block_on(interface.export_entries("absent".to_string())).expect("export empty");
    assert!(none.is_empty());
}

#[test]
fn export_entries_includes_secrets() {
    let (interface, _dir) = open_db();
    block_on(interface.generate_did("https://m.example.com/didcomm".to_string(), vec![]))
        .expect("did");
    let secrets = block_on(interface.export_entries("secret".to_string())).expect("export");
    assert!(!secrets.is_empty());
    assert!(secrets
        .iter()
        .all(|s| !s.key.is_empty() && !s.value.is_empty()));
}

#[test]
fn argon2id_matches_the_known_answer() {
    // Cross-checked with OpenSSL 3 `kdf ARGON2ID` (which reproduces RFC 9106's vector), at the
    // smallest cost `derive_key_argon2id` accepts: 64 MiB, three passes, one lane.
    let salt: Vec<u8> = (0u8..16).collect();
    let key = derive_key_argon2id(b"correct horse battery staple".to_vec(), salt, 65_536, 3, 1)
        .expect("derive");
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "0d1a3c6523c8f06e4e0af9c515aa5b5448cfebd6838f2d52c3d8b6ef8ddc3c2e"
    );
}

#[test]
fn argon2id_takes_what_the_backup_writers_use() {
    // Android writes 128 MiB (64 MiB on a low-RAM device), three passes, one lane.
    let salt = vec![7u8; 16];
    for m_kib in [65_536u32, 131_072] {
        let key = derive_key_argon2id(b"pw".to_vec(), salt.clone(), m_kib, 3, 1).expect("derive");
        assert_eq!(key.len(), 32);
    }
}

#[test]
fn argon2id_refuses_costs_below_the_floor() {
    // 64 MiB and three passes are the floor outside test code: the old 8 MiB / one pass is refused.
    let salt = vec![1u8; 16];
    let is_validation =
        |r: Result<Vec<u8>, DidCommError>| matches!(r, Err(DidCommError::ValidationError { .. }));
    for (m_kib, t) in [
        (8192, 1),
        (8192, 3),
        (65_535, 3),
        (32_768, 3),
        (65_536, 2),
        (65_536, 1),
        (131_072, 2),
    ] {
        assert!(
            is_validation(derive_key_argon2id(
                b"pw".to_vec(),
                salt.clone(),
                m_kib,
                t,
                1
            )),
            "m={m_kib} t={t}"
        );
    }
}

#[test]
fn argon2id_refuses_bad_input() {
    let salt = vec![1u8; 16];
    let pass = b"pw".to_vec();
    let is_validation =
        |r: Result<Vec<u8>, DidCommError>| matches!(r, Err(DidCommError::ValidationError { .. }));
    // Each case is valid at 64 MiB, three passes, one lane except for the one thing it changes.
    assert!(is_validation(derive_key_argon2id(
        vec![],
        salt.clone(),
        65_536,
        3,
        1
    )));
    assert!(is_validation(derive_key_argon2id(
        pass.clone(),
        vec![1u8; 15],
        65_536,
        3,
        1
    )));
    assert!(is_validation(derive_key_argon2id(
        pass.clone(),
        salt.clone(),
        262_145,
        3,
        1
    )));
    assert!(is_validation(derive_key_argon2id(
        pass.clone(),
        salt.clone(),
        65_536,
        11,
        1
    )));
    assert!(is_validation(derive_key_argon2id(
        pass.clone(),
        salt.clone(),
        65_536,
        3,
        0
    )));
    assert!(is_validation(derive_key_argon2id(pass, salt, 65_536, 3, 5)));
}

#[test]
fn argon2id_error_text_carries_no_input() {
    let err = derive_key_argon2id(b"hunter2-secret".to_vec(), vec![0xABu8; 4], 65_536, 3, 1)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("hunter2"));
    assert_eq!(err, "Validation error: salt is shorter than 16 bytes");
}

#[test]
fn exported_secrets_import_into_a_fresh_store_and_unpack() {
    let (a, _dir_a) = open_db();
    let did_a = block_on(a.generate_did("https://a.example.com/didcomm".to_string(), vec![]))
        .expect("did a");

    // Another party packs a message to A's DID.
    let dir_c = TempDir::new().expect("temp dir");
    let path_c = dir_c.path().join("c.db").to_string_lossy().to_string();
    let c = DidComInterface::new(path_c.clone());
    block_on(c.open(path_c, vec![9u8; 32])).expect("open c");
    let did_c = block_on(c.generate_did("https://c.example.com/didcomm".to_string(), vec![]))
        .expect("did c");
    let message = DIDCommMessage {
        created_time: None,
        id: "restore-1".to_string(),
        msg_type: "https://example.org/protocols/1.0/ping".to_string(),
        body: "{\"hello\":\"world\"}".to_string(),
        from: Some(did_c.clone()),
        to: vec![did_a.clone()],
    };
    let packed = block_on(c.pack_direct(message, did_c, did_a)).expect("pack");

    // Restore A's secrets into a fresh store B with a different key.
    let secrets = block_on(a.export_entries("secret".to_string())).expect("export");
    let dir_b = TempDir::new().expect("temp dir");
    let path_b = dir_b.path().join("b.db").to_string_lossy().to_string();
    let b = DidComInterface::new(path_b.clone());
    block_on(b.open(path_b, vec![5u8; 32])).expect("open b");
    block_on(b.import_entries("secret".to_string(), secrets.clone())).expect("import");

    let unpacked = block_on(b.unpack(packed)).expect("B unpacks a message packed to A's DID");
    assert_eq!(unpacked.id, "restore-1");

    // The bytes survive unchanged, and a second import of the same entries is refused.
    let mut again = block_on(b.export_entries("secret".to_string())).expect("export b");
    let mut orig = secrets.clone();
    again.sort_by(|x, y| x.key.cmp(&y.key));
    orig.sort_by(|x, y| x.key.cmp(&y.key));
    assert_eq!(again.len(), orig.len());
    assert!(again
        .iter()
        .zip(&orig)
        .all(|(x, y)| x.key == y.key && x.value[..] == y.value[..]));
    assert!(block_on(b.import_entries("secret".to_string(), secrets)).is_err());
}

#[test]
fn import_refuses_an_empty_key_and_an_unopened_store() {
    let (interface, _dir) = open_db();
    let bad = vec![RawEntry {
        key: String::new(),
        value: vec![1].into(),
    }];
    assert!(matches!(
        block_on(interface.import_entries("c".to_string(), bad)),
        Err(DidCommError::ValidationError { .. })
    ));

    let closed = DidComInterface::new("x".to_string());
    match block_on(closed.export_entries("c".to_string())) {
        Err(DidCommError::GeneralError { message }) => assert_eq!(message, "Not initialized"),
        _ => panic!("expected Not initialized"),
    }
}
