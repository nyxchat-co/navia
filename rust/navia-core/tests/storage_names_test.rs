//! Every storage entry point holds a name to the same rules: `insert` and `get` always did, the
//! batch calls, `update` and `remove` did not.

use futures::executor::block_on;
use navia_core::ffi::types::{DidCommError, KeyValue};
use navia_core::DidComInterface;
use tempfile::TempDir;

const CATEGORY: &str = "names";

fn open_db() -> (DidComInterface, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("names.db").to_string_lossy().to_string();
    let interface = DidComInterface::new(path.clone());
    block_on(interface.open(path, vec![3u8; 32])).expect("open");
    (interface, dir)
}

fn pair(key: &str) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: "1".to_string(),
        metadata: None,
    }
}

fn is_validation_error<T>(result: Result<T, DidCommError>) -> bool {
    matches!(result, Err(DidCommError::ValidationError { .. }))
}

#[test]
fn a_batch_with_one_bad_key_stores_nothing() {
    let (db, _dir) = open_db();

    let batch = vec![pair("good"), pair("a.b")];
    assert!(is_validation_error(block_on(
        db.insert_batch(CATEGORY.to_string(), batch)
    )));
    // `good` came first and is not there: the keys are checked before the first insert
    let found =
        block_on(db.get_batch(CATEGORY.to_string(), vec!["good".to_string()])).expect("get_batch");
    assert!(found.is_empty());
}

#[test]
fn a_batch_key_that_get_refuses_is_refused_on_the_way_in() {
    let (db, _dir) = open_db();

    assert!(is_validation_error(block_on(
        db.get(CATEGORY.to_string(), "a.b".to_string())
    )));
    assert!(is_validation_error(block_on(
        db.insert_batch(CATEGORY.to_string(), vec![pair("a.b")])
    )));
    assert!(is_validation_error(block_on(
        db.get_batch(CATEGORY.to_string(), vec!["a.b".to_string()])
    )));
    assert!(is_validation_error(block_on(db.update(
        CATEGORY.to_string(),
        "a.b".to_string(),
        "2".to_string()
    ))));
}

#[test]
fn a_bad_category_is_refused_by_every_call() {
    let (db, _dir) = open_db();
    let long = "c".repeat(65);

    for category in ["", "a b", long.as_str()] {
        let category = category.to_string();
        assert!(is_validation_error(block_on(db.update(
            category.clone(),
            "k".to_string(),
            "v".to_string()
        ))));
        assert!(is_validation_error(block_on(
            db.remove(category.clone(), "k".to_string())
        )));
        assert!(is_validation_error(block_on(
            db.insert_batch(category.clone(), vec![pair("k")])
        )));
        assert!(is_validation_error(block_on(
            db.get_batch(category, vec!["k".to_string()])
        )));
    }
}

#[test]
fn a_control_character_in_a_name_is_refused_by_remove() {
    let (db, _dir) = open_db();

    for name in ["", "a\nb", "a\0b"] {
        assert!(
            is_validation_error(block_on(db.remove(CATEGORY.to_string(), name.to_string()))),
            "{name:?}"
        );
    }
}

#[test]
fn remove_still_deletes_the_did_keys_the_secret_category_holds() {
    let (db, _dir) = open_db();
    let did = block_on(db.generate_did("https://a.example.com/didcomm".to_string(), vec![]))
        .expect("did");

    let before = block_on(db.export_entries("secret".to_string())).expect("export");
    assert!(!before.is_empty());
    for entry in &before {
        assert!(entry.key.contains('#'), "{}", entry.key);
        assert!(entry.key.starts_with(&did));
        block_on(db.remove("secret".to_string(), entry.key.clone())).expect("remove");
    }
    let after = block_on(db.export_entries("secret".to_string())).expect("export");
    assert!(after.is_empty());
}
