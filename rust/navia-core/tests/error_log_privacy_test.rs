//! The error log is off by default and holds no peer DID when it is on.
//!
//! One test, because the log is process-wide state: the default has to be observed before
//! anything turns it on, and this file is its own test binary.

use futures::executor::block_on;
use navia_core::ffi::interface::DidComInterface;
use navia_core::ffi::types::{DIDCommMessage, DidCommError};
use serde_json::Value;
use tempfile::{NamedTempFile, TempDir};

/// A DID with a character `validate_did` refuses, so that the refusal names it in its message.
const PEER_DID: &str =
    "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK.Ez6LSbysY2xFMRpGM<b7";

fn message(from: &str) -> DIDCommMessage {
    DIDCommMessage {
        created_time: None,
        id: "log-1".to_string(),
        msg_type: "https://example.org/protocols/1.0/ping".to_string(),
        body: "{}".to_string(),
        from: Some(from.to_string()),
        to: vec!["did:peer:2.recipient".to_string()],
    }
}

fn entries(interface: &DidComInterface) -> Vec<Value> {
    serde_json::from_str(&interface.export_error_logs().unwrap()).unwrap()
}

#[test]
fn the_error_log_is_off_by_default_and_redacts_dids_when_on() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("log.db").to_str().unwrap().to_string();
    let interface = DidComInterface::new(db_path.clone());
    let log_file = NamedTempFile::new().unwrap();
    interface
        .init_error_logging(log_file.path().to_str().unwrap().to_string())
        .unwrap();

    // Off by default: an error that names a peer DID leaves nothing behind.
    let refused = block_on(interface.pack_direct(
        message(PEER_DID),
        PEER_DID.to_string(),
        PEER_DID.to_string(),
    ));
    assert!(matches!(refused, Err(DidCommError::ValidationError { .. })));
    assert!(entries(&interface).is_empty());
    assert_eq!(std::fs::read_to_string(log_file.path()).unwrap(), "");

    // On: the error is recorded, and neither the export nor the file holds the DID.
    interface.set_error_logging_enabled(true).unwrap();
    let refused = block_on(interface.pack_direct(
        message(PEER_DID),
        PEER_DID.to_string(),
        PEER_DID.to_string(),
    ));
    // The caller still gets the refusal that names the DID it passed in.
    match refused {
        Err(DidCommError::ValidationError { message }) => assert!(message.contains("Vz6Mkha")),
        other => panic!("expected a ValidationError, got {other:?}"),
    }
    let logged = entries(&interface);
    assert!(!logged.is_empty());
    let file = std::fs::read_to_string(log_file.path()).unwrap();
    for text in [interface.export_error_logs().unwrap(), file] {
        assert!(!text.contains("Vz6Mkha"), "{text}");
        assert!(!text.contains("Ez6LSby"), "{text}");
        assert!(text.contains("did:peer:["), "{text}");
        assert!(text.contains("Invalid DID"), "{text}");
    }

    // Off again: nothing more is recorded.
    interface.set_error_logging_enabled(false).unwrap();
    let before = entries(&interface).len();
    let _ = block_on(interface.pack_direct(
        message(PEER_DID),
        PEER_DID.to_string(),
        PEER_DID.to_string(),
    ));
    assert_eq!(entries(&interface).len(), before);
}
