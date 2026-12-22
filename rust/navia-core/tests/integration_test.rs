//! Integration tests for the complete DIDComm message flow
//!
//! These tests verify the end-to-end functionality of the library,
//! ensuring all components work together correctly.

use futures::executor::block_on;
use navia_core::ffi::types::{DIDCommMessage, KeyValue};
use navia_core::DidComInterface;

mod common;
use common::{Mediator, MEDIATOR_URI};
use tempfile::TempDir;
use zeroize::Zeroize;

/// Helper function to create a test database with a temporary directory and a seed
fn create_test_db(seed_byte: u8) -> (DidComInterface, TempDir) {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let db_path = temp_dir.path().join("test.db");

    let interface = DidComInterface::new(db_path.to_string_lossy().to_string());

    let mut seed = vec![seed_byte; 32];
    block_on(interface.open(db_path.to_string_lossy().to_string(), seed.clone()))
        .expect("Failed to open database");

    // Verify seed is zeroized in our local copy
    seed.zeroize();

    (interface, temp_dir)
}

/// Helper function to create a simple test database (for tests that don't use pack/unpack)
fn create_simple_test_db() -> (DidComInterface, TempDir) {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let db_path = temp_dir.path().join("test.db");

    let interface = DidComInterface::new(db_path.to_string_lossy().to_string());

    let mut seed = vec![42u8; 32];
    block_on(interface.open(db_path.to_string_lossy().to_string(), seed.clone()))
        .expect("Failed to open database");

    seed.zeroize();

    (interface, temp_dir)
}

#[test]
fn a_message_packs_through_the_mediator_and_unpacks() {
    let mediator = Mediator::new();

    let (alice_interface, _alice_dir) = create_test_db(1);
    let (bob_interface, _bob_dir) = create_test_db(2);

    let alice_did = block_on(
        alice_interface.generate_did(MEDIATOR_URI.to_string(), vec![mediator.did().to_string()]),
    )
    .expect("Failed to generate Alice's DID");

    let bob_did = block_on(
        bob_interface.generate_did(MEDIATOR_URI.to_string(), vec![mediator.did().to_string()]),
    )
    .expect("Failed to generate Bob's DID");

    let original_message = DIDCommMessage {
        created_time: None,
        id: "test-message-123".to_string(),
        msg_type: "https://didcomm.org/basicmessage/2.0/message".to_string(),
        body: r#"{"content": "Hello Bob!", "timestamp": "2024-01-01T12:00:00Z"}"#.to_string(),
        from: Some(alice_did.clone()),
        to: vec![bob_did.clone()],
    };

    let packed = block_on(alice_interface.pack_routed(
        original_message.clone(),
        alice_did.clone(),
        bob_did.clone(),
    ))
    .expect("Failed to pack message");

    assert!(packed.frame.contains("ciphertext"));
    assert!(packed.frame.contains("protected"));
    assert_eq!(packed.service_endpoint, MEDIATOR_URI);

    let (forward, queued) = mediator.open_forward(&packed.frame);
    assert_eq!(forward.id, packed.ack_id);
    assert_eq!(forward.body["next"].as_str().unwrap(), bob_did);

    // Bob unpacks the queued frame: the sender is Alice and proven
    let received = block_on(bob_interface.unpack(queued)).expect("Bob should unpack the frame");
    assert_eq!(received.id, original_message.id);
    assert_eq!(received.from, alice_did);
    let body: serde_json::Value = serde_json::from_str(&received.body).unwrap();
    let sent: serde_json::Value = serde_json::from_str(&original_message.body).unwrap();
    assert_eq!(body, sent);
}

#[test]
fn a_message_without_from_is_sent_from_the_sender() {
    let mediator = Mediator::new();

    let (alice_interface, _alice_dir) = create_test_db(1);
    let (bob_interface, _bob_dir) = create_test_db(2);

    let bob_did = block_on(
        bob_interface.generate_did(MEDIATOR_URI.to_string(), vec![mediator.did().to_string()]),
    )
    .expect("Failed to generate Bob's DID");
    let alice_did = block_on(
        alice_interface.generate_did(MEDIATOR_URI.to_string(), vec![mediator.did().to_string()]),
    )
    .expect("Failed to generate Alice's DID");

    // No 'from' and no 'to': the arguments of pack_routed fill both in. There is no anonymous
    // message: a frame always carries a proven sender.
    let message = DIDCommMessage {
        created_time: None,
        id: "no-from-456".to_string(),
        msg_type: "https://example.org/protocols/1.0/ping".to_string(),
        body: "{}".to_string(),
        from: None,
        to: vec![],
    };

    let packed = block_on(alice_interface.pack_routed(message, alice_did.clone(), bob_did.clone()))
        .expect("Failed to pack the message");
    let (_forward, queued) = mediator.open_forward(&packed.frame);
    let received = block_on(bob_interface.unpack(queued)).expect("Bob should unpack the frame");

    assert_eq!(received.from, alice_did);
    assert_eq!(received.to, vec![bob_did]);
}

#[test]
fn storage_round_trips_an_entry() {
    let (interface, _temp_dir) = create_simple_test_db();

    block_on(interface.insert(
        "test_category".to_string(),
        "test_key".to_string(),
        "test_value".to_string(),
    ))
    .expect("Failed to insert");

    let retrieved = block_on(interface.get("test_category".to_string(), "test_key".to_string()))
        .expect("Failed to get");

    assert_eq!(retrieved, "test_value");

    block_on(interface.update(
        "test_category".to_string(),
        "test_key".to_string(),
        "updated_value".to_string(),
    ))
    .expect("Failed to update");

    let updated = block_on(interface.get("test_category".to_string(), "test_key".to_string()))
        .expect("Failed to get updated value");

    assert_eq!(updated, "updated_value");

    block_on(interface.remove("test_category".to_string(), "test_key".to_string()))
        .expect("Failed to remove");

    let removed = block_on(interface.get("test_category".to_string(), "test_key".to_string()))
        .expect("Failed to get removed value");

    assert_eq!(removed, "");
}

#[test]
fn batch_storage_calls_cover_every_entry() {
    let (interface, _temp_dir) = create_simple_test_db();

    let items = vec![
        KeyValue {
            key: "key1".to_string(),
            value: "value1".to_string(),
            metadata: None,
        },
        KeyValue {
            key: "key2".to_string(),
            value: "value2".to_string(),
            metadata: Some("test-metadata".to_string()),
        },
        KeyValue {
            key: "key3".to_string(),
            value: "value3".to_string(),
            metadata: None,
        },
    ];

    block_on(interface.insert_batch("batch_test".to_string(), items))
        .expect("Failed to insert batch");

    let keys = vec![
        "key1".to_string(),
        "key2".to_string(),
        "key3".to_string(),
        "key4".to_string(),
    ];
    let results =
        block_on(interface.get_batch("batch_test".to_string(), keys)).expect("Failed to get batch");

    assert_eq!(results.len(), 3); // key4 doesn't exist
    assert!(results
        .iter()
        .any(|kv| kv.key == "key1" && kv.value == "value1"));
    assert!(results
        .iter()
        .any(|kv| kv.key == "key2" && kv.value == "value2"));
    assert!(results
        .iter()
        .any(|kv| kv.key == "key3" && kv.value == "value3"));
}

#[test]
fn a_nested_json_body_survives_pack_and_unpack() {
    // For self-messaging without mediator, use pack_direct
    let (interface, _temp_dir) = create_simple_test_db();

    let did = block_on(interface.generate_did("https://example.com/didcomm".to_string(), vec![]))
        .expect("Failed to generate DID");

    let complex_body = r#"{
        "content": "Test message",
        "attachments": [
            {
                "id": "attachment-1",
                "mime_type": "application/json",
                "data": {
                    "base64": "eyJ0ZXN0IjogImRhdGEifQ=="
                }
            }
        ],
        "metadata": {
            "priority": "high",
            "tags": ["important", "urgent"]
        }
    }"#;

    let message = DIDCommMessage {
        created_time: None,
        id: "complex-message-789".to_string(),
        msg_type: "https://example.org/protocols/1.0/data-transfer".to_string(),
        body: complex_body.to_string(),
        from: Some(did.clone()),
        to: vec![did.clone()],
    };

    let packed = block_on(interface.pack_direct(message.clone(), did.clone(), did.clone()))
        .expect("Failed to pack complex message");

    let unpacked = block_on(interface.unpack(packed)).expect("Failed to unpack complex message");

    let original_json: serde_json::Value = serde_json::from_str(complex_body).unwrap();
    let unpacked_json: serde_json::Value = serde_json::from_str(&unpacked.body).unwrap();
    assert_eq!(unpacked_json, original_json);

    let parsed: serde_json::Value =
        serde_json::from_str(&unpacked.body).expect("Failed to parse unpacked body as JSON");

    assert_eq!(parsed["content"], "Test message");
    assert_eq!(parsed["attachments"][0]["id"], "attachment-1");
    assert_eq!(parsed["metadata"]["priority"], "high");
}

#[test]
fn a_plain_string_body_survives_pack_and_unpack() {
    // Plain-text bodies travel as JSON strings and come back from unpack
    // verbatim, without JSON quoting (regression guard for 1.3.2).
    let (interface, _temp_dir) = create_simple_test_db();

    let did = block_on(interface.generate_did("https://example.com/didcomm".to_string(), vec![]))
        .expect("Failed to generate DID");

    let bodies = [
        "hello",
        "",
        "42",
        "true",
        "null",
        "say \"hi\"\n\u{2713}",
        "{broken",
    ];

    for (index, body) in bodies.iter().enumerate() {
        let message = DIDCommMessage {
            created_time: None,
            id: format!("plain-body-{index}"),
            msg_type: "https://didcomm.org/basicmessage/2.0/message".to_string(),
            body: body.to_string(),
            from: Some(did.clone()),
            to: vec![did.clone()],
        };

        let packed = block_on(interface.pack_direct(message, did.clone(), did.clone()))
            .expect("Failed to pack plain-text message");
        let unpacked = block_on(interface.unpack(packed)).expect("Failed to unpack message");

        assert_eq!(
            unpacked.body, *body,
            "body {body:?} changed in the round trip"
        );
        assert_eq!(unpacked.id, format!("plain-body-{index}"));
    }
}
