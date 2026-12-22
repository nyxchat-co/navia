//! What the FFI entry points refuse before they touch a store: seeds that are not 32 bytes, and
//! DIDs and URIs that `validate_did` / `validate_uri` reject. None of these may panic, and none
//! needs an open store to be refused (except where the store is what is being opened).

use futures::executor::block_on;
use navia_core::ffi::interface::DidComInterface;
use navia_core::ffi::types::{DIDCommMessage, DidCommError};
use tempfile::TempDir;

const GOOD_DID: &str = "did:peer:2.Vz6Mkgood";

fn interface() -> (DidComInterface, TempDir) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("v.db").to_str().unwrap().to_string();
    (DidComInterface::new(path), dir)
}

fn open(interface: &DidComInterface, dir: &TempDir, seed: Vec<u8>) -> Result<(), DidCommError> {
    let path = dir.path().join("v.db").to_str().unwrap().to_string();
    block_on(interface.open(path, seed))
}

fn is_validation<T: std::fmt::Debug>(result: Result<T, DidCommError>) -> bool {
    matches!(result, Err(DidCommError::ValidationError { .. }))
}

fn message() -> DIDCommMessage {
    DIDCommMessage {
        created_time: None,
        id: "v-1".to_string(),
        msg_type: "https://example.org/protocols/1.0/ping".to_string(),
        body: "{}".to_string(),
        from: Some(GOOD_DID.to_string()),
        to: vec![GOOD_DID.to_string()],
    }
}

#[test]
fn a_seed_of_any_length_but_32_is_refused_without_a_panic() {
    for len in [0usize, 1, 31, 33, 64, 1024, 1025] {
        let (interface, dir) = interface();
        assert!(
            is_validation(open(&interface, &dir, vec![7u8; len])),
            "{len} bytes"
        );
        // Nothing was opened: the interface still says so.
        match block_on(interface.get("c".to_string(), "k".to_string())) {
            Err(DidCommError::GeneralError { message }) => assert_eq!(message, "Not initialized"),
            other => panic!("{len}: {other:?}"),
        }
    }
    let (interface, dir) = interface();
    open(&interface, &dir, vec![7u8; 32]).expect("32 bytes open the store");
}

#[test]
fn the_seed_error_does_not_echo_the_seed() {
    let (interface, dir) = interface();
    match open(&interface, &dir, vec![0xC3; 33]) {
        Err(DidCommError::ValidationError { message }) => {
            assert!(
                !message.contains("33") && !message.contains("195"),
                "{message}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// The outcome of both pack calls on the same input, so each case runs against each.
fn packs(
    interface: &DidComInterface,
    msg: DIDCommMessage,
    from: &str,
    to: &str,
) -> [(&'static str, Result<(), DidCommError>); 2] {
    [
        (
            "pack_direct",
            block_on(interface.pack_direct(msg.clone(), from.to_string(), to.to_string()))
                .map(|_| ()),
        ),
        (
            "pack_routed",
            block_on(interface.pack_routed(msg, from.to_string(), to.to_string())).map(|_| ()),
        ),
    ]
}

#[test]
fn a_bad_did_is_refused_at_pack_before_any_lookup() {
    // The interface is not open: a bad DID is a ValidationError, a good one reaches the
    // "Not initialized" check, so the refusal comes from the validator.
    let (interface, _dir) = interface();
    let bad = [
        "",
        "not-a-did",
        "did:",
        "did:peer",
        "did:peer:2.a b",
        "did:peer:2.<script>",
        &format!("did:peer:{}", "a".repeat(3000)),
    ];
    for did in bad {
        for (call, result) in packs(&interface, message(), did, GOOD_DID) {
            assert!(is_validation(result), "{call} from {did:?}");
        }
        for (call, result) in packs(&interface, message(), GOOD_DID, did) {
            assert!(is_validation(result), "{call} to {did:?}");
        }
    }
    for (call, unopened) in packs(&interface, message(), GOOD_DID, GOOD_DID) {
        assert!(
            matches!(unopened, Err(DidCommError::GeneralError { .. })),
            "{call}: {unopened:?}"
        );
    }
}

#[test]
fn a_did_url_is_refused_as_sender_or_recipient() {
    // The receiver compares the plaintext `from` with the DID of the key id, so a key id
    // passed as the sender never matches, and one passed as the recipient would put a key id in
    // the forward's `next`.
    let (interface, _dir) = interface();
    let url = format!("{GOOD_DID}#key-2");
    for (call, result) in packs(&interface, message(), &url, GOOD_DID) {
        assert!(is_validation(result), "{call} from a DID URL");
    }
    for (call, result) in packs(&interface, message(), GOOD_DID, &url) {
        assert!(is_validation(result), "{call} to a DID URL");
    }
}

#[test]
fn a_message_from_another_did_than_the_sender_is_refused() {
    let (interface, _dir) = interface();
    let msg = DIDCommMessage {
        created_time: None,
        from: Some("did:peer:2.Vz6Mkother".to_string()),
        ..message()
    };
    for (call, result) in packs(&interface, msg, GOOD_DID, GOOD_DID) {
        assert!(is_validation(result), "{call}");
    }
}

#[test]
fn a_body_over_the_cap_is_refused_at_pack() {
    let (interface, _dir) = interface();
    let msg = DIDCommMessage {
        created_time: None,
        body: "a".repeat(1_048_577),
        ..message()
    };
    for (call, result) in packs(&interface, msg, GOOD_DID, GOOD_DID) {
        assert!(is_validation(result), "{call}");
    }
}

#[test]
fn a_bad_uri_or_routing_key_is_refused_at_generate_did() {
    let (interface, dir) = interface();
    open(&interface, &dir, vec![3u8; 32]).unwrap();
    for uri in [
        "",
        "not-a-uri",
        "ftp://example.com",
        "wss://example.com/ws",
        &format!("https://{}", "a".repeat(3000)),
    ] {
        assert!(
            is_validation(block_on(interface.generate_did(uri.to_string(), vec![]))),
            "{uri:?}"
        );
    }
    for key in ["", "mediator", "did:", "did:peer:2.<x>"] {
        assert!(
            is_validation(block_on(interface.generate_did(
                "https://example.com/didcomm".to_string(),
                vec![key.to_string()]
            ))),
            "{key:?}"
        );
    }
    let did = block_on(interface.generate_did(
        "https://example.com/didcomm".to_string(),
        vec![GOOD_DID.to_string()],
    ));
    assert!(did.is_ok(), "{did:?}");
}
