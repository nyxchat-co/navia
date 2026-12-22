//! End-to-end tests for the sealed-sender wire through the FFI
//!
//! `DidComInterface::pack_routed` seals a message for a peer's mediator, and
//! `DidComInterface::unpack` returns a message only when its sender is proven and its time fields
//! are current. The genuine frames come from two `DidComInterface`s and a mediator
//! (`tests/common`). The hostile ones come from raw messaging library stores outside the FFI, since
//! navia-didcomm refuses to pack most of them: a plaintext or a bare JWS, an anoncrypt layer
//! around a message that names a `from`, an authcrypt layer whose `from` is not the sender, and
//! anoncrypt around a JWS. Each hostile frame has a control that is the same frame made
//! genuine, so a refusal is the proof's and not the setup's.

mod common;

use common::{
    now, plaintext, protected_header, Mediator, Peer, FORWARD_TYPE, MEDIATOR_URI, MSG_TYPE, TTL,
};
use futures::executor::block_on;
use navia_core::core::constants::{MAX_FRAME_SIZE, MAX_MESSAGE_SIZE};
use navia_core::ffi::types::{Channel, DIDCommMessage, UnpackedMessage};
use navia_core::{DidComInterface, DidCommError};
use navia_didcomm::{Message as WireMessage, PadFloor};
use serde_json::{json, Value};
use tempfile::TempDir;

/// Opens a `DidComInterface` on a fresh store and generates one DID in it that names
/// `routing_keys`.
fn party(seed: u8, routing_keys: Vec<String>) -> (DidComInterface, String, TempDir) {
    let dir = TempDir::new().expect("Failed to create temp dir");
    let db_path = dir.path().join("party.db").to_string_lossy().to_string();

    let interface = DidComInterface::new(db_path.clone());
    block_on(interface.open(db_path, vec![seed; 32])).expect("Failed to open database");
    let did = block_on(interface.generate_did(MEDIATOR_URI.to_string(), routing_keys))
        .expect("Failed to generate DID");

    (interface, did, dir)
}

fn message(body: &str) -> DIDCommMessage {
    DIDCommMessage {
        created_time: None,
        id: "wire-1".to_string(),
        msg_type: MSG_TYPE.to_string(),
        body: body.to_string(),
        from: None,
        to: vec![],
    }
}

/// `unpack` of `frame` through each of its two branches, labelled. Off any Tokio runtime it takes
/// the spawn branch, the one Kotlin and Swift callers reach; inside one it awaits in place.
fn unpack_both_ways(
    interface: &DidComInterface,
    frame: &str,
) -> [(&'static str, Result<UnpackedMessage, DidCommError>); 2] {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    [
        (
            "spawn branch",
            block_on(interface.unpack(frame.to_string())),
        ),
        (
            "in-runtime branch",
            runtime.block_on(interface.unpack(frame.to_string())),
        ),
    ]
}

fn unpacks(interface: &DidComInterface, frame: &str, case: &str) -> UnpackedMessage {
    let mut results = unpack_both_ways(interface, frame).into_iter();
    let (branch, first) = results.next().expect("two branches");
    let first = first.unwrap_or_else(|err| panic!("{case}, {branch}: {err:?}"));
    for (branch, other) in results {
        let other = other.unwrap_or_else(|err| panic!("{case}, {branch}: {err:?}"));
        assert_eq!(other.id, first.id, "{case}");
    }
    first
}

/// Asserts that `unpack` refuses `frame` with the variant `is` accepts, on both branches.
fn refused(
    interface: &DidComInterface,
    frame: &str,
    case: &str,
    is: impl Fn(&DidCommError) -> bool,
) {
    for (branch, result) in unpack_both_ways(interface, frame) {
        match result {
            Err(err) if is(&err) => {}
            other => panic!("{case}, {branch}: {other:?}"),
        }
    }
}

fn not_proven(err: &DidCommError) -> bool {
    matches!(err, DidCommError::SenderNotProven { .. })
}

fn expired(err: &DidCommError) -> bool {
    matches!(err, DidCommError::Expired { .. })
}

fn not_yet_valid(err: &DidCommError) -> bool {
    matches!(err, DidCommError::NotYetValid { .. })
}

/// Alice and Bob on one mediator, and Mallory and Carol outside the FFI.
struct World {
    mediator: Mediator,
    alice: DidComInterface,
    alice_did: String,
    bob: DidComInterface,
    bob_did: String,
    /// The attacker: a raw store whose DID is not Alice's, Bob's or Carol's.
    mallory: Peer,
    /// A third party whose identity the attacker borrows.
    carol: Peer,
    _alice_dir: TempDir,
    _bob_dir: TempDir,
}

impl World {
    fn new() -> Self {
        let mediator = Mediator::new();
        let (alice, alice_did, _alice_dir) = party(1, vec![mediator.did().to_string()]);
        let (bob, bob_did, _bob_dir) = party(2, vec![mediator.did().to_string()]);
        let mallory = Peer::new(77, vec![mediator.did().to_string()]);
        let carol = Peer::new(55, vec![mediator.did().to_string()]);
        World {
            mediator,
            alice,
            alice_did,
            bob,
            bob_did,
            mallory,
            carol,
            _alice_dir,
            _bob_dir,
        }
    }

    /// A message from `from` to Bob, valid now.
    fn to_bob(&self, from: &str) -> WireMessage {
        WireMessage::build(
            "hostile-1".to_string(),
            MSG_TYPE.to_string(),
            json!({"content": "hi"}),
        )
        .from(from.to_string())
        .to(self.bob_did.clone())
        .created_time(now())
        .expires_time(now() + TTL)
        .finalize()
    }
}

#[test]
fn a_routed_frame_reaches_the_recipient_sealed_and_proven() {
    let w = World::new();
    let body = r#"{"content": "Hello Bob!"}"#;

    let packed = block_on(w.alice.pack_routed(
        message(body),
        w.alice_did.clone(),
        w.bob_did.clone(),
    ))
    .expect("pack_routed");

    // The recipient's DID document names the mediator.
    assert_eq!(packed.service_endpoint, MEDIATOR_URI);
    // The debug print holds no frame, id or endpoint.
    let shown = format!("{packed:?}");
    for text in [&packed.ack_id, &packed.service_endpoint, &w.alice_did] {
        assert!(!shown.contains(text.as_str()), "{text} in {shown}");
    }
    assert!(!shown.contains(&packed.frame[..60]), "{shown}");

    // The mediator opens it with its own key and reads a forward for Bob: no sender, and the
    // forward's id is the ack id.
    let (forward, inner) = w.mediator.open_forward(&packed.frame);
    assert_eq!(forward.type_, FORWARD_TYPE);
    assert_eq!(forward.id, packed.ack_id);
    assert_eq!(forward.body["next"], w.bob_did);
    assert!(forward.from.is_none());

    // What the mediator stores names no sender key: the forward and the frame it queues are
    // anoncrypt.
    for (what, frame) in [("forward", packed.frame.as_str()), ("attachment", &inner)] {
        let header = protected_header(frame);
        assert!(header.get("skid").is_none(), "{what}: {header}");
        assert!(header.get("apu").is_none(), "{what}: {header}");
        assert_eq!(header["alg"], "ECDH-ES+A256KW", "{what}");
    }

    // Bob opens the attachment and learns the sender, proven, and the time fields.
    let unpacked = unpacks(&w.bob, &inner, "the routed frame");
    assert_eq!(unpacked.id, "wire-1");
    assert_eq!(unpacked.msg_type, MSG_TYPE);
    assert_eq!(unpacked.from, w.alice_did);
    assert_eq!(unpacked.to, vec![w.bob_did.clone()]);
    let body: Value = serde_json::from_str(&unpacked.body).expect("a JSON body");
    assert_eq!(body, json!({"content": "Hello Bob!"}));
    assert_eq!(unpacked.channel, Channel::Bare);
    assert_eq!(unpacked.expires_time - unpacked.created_time, TTL);
    assert!(unpacked.created_time.abs_diff(now()) < 60);
}

#[test]
fn a_direct_frame_to_a_did_with_a_routing_key_is_not_a_forward() {
    let w = World::new();

    let frame = block_on(w.alice.pack_direct(
        message("hi"),
        w.alice_did.clone(),
        w.bob_did.clone(),
    ))
    .expect("pack_direct");

    // Authcrypt, no forward: Bob unpacks the frame itself and gets the message, not a forward.
    assert!(protected_header(&frame).get("skid").is_some());
    let unpacked = unpacks(&w.bob, &frame, "the direct frame");
    assert_eq!(unpacked.msg_type, MSG_TYPE);
    assert_eq!(unpacked.from, w.alice_did);
    assert_eq!(unpacked.body, "hi");
}

fn direct_at(w: &World, created_time: Option<u64>) -> Result<String, DidCommError> {
    block_on(w.alice.pack_direct(
        DIDCommMessage {
            created_time,
            ..message("hi")
        },
        w.alice_did.clone(),
        w.bob_did.clone(),
    ))
}

#[test]
fn a_direct_frame_carries_the_created_time_it_was_given() {
    let w = World::new();
    let stamped = now() - 3_600;

    let frame = direct_at(&w, Some(stamped)).expect("pack_direct");

    let unpacked = unpacks(&w.bob, &frame, "the stamped frame");
    assert_eq!(unpacked.created_time, stamped);
    assert_eq!(unpacked.expires_time, stamped + TTL);
}

#[test]
fn a_direct_frame_without_a_created_time_is_stamped_now() {
    let w = World::new();

    let frame = direct_at(&w, None).expect("pack_direct");

    let unpacked = unpacks(&w.bob, &frame, "the unstamped frame");
    assert!(unpacked.created_time.abs_diff(now()) < 60);
    assert_eq!(unpacked.expires_time - unpacked.created_time, TTL);
}

#[test]
fn a_direct_frame_stamped_more_than_a_day_ahead_is_refused() {
    let w = World::new();

    let refused = direct_at(&w, Some(now() + 86_400 + 600)).expect_err("a day ahead");
    assert!(
        matches!(refused, DidCommError::PackingError { .. }),
        "{refused:?}"
    );

    direct_at(&w, Some(now() + 86_400 - 600)).expect("just inside the bound");
}

#[test]
fn a_routed_frame_ignores_the_created_time() {
    let w = World::new();

    let packed = block_on(w.alice.pack_routed(
        DIDCommMessage {
            created_time: Some(now() - 3_600),
            ..message("hi")
        },
        w.alice_did.clone(),
        w.bob_did.clone(),
    ))
    .expect("pack_routed");

    let (_, inner) = w.mediator.open_forward(&packed.frame);
    let unpacked = unpacks(&w.bob, &inner, "the routed frame");
    assert!(unpacked.created_time.abs_diff(now()) < 60);
}

#[test]
fn every_frame_without_a_proven_sender_is_refused() {
    let w = World::new();
    let (mallory, carol, bob) = (w.mallory.did.as_str(), w.carol.did.as_str(), &w.bob_did);

    // Carol's own message, as Mallory got hold of it.
    let from_carol = w.to_bob(carol);

    // A bare JWS of Carol's: Carol signs for Mallory, and Mallory unpacks what she is sent.
    let carol_signed_for_mallory = w.carol.pack(
        &w.carol.message(mallory, json!("x")),
        mallory,
        None,
        Some(carol),
    );
    let (_message, metadata) = w.mallory.unpack_any(&carol_signed_for_mallory);
    let bare_jws = metadata.signed_message.expect("Carol's JWS");
    assert!(bare_jws.contains("signatures"), "{bare_jws}");

    // Carol authcrypts a message that names herself but is signed by another DID of hers:
    // navia-didcomm's signer check on a real frame. An authcrypt frame without `from` is not
    // here: `pack_encrypted` refuses to make one and the JWE primitives are private to
    // navia-didcomm, whose `authcrypt_without_from_is_refused_in_both_modes` covers it; the
    // bindings' own check of a message without `from` is the unit test
    // `an_unproven_or_fromless_message_is_sender_not_proven` in `ffi/unpacked.rs`.
    let other_signer = w.carol.another_did();

    let cases = [
        ("plaintext", plaintext(&from_carol)),
        ("bare JWS", bare_jws),
        (
            "anoncrypt of a plaintext that names Carol",
            w.mallory.pack(&from_carol, bob, None, None),
        ),
        (
            "authcrypt by Mallory of a message that names Carol",
            w.mallory.forged_authcrypt(&from_carol, carol, bob),
        ),
        (
            "anoncrypt of Carol's JWS",
            w.carol.pack(&from_carol, bob, None, Some(carol)),
        ),
        (
            "authcrypt by Carol, signed by another DID",
            w.carol
                .pack(&from_carol, bob, Some(carol), Some(&other_signer)),
        ),
    ];
    for (case, frame) in cases {
        refused(&w.bob, &frame, case, not_proven);
    }
}

#[test]
fn the_controls_of_the_hostile_frames_are_accepted() {
    let w = World::new();
    let (mallory, carol, bob) = (w.mallory.did.as_str(), w.carol.did.as_str(), &w.bob_did);

    // The forgery above, with Mallory claiming to be Mallory: the one difference is the claim.
    let from_mallory = w.to_bob(mallory);
    let forged_as_herself = w.mallory.forged_authcrypt(&from_mallory, mallory, bob);
    let unpacked = unpacks(
        &w.bob,
        &forged_as_herself,
        "control: forged_authcrypt as herself",
    );
    assert_eq!(unpacked.from, mallory);

    // Authcrypt by Carol, signed by her own DID: the signer is the sender, so it is proven.
    let signed_by_herself = w
        .carol
        .pack(&w.to_bob(carol), bob, Some(carol), Some(carol));
    assert_eq!(
        unpacks(&w.bob, &signed_by_herself, "control: signed by herself").from,
        carol
    );

    // Plain authcrypt by each, which is what pack_direct makes.
    for (case, peer) in [("Mallory", &w.mallory), ("Carol", &w.carol)] {
        let frame = peer.authcrypt(&w.to_bob(&peer.did), bob);
        let unpacked = unpacks(&w.bob, &frame, case);
        assert_eq!(unpacked.from, peer.did, "{case}");
    }

    // The forgery claims Carol: Bob's refusal above is for the claim, so the same forgery with
    // Carol's own key (an authcrypt by Carol) is accepted.
    let carol_proper = w.carol.authcrypt(&w.to_bob(carol), bob);
    assert_eq!(unpacks(&w.bob, &carol_proper, "Carol").from, carol);
}

#[test]
fn an_unpadded_proven_frame_is_refused_and_the_same_one_padded_is_accepted() {
    let w = World::new();
    let (carol, bob) = (w.carol.did.as_str(), &w.bob_did);
    let sent = w.to_bob(carol);

    // A packer that forgot to pad: a proven sender whose plaintext is off the ladder.
    let unpadded = w.carol.authcrypt_padded(&sent, bob, None);
    refused(&w.bob, &unpadded, "unpadded authcrypt", |err| {
        matches!(err, DidCommError::UnpackingError { message }
            if message.starts_with("Malformed message:"))
    });

    // The same message on each floor the ladder has for a proven frame.
    for (case, floor) in [
        ("peer floor", PadFloor::Peer),
        ("control floor", PadFloor::Control),
    ] {
        let padded = w.carol.authcrypt_padded(&sent, bob, Some(floor));
        assert_eq!(unpacks(&w.bob, &padded, case).from, carol, "{case}");
    }
}

#[test]
fn an_expired_frame_is_refused_and_its_controls_are_accepted() {
    let w = World::new();
    let (carol, bob) = (w.carol.did.as_str(), &w.bob_did);
    let day = 86_400;
    let at = |created: u64, expires: u64| WireMessage {
        created_time: Some(created),
        expires_time: Some(expires),
        ..w.to_bob(carol)
    };

    // Expired a day ago.
    let past = w.carol.authcrypt(&at(now() - 3 * day, now() - day), bob);
    refused(&w.bob, &past, "expired", expired);
    // Created more than the 24 hour skew ahead.
    let future = w
        .carol
        .authcrypt(&at(now() + 2 * day, now() + 3 * day), bob);
    refused(&w.bob, &future, "created too far ahead", not_yet_valid);

    // The same two frames, current and within the skew.
    let current = w.carol.authcrypt(&at(now() - day, now() + day), bob);
    unpacks(&w.bob, &current, "control: current");
    let ahead = w
        .carol
        .authcrypt(&at(now() + day / 2, now() + 2 * day), bob);
    unpacks(&w.bob, &ahead, "control: created half a day ahead");
}

#[test]
fn a_max_size_body_packs_routed_under_the_socket_cap_and_unpacks() {
    let w = World::new();
    let body = "a".repeat(MAX_MESSAGE_SIZE);

    let packed = block_on(w.alice.pack_routed(
        message(&body),
        w.alice_did.clone(),
        w.bob_did.clone(),
    ))
    .expect("a 1 MiB body packs");

    // The body travels base64-encoded through the nested layers (2.4 times its size, measured:
    // 2 497 213 bytes for 1 MiB of ASCII), under the 4 MiB the mediator's socket takes.
    assert!(
        packed.frame.len() < MAX_FRAME_SIZE,
        "{} bytes",
        packed.frame.len()
    );
    assert!(
        packed.frame.len() > 2 * MAX_MESSAGE_SIZE,
        "the body is in the frame"
    );

    let (_forward, inner) = w.mediator.open_forward(&packed.frame);
    let unpacked = unpacks(&w.bob, &inner, "the max-size frame");
    assert_eq!(unpacked.body, body);
    assert_eq!(unpacked.from, w.alice_did);
}

#[test]
fn a_body_that_json_escaping_grows_past_the_cap_is_refused_before_it_is_sent() {
    let w = World::new();
    // A newline is one byte in the body and two in its JSON string: the body is within
    // MAX_MESSAGE_SIZE and the frame is not within the socket cap.
    let body = "\n".repeat(MAX_MESSAGE_SIZE);

    let routed = block_on(w.alice.pack_routed(
        message(&body),
        w.alice_did.clone(),
        w.bob_did.clone(),
    ));
    match routed {
        Err(DidCommError::ValidationError { message }) => {
            assert!(message.contains("packed frame"), "{message}");
        }
        other => panic!("expected a ValidationError, got {other:?}"),
    }
}

#[test]
fn a_recipient_without_a_routing_key_is_not_routable() {
    let w = World::new();
    let (dave, dave_did, _dir) = party(3, vec![]);
    drop(dave);

    let routed = block_on(w.alice.pack_routed(
        message("hi"),
        w.alice_did.clone(),
        dave_did.clone(),
    ));
    assert!(
        matches!(routed, Err(DidCommError::NotRoutable { .. })),
        "{routed:?}"
    );

    // The same recipient is reachable directly.
    block_on(
        w.alice
            .pack_direct(message("hi"), w.alice_did.clone(), dave_did),
    )
    .expect("pack_direct needs no routing key");
}

#[test]
fn a_recipient_with_two_routing_keys_is_refused() {
    let w = World::new();
    let (_erin, erin_did, _dir) = party(4, vec![w.mediator.did().to_string(), w.carol.did.clone()]);

    let routed = block_on(
        w.alice
            .pack_routed(message("hi"), w.alice_did.clone(), erin_did),
    );
    assert!(
        matches!(routed, Err(DidCommError::PackingError { .. })),
        "{routed:?}"
    );
}

#[test]
fn unpack_error_text_names_no_did() {
    let w = World::new();
    let frame = w
        .mallory
        .forged_authcrypt(&w.to_bob(&w.carol.did), &w.carol.did, &w.bob_did);

    match block_on(w.bob.unpack(frame)) {
        Err(DidCommError::SenderNotProven { message }) => {
            for did in [&w.carol.did, &w.mallory.did, &w.bob_did] {
                assert!(!message.contains(did.as_str()), "{message}");
            }
        }
        other => panic!("expected SenderNotProven, got {other:?}"),
    }
}
