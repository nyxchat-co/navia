//! What a frame's length tells, on navia-wasm's packer: the same length per rung as navia-core's.
//!
//! navia-core's `tests/frame_sizes_test.rs` packs 2 000 messages of every kind between one pair
//! of DIDs and commits one length per rung of navia-didcomm's ladder in
//! `navia-core/tests/fixtures/frame_sizes.json`: the forward `pack_routed` writes, the frame the
//! mediator delivers from it, and the frame `pack_direct` writes. Here navia-wasm packs a message
//! of every one of those rungs between DIDs of the same shape (minted with the same service uri
//! and routing key) and must write the same lengths, and the app's own packer (the messaging library,
//! what the gateway and Android pack with) must write the same length as navia-wasm for any size.
//!
//! The padding is enforced the way it is packed: a frame whose sender is proven and whose
//! plaintext is not on the ladder is refused, and a message that brings its own `pad` member is
//! not packed.
//!
//! Native only: the messaging library does not build for wasm32.

#![cfg(not(target_arch = "wasm32"))]

use std::time::{SystemTime, UNIX_EPOCH};

use askar_storage::generate_raw_store_key;
use base64::Engine as _;
use navia_didcomm::{AttachmentData, Message, PackEncryptedOptions, PadFloor};
use navia_messaging::messaging::DidcommMessaging;
use navia_wasm::messaging::{
    generate_did, pack_direct, pack_routed, unpack, SealedDid, FRAME_TTL_SECS,
};
use navia_wasm::ratchet::Engine;
use navia_wasm::secrets::SecretStore;
use navia_wasm::vault::Vault;
use serde_json::{json, Value};

const GOLDEN: &str = include_str!("../../navia-core/tests/fixtures/frame_sizes.json");

const TYPE_BASIC: &str = "https://example.org/protocols/basic/1.0/message";
const TYPE_MSG: &str = "https://didcomm.org/navia-ratchet/1.0/msg";
const TYPE_FORWARD: &str = "https://didcomm.org/routing/2.0/forward";

/// The ladder of navia-didcomm, written again (`PAD_OVERHEAD` is `,"pad":""`).
const RUNGS: [usize; 4] = [2_048, 4_096, 16_384, 65_536];
const STEP: usize = 32_768;
const PAD_OVERHEAD: usize = 9;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}

/// One Askar store plays the mediator and the app; the DIDs of the other side are minted by
/// navia-wasm, with the same service uri and routing key as the app's.
struct World {
    _dir: tempfile::TempDir,
    app: DidcommMessaging,
    app_from: String,
    app_to: String,
    vault: Vault,
    from: SealedDid,
    to: SealedDid,
}

impl World {
    async fn new() -> Self {
        let golden: Value = serde_json::from_str(GOLDEN).expect("the golden file parses");
        let service_uri = golden["service_uri"].as_str().expect("a service uri");
        let mediator_uri = golden["mediator_uri"].as_str().expect("a mediator uri");

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("navia.db");
        let app = DidcommMessaging::provision_sqlite(
            path.to_str().expect("utf-8 path"),
            generate_raw_store_key(None).expect("store key"),
        )
        .await
        .expect("provision the store");
        let mediator = app
            .generate_did(mediator_uri.to_owned(), Vec::new())
            .await
            .expect("mint the mediator");
        let mut app_dids = Vec::new();
        for _ in 0..2 {
            app_dids.push(
                app.generate_did(service_uri.to_owned(), vec![mediator.clone()])
                    .await
                    .expect("mint an app DID"),
            );
        }
        let [app_from, app_to]: [String; 2] = app_dids.try_into().expect("two app DIDs");

        let vault = Vault::generate().expect("vault");
        let from = generate_did(service_uri, std::slice::from_ref(&mediator), &vault)
            .expect("mint the sender");
        let to = generate_did(service_uri, std::slice::from_ref(&mediator), &vault)
            .expect("mint the recipient");

        // the DIDs are as long as the golden file's, whoever minted them
        let did_len = golden["did_len"].as_u64().expect("did_len") as usize;
        for did in [&app_from, &app_to, &from.did, &to.did] {
            assert_eq!(did.len(), did_len);
        }
        Self {
            _dir: dir,
            app,
            app_from,
            app_to,
            vault,
            from,
            to,
        }
    }

    fn secrets(&self, did: &SealedDid) -> SecretStore {
        SecretStore::sealed(&self.vault, did.sealed_secrets.clone()).expect("sealed store")
    }

    /// What the mediator does with a forward: opens it and queues its one attachment.
    async fn through_the_mediator(&self, forward: &str) -> String {
        let (forward, metadata) = self
            .app
            .unpack_any(forward)
            .await
            .expect("the mediator opens the forward");
        assert!(!metadata.sender_proven);
        assert_eq!(forward.type_, TYPE_FORWARD);
        let attachment = forward
            .attachments
            .as_deref()
            .and_then(<[_]>::first)
            .expect("the forward carries the frame");
        let AttachmentData::Json { value } = &attachment.data else {
            panic!("pack_routed attaches the frame as JSON");
        };
        value.json.to_string()
    }
}

fn message(from: &str, to: &str, text: &str) -> Message {
    Message::build(
        format!("m-{}", uuid::Uuid::new_v4().simple()),
        TYPE_BASIC.to_owned(),
        json!(text),
    )
    .from(from.to_owned())
    .to(to.to_owned())
    .created_time(now())
    .expires_time(now() + FRAME_TTL_SECS)
    .finalize()
}

fn json_of(message: &Message) -> String {
    serde_json::to_string(message).expect("message JSON")
}

/// A text that makes the message's serialization exactly `len` bytes long, so that, with the
/// `pad` member's 9 bytes, it is on the ladder with no padding of its own.
fn text_for(from: &str, to: &str, len: usize) -> String {
    let bare = json_of(&message(from, to, "")).len();
    "a".repeat(len - bare)
}

fn rung(serialized_len: usize, floor: usize) -> usize {
    let need = (serialized_len + PAD_OVERHEAD).max(floor);
    match RUNGS.iter().find(|&&rung| rung >= need) {
        Some(&rung) => rung,
        None => 65_536 + (need - 65_536).div_ceil(STEP) * STEP,
    }
}

fn golden_rows(name: &str) -> Vec<Value> {
    let golden: Value = serde_json::from_str(GOLDEN).expect("the golden file parses");
    golden[name].as_array().expect("rows").clone()
}

#[tokio::test]
async fn navia_wasm_packs_every_rung_to_the_length_navia_core_committed() {
    let w = World::new().await;
    let secrets = w.secrets(&w.from);

    let routed = golden_rows("routed");
    assert!(routed.len() >= 8, "the golden file covers the rungs");
    for row in routed {
        let want = row["rung"].as_u64().expect("rung") as usize;
        // a message of exactly the rung's size less the pad member's: no zeros of its own
        let text = text_for(&w.from.did, &w.to.did, want - PAD_OVERHEAD);
        let msg = message(&w.from.did, &w.to.did, &text);
        assert_eq!(rung(json_of(&msg).len(), 4_096), want);

        let packed = pack_routed(&json_of(&msg), &w.from.did, &w.to.did, &secrets, now())
            .await
            .expect("navia-wasm packs");
        assert_eq!(
            packed.frame.len() as u64,
            row["frame"].as_u64().unwrap(),
            "frame of rung {want}"
        );
        let delivery = w.through_the_mediator(&packed.frame).await;
        assert_eq!(
            delivery.len() as u64,
            row["delivery"].as_u64().unwrap(),
            "delivery of rung {want}"
        );

        // and a message one byte under the rung is padded to it, with one zero
        let text = text_for(&w.from.did, &w.to.did, want - PAD_OVERHEAD - 1);
        let msg = message(&w.from.did, &w.to.did, &text);
        let packed = pack_routed(&json_of(&msg), &w.from.did, &w.to.did, &secrets, now())
            .await
            .expect("navia-wasm packs");
        assert_eq!(packed.frame.len() as u64, row["frame"].as_u64().unwrap());
    }

    for row in golden_rows("direct") {
        let want = row["rung"].as_u64().expect("rung") as usize;
        let text = text_for(&w.from.did, &w.to.did, want - PAD_OVERHEAD);
        let msg = message(&w.from.did, &w.to.did, &text);
        let frame = pack_direct(&json_of(&msg), &w.from.did, &w.to.did, &secrets, now())
            .await
            .expect("navia-wasm packs");
        assert_eq!(
            frame.len() as u64,
            row["frame"].as_u64().unwrap(),
            "direct frame of rung {want}"
        );
    }
}

#[tokio::test]
async fn navia_wasm_and_the_app_pack_one_length_for_one_size() {
    let w = World::new().await;
    let secrets = w.secrets(&w.from);
    for len in [
        0usize, 1, 100, 1_000, 1_900, 1_901, 3_500, 4_000, 12_000, 16_000, 47_000, 48_000, 64_000,
        70_000, 100_000, 150_000,
    ] {
        let text = "x".repeat(len);
        let wasm = pack_routed(
            &json_of(&message(&w.from.did, &w.to.did, &text)),
            &w.from.did,
            &w.to.did,
            &secrets,
            now(),
        )
        .await
        .expect("navia-wasm packs");
        let app = w
            .app
            .pack_routed(
                &message(&w.app_from, &w.app_to, &text),
                &w.app_to,
                &w.app_from,
            )
            .await
            .expect("the app packs");
        assert_eq!(wasm.frame.len(), app.frame.len(), "routed, text of {len}");
        assert_eq!(
            w.through_the_mediator(&wasm.frame).await.len(),
            w.through_the_mediator(&app.frame).await.len(),
            "delivery, text of {len}"
        );

        let wasm = pack_direct(
            &json_of(&message(&w.from.did, &w.to.did, &text)),
            &w.from.did,
            &w.to.did,
            &secrets,
            now(),
        )
        .await
        .expect("navia-wasm packs");
        let app = w
            .app
            .pack_direct(
                &message(&w.app_from, &w.app_to, &text),
                &w.app_to,
                &w.app_from,
            )
            .await
            .expect("the app packs");
        assert_eq!(wasm.len(), app.len(), "direct, text of {len}");
    }
}

#[tokio::test]
async fn a_frame_made_by_the_app_unpacks_in_navia_wasm_with_the_message_unchanged() {
    let w = World::new().await;
    for len in [0usize, 10, 5_000, 80_000] {
        let text = "hello ".repeat(len / 6);
        let sent = message(&w.app_from, &w.to.did, &text);
        let packed = w
            .app
            .pack_routed(&sent, &w.to.did, &w.app_from)
            .await
            .expect("the app packs");
        let delivery = w.through_the_mediator(&packed.frame).await;
        let got = unpack(&delivery, &w.secrets(&w.to), now())
            .await
            .expect("navia-wasm unpacks");
        assert_eq!(got.body, text);
        assert_eq!(got.from, w.app_from);
    }
}

#[tokio::test]
async fn a_proven_frame_off_the_ladder_is_refused_and_the_same_one_padded_is_taken() {
    let w = World::new().await;
    let sent = message(&w.app_from, &w.to.did, "not padded");

    // The messaging library's low-level pack pads only when told to: this is a packer that forgot
    let unpadded = w
        .app
        .pack_encrypted(
            &sent,
            &[&w.to.did],
            Some(&w.app_from),
            &PackEncryptedOptions::no_forward(),
        )
        .await
        .expect("packs")
        .remove(0)
        .0;
    let err = unpack(&unpadded, &w.secrets(&w.to), now())
        .await
        .expect_err("an unpadded frame from a proven sender");
    assert_eq!(err.kind(), "malformed", "{err}");

    let padded = w
        .app
        .pack_encrypted(
            &sent,
            &[&w.to.did],
            Some(&w.app_from),
            &PackEncryptedOptions {
                pad: Some(PadFloor::Peer),
                ..PackEncryptedOptions::no_forward()
            },
        )
        .await
        .expect("packs")
        .remove(0)
        .0;
    let got = unpack(&padded, &w.secrets(&w.to), now())
        .await
        .expect("padded");
    assert_eq!(got.body, "not padded");
}

#[tokio::test]
async fn a_message_that_has_a_pad_member_of_its_own_is_not_packed() {
    let w = World::new().await;
    let secrets = w.secrets(&w.from);
    let mut msg = serde_json::to_value(message(&w.from.did, &w.to.did, "hi")).expect("JSON");
    msg["pad"] = json!("000");
    let msg = msg.to_string();

    let err = pack_routed(&msg, &w.from.did, &w.to.did, &secrets, now())
        .await
        .expect_err("pack_routed");
    assert_eq!(err.kind(), "invalid_argument", "{err}");
    let err = pack_direct(&msg, &w.from.did, &w.to.did, &secrets, now())
        .await
        .expect_err("pack_direct");
    assert_eq!(err.kind(), "invalid_argument", "{err}");
}

/// The sessions of the post-quantum ratchet's five KEM states, each as the next sender holds it,
/// reached with plaintexts short enough that every object goes in one frame.
fn kem_states(engine: &Engine) -> [(&'static str, Vec<u8>); 5] {
    let alice_account = engine.new_account().expect("an account");
    let bundle = engine
        .bundle(engine.new_account().expect("an account").as_bytes())
        .expect("a bundle");
    let alice = engine
        .start_outbound(
            alice_account.as_bytes(),
            &bundle.ik,
            &bundle.otk,
            &bundle.kem,
            bundle.caps,
        )
        .expect("a session");
    let first = engine.encrypt(alice.as_bytes(), b"first").expect("encrypt");
    let bob_unsampled = engine
        .accept_inbound(bundle.account.as_bytes(), None, &first.ct)
        .expect("Bob accepts the pre-key message")
        .session;

    let key = engine
        .encrypt(bob_unsampled.as_bytes(), b"key")
        .expect("encrypt");
    let alice_received = engine
        .decrypt(first.session.as_bytes(), &key.ct)
        .expect("Alice takes the key")
        .session;

    let ciphertext = engine
        .encrypt(alice_received.as_bytes(), b"ct")
        .expect("encrypt");
    let bob_receiving = engine
        .decrypt(key.session.as_bytes(), &ciphertext.ct)
        .expect("Bob takes the ciphertext")
        .session;

    [
        ("EkUnsampled", bob_unsampled.as_bytes().to_vec()),
        ("EkSending", key.session.as_bytes().to_vec()),
        ("EkReceiving", bob_receiving.as_bytes().to_vec()),
        ("EkReceived", alice_received.as_bytes().to_vec()),
        ("CtSending", ciphertext.session.as_bytes().to_vec()),
    ]
}

fn ratchet_message(from: &str, to: &str, ct: &[u8]) -> Message {
    Message::build(
        format!("m-{}", uuid::Uuid::new_v4().simple()),
        TYPE_MSG.to_owned(),
        json!({"v": 1, "ct": base64::engine::general_purpose::STANDARD.encode(ct)}),
    )
    .from(from.to_owned())
    .to(to.to_owned())
    .created_time(now())
    .expires_time(now() + FRAME_TTL_SECS)
    .finalize()
}

/// The most inner message that packs to 4 096 in every KEM state, as navia-core pins it.
const LARGEST_NORMAL_INNER_ON_4096: usize = 1_868;

#[tokio::test]
async fn navia_wasms_normal_frames_stay_on_rung_4096_in_every_kem_state_up_to_fill() {
    let w = World::new().await;
    let secrets = w.secrets(&w.from);
    let engine = Engine::new(&[7; 32]).expect("an engine");
    let states = kem_states(&engine);
    let frame_4096 = golden_rows("routed")
        .iter()
        .find(|row| row["rung"].as_u64() == Some(4_096))
        .expect("a row for 4096")["frame"]
        .as_u64()
        .expect("frame") as usize;

    for (name, session) in &states {
        for len in 0..=1_536 {
            let sent = engine.encrypt(session, &vec![b'a'; len]).expect("encrypt");
            let serialized = json_of(&ratchet_message(&w.from.did, &w.to.did, &sent.ct)).len();
            assert_eq!(
                rung(serialized, 4_096),
                4_096,
                "{name}, plaintext of {len} B"
            );
        }
    }

    // the largest inner message that still packs to 4 096 in every state, packed for real
    let on_4096 = |len: usize| {
        states.iter().all(|(_, session)| {
            let sent = engine.encrypt(session, &vec![b'a'; len]).expect("encrypt");
            let serialized = json_of(&ratchet_message(&w.from.did, &w.to.did, &sent.ct)).len();
            rung(serialized, 4_096) == 4_096
        })
    };
    assert!(on_4096(LARGEST_NORMAL_INNER_ON_4096));
    assert!(!on_4096(LARGEST_NORMAL_INNER_ON_4096 + 1));
    for (name, session) in &states {
        let sent = engine
            .encrypt(session, &vec![b'a'; LARGEST_NORMAL_INNER_ON_4096])
            .expect("encrypt");
        let msg = ratchet_message(&w.from.did, &w.to.did, &sent.ct);
        let packed = pack_routed(&json_of(&msg), &w.from.did, &w.to.did, &secrets, now())
            .await
            .expect("navia-wasm packs");
        assert_eq!(packed.frame.len(), frame_4096, "{name}");
    }
}
