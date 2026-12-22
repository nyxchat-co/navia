//! The forgery matrix, an expired frame and a max-size body through navia-wasm's own entry points.
//!
//! A frame is accepted only when its sender is proven: authcrypted, with the message's `from` the
//! DID of the key that authcrypted it. Mallory sends Bob frames that claim to come from Alice, in
//! every way the wire allows, and `unpack` refuses each with `sender_not_proven`. Each refusal has
//! a control beside it, the same frame built the one way that is proven, so a refusal cannot be a
//! frame that never decrypted.
//!
//! The hostile frames are packed with navia-didcomm directly, because navia-wasm's own `pack_*`
//! never signs and never packs a `from` that is not the sender. Everything runs natively
//! (`cargo test`) and in headless Chrome (`wasm-pack test --headless --chrome`): the clock is a
//! constant passed in, so the wasm32 run reads no system time.

use async_trait::async_trait;
use navia_didcomm::did::{DIDDoc, DIDResolver};
use navia_didcomm::secrets::Secret;
use navia_didcomm::{
    AttachmentData, Message, PackEncryptedOptions, PadFloor, SenderRequirement, UnpackOptions,
};
use navia_wasm::messaging::{
    mint_did, pack_direct, pack_routed, unpack, FRAME_TTL_SECS, MAX_FRAME_LEN,
};
use navia_wasm::resolver::LocalDidResolver;
use navia_wasm::secrets::SecretStore;
use serde_json::{json, Value};

#[macro_use]
mod common;

const TYPE: &str = "https://didcomm.org/basicmessage/2.0/message";
const TYPE_FORWARD: &str = "https://didcomm.org/routing/2.0/forward";

/// The time every call in this file sees: 2027-01-15, in seconds since the Unix epoch.
const NOW: u64 = 1_800_000_000;

/// A DID and its secrets, in the clear.
struct Peer {
    did: String,
    secrets: Vec<Secret>,
}

impl Peer {
    fn new(routing_keys: &[String]) -> Self {
        let (did, secrets) = mint_did("https://peer.test/didcomm", routing_keys).expect("mint");
        Self { did, secrets }
    }

    fn store(&self) -> SecretStore {
        SecretStore::plain(self.secrets.clone())
    }

    /// The key id of this DID's Ed25519 key, which signs.
    fn signing_kid(&self) -> String {
        format!("{}#key-1", self.did)
    }
}

/// The mediator, Alice, Bob and Mallory.
struct World {
    mediator: Peer,
    alice: Peer,
    bob: Peer,
    mallory: Peer,
}

impl World {
    fn new() -> Self {
        let mediator = Peer::new(&[]);
        let routing = [mediator.did.clone()];
        Self {
            alice: Peer::new(&routing),
            bob: Peer::new(&routing),
            mallory: Peer::new(&routing),
            mediator,
        }
    }
}

/// A message `from` to `to`, valid at `NOW`.
fn message(from: &str, to: &str) -> Message {
    timed(from, to, NOW, NOW + FRAME_TTL_SECS)
}

fn timed(from: &str, to: &str, created: u64, expires: u64) -> Message {
    Message::build("forgery-1".to_owned(), TYPE.to_owned(), json!("hello"))
        .from(from.to_owned())
        .to(to.to_owned())
        .created_time(created)
        .expires_time(expires)
        .finalize()
}

fn json_of(message: &Message) -> String {
    serde_json::to_string(message).expect("message JSON")
}

/// Resolves every DID as [`LocalDidResolver`] does, except `claimed`: that one answers with the
/// document of `keys_of`, under the id of `claimed`. A pack "from" `claimed` then authcrypts with
/// the key of `keys_of`, so the frame's `skid` is the attacker's key id while the message says
/// `claimed`: what a hand-built forgery looks like on the wire. navia-didcomm refuses to pack a
/// `from` that is not the sender, so this is how the test gets one.
struct LyingResolver {
    claimed: String,
    keys_of: String,
}

#[async_trait]
impl DIDResolver for LyingResolver {
    async fn resolve(&self, did: &str) -> navia_didcomm::error::Result<Option<DIDDoc>> {
        let doc = LocalDidResolver
            .resolve(if did == self.claimed {
                &self.keys_of
            } else {
                did
            })
            .await?;
        Ok(doc.map(|doc| {
            if did == self.claimed {
                DIDDoc {
                    id: self.claimed.clone(),
                    ..doc
                }
            } else {
                doc
            }
        }))
    }
}

/// `msg` packed with navia-didcomm: authcrypt from `from` (`None` is anoncrypt), signed by
/// `sign_by`, to `to`, with no forward.
async fn pack(
    msg: &Message,
    to: &str,
    from: Option<&str>,
    sign_by: Option<&str>,
    secrets: &SecretStore,
    resolver: &dyn DIDResolver,
) -> String {
    let packed = msg
        .pack_encrypted(
            &[to],
            from,
            sign_by,
            resolver,
            secrets,
            &PackEncryptedOptions {
                // a frame with a sender is padded, as `pack_direct` pads it, so that it reaches
                // the check a test aims at and not the refusal of an unpadded frame
                pad: from.map(|_| PadFloor::Control),
                ..PackEncryptedOptions::no_forward()
            },
        )
        .await
        .expect("navia-didcomm packs the frame");
    packed.into_iter().next().expect("one frame").0
}

/// The protected header of a JWE frame, decoded.
fn protected_header(frame: &str) -> Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let frame: Value = serde_json::from_str(frame).expect("a frame is JSON");
    let protected = frame["protected"].as_str().expect("a protected header");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected).expect("base64url"))
        .expect("the header is JSON")
}

/// Opens a forward the way a mediator does, with no sender required, and returns its one
/// attachment: the frame for the recipient. Asserts the forward names no sender.
async fn open_forward(forward: &str, next: &str, mediator: &Peer) -> String {
    let (message, metadata) = Message::unpack(
        forward,
        &LocalDidResolver,
        &mediator.store(),
        &UnpackOptions {
            sender: SenderRequirement::AllowAnonymous,
            now: Some(NOW),
            ..UnpackOptions::default()
        },
    )
    .await
    .expect("the mediator opens the forward");
    assert!(!metadata.sender_proven, "a mediator learns no sender");
    assert_eq!(message.type_, TYPE_FORWARD);
    assert_eq!(message.body["next"], next);
    let attachments = message.attachments.expect("an attachment");
    let [attachment] = attachments.as_slice() else {
        panic!(
            "a forward carries one attachment, got {}",
            attachments.len()
        );
    };
    let AttachmentData::Json { value } = &attachment.data else {
        panic!("the frame is attached as JSON");
    };
    value.json.to_string()
}

both_targets! {
    async fn a_routed_frame_reaches_the_recipient_sealed_and_proven() {
        let w = World::new();
        let packed = pack_routed(
            &json_of(&message(&w.alice.did, &w.bob.did)),
            &w.alice.did,
            &w.bob.did,
            &w.alice.store(),
            NOW,
        )
        .await
        .expect("pack_routed");
        assert_eq!(packed.service_endpoint, "https://peer.test/didcomm");

        // The mediator opens the forward and finds no sender; the forward's id is the ACK's.
        let queued = open_forward(&packed.frame, &w.bob.did, &w.mediator).await;
        let (forward, _) = Message::unpack(
            &packed.frame,
            &LocalDidResolver,
            &w.mediator.store(),
            &UnpackOptions {
                sender: SenderRequirement::AllowAnonymous,
                now: Some(NOW),
                ..UnpackOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(forward.id, packed.ack_id);

        // What the mediator stores names no sender key: the forward and the frame it queues are
        // anoncrypt, so neither header has `skid` or `apu`.
        for (what, frame) in [("forward", packed.frame.as_str()), ("attachment", &queued)] {
            let header = protected_header(frame);
            assert!(header.get("skid").is_none(), "{what}: {header}");
            assert!(header.get("apu").is_none(), "{what}: {header}");
            assert_eq!(header["alg"], "ECDH-ES+A256KW", "{what}");
        }

        // Bob proves the sender.
        let got = unpack(&queued, &w.bob.store(), NOW).await.expect("bob unpacks");
        assert_eq!(got.from, w.alice.did);
        assert_eq!(got.to, vec![w.bob.did.clone()]);
        assert_eq!(got.body, "hello");
        assert_eq!((got.created_time, got.expires_time), (NOW, NOW + FRAME_TTL_SECS));
        assert_eq!(got.channel, navia_wasm::messaging::Channel::Bare);

        // A forward carries no sender: it is not a message Bob would act on, even his own.
        let err = unpack(&packed.frame, &w.mediator.store(), NOW).await.unwrap_err();
        assert_eq!(err.kind(), "sender_not_proven", "{err}");
    }
}

both_targets! {
    async fn a_direct_frame_is_authcrypted_and_stamped() {
        let w = World::new();
        let mut bare = message(&w.alice.did, &w.mediator.did);
        bare.created_time = None;
        bare.expires_time = None;
        let frame = pack_direct(
            &json_of(&bare),
            &w.alice.did,
            &w.mediator.did,
            &w.alice.store(),
            NOW,
        )
        .await
        .expect("pack_direct");
        let got = unpack(&frame, &w.mediator.store(), NOW).await.expect("unpack");
        assert_eq!(got.from, w.alice.did);
        assert_eq!((got.created_time, got.expires_time), (NOW, NOW + FRAME_TTL_SECS));
    }
}

both_targets! {
    async fn every_frame_without_a_proven_sender_is_refused() {
        let w = World::new();
        let (alice, bob, mallory) = (&w.alice, &w.bob, &w.mallory);
        let from_alice = message(&alice.did, &bob.did);

        let plaintext = from_alice
            .pack_plaintext(&LocalDidResolver)
            .await
            .expect("plaintext");
        let (jws, _) = from_alice
            .pack_signed(&alice.signing_kid(), &LocalDidResolver, &alice.store())
            .await
            .expect("jws");
        let anon_plaintext = pack(
            &from_alice, &bob.did, None, None, &mallory.store(), &LocalDidResolver,
        )
        .await;
        let authcrypt_a_names_b = pack(
            &message(&alice.did, &bob.did),
            &bob.did,
            Some(&alice.did),
            None,
            &mallory.store(),
            &LyingResolver { claimed: alice.did.clone(), keys_of: mallory.did.clone() },
        )
        .await;
        // Alice's signature, re-encrypted anonymously to Bob.
        let anon_jws = pack(
            &from_alice, &bob.did, None, Some(&alice.signing_kid()), &alice.store(), &LocalDidResolver,
        )
        .await;
        // Alice authcrypts a message that names her, and Mallory's key signs it: one store holds
        // both DIDs' secrets, so navia-didcomm packs it. An authcrypt frame without `from` is not
        // here: navia-didcomm's `pack_encrypted` refuses to make one and its JWE primitives are
        // private, so `authcrypt_without_from_is_refused_in_both_modes` in navia-didcomm covers it.
        let both = SecretStore::plain([alice.secrets.clone(), mallory.secrets.clone()].concat());
        let authcrypt_a_signed_by_m = pack(
            &from_alice,
            &bob.did,
            Some(&alice.did),
            Some(&mallory.signing_kid()),
            &both,
            &LocalDidResolver,
        )
        .await;

        for (case, frame) in [
            ("plaintext", &plaintext),
            ("JWS", &jws),
            ("anoncrypt of plaintext with from", &anon_plaintext),
            ("authcrypt from Mallory's key, message from Alice", &authcrypt_a_names_b),
            ("anoncrypt of Alice's JWS", &anon_jws),
            ("authcrypt by Alice, signed by Mallory", &authcrypt_a_signed_by_m),
        ] {
            let err = unpack(frame, &bob.store(), NOW)
                .await
                .expect_err(case);
            assert_eq!(err.kind(), "sender_not_proven", "{case}: {err}");
        }
    }
}

both_targets! {
    async fn the_controls_of_the_hostile_frames_are_accepted() {
        let w = World::new();
        let (alice, bob, mallory) = (&w.alice, &w.bob, &w.mallory);

        // The same builder as the forged authcrypt, with a `claimed` that is Mallory's own DID:
        // the lying resolver changes nothing, and the frame is Mallory's, proven.
        let own = pack(
            &message(&mallory.did, &bob.did),
            &bob.did,
            Some(&mallory.did),
            None,
            &mallory.store(),
            &LyingResolver { claimed: mallory.did.clone(), keys_of: mallory.did.clone() },
        )
        .await;
        let got = unpack(&own, &bob.store(), NOW).await.expect("a proven frame");
        assert_eq!(got.from, mallory.did);

        // Alice authcrypts her own message: proven, with or without a signature on it. Signed by
        // her own key is the control of the refused "authcrypt by Alice, signed by Mallory".
        for sign_by in [None, Some(alice.signing_kid())] {
            let frame = pack(
                &message(&alice.did, &bob.did),
                &bob.did,
                Some(&alice.did),
                sign_by.as_deref(),
                &alice.store(),
                &LocalDidResolver,
            )
            .await;
            let got = unpack(&frame, &bob.store(), NOW).await.expect("a proven frame");
            assert_eq!(got.from, alice.did);
        }
    }
}

both_targets! {
    async fn an_expired_frame_is_refused_and_its_controls_are_accepted() {
        let w = World::new();
        let (alice, bob) = (&w.alice, &w.bob);
        let frame = |created, expires| {
            let msg = timed(&alice.did, &bob.did, created, expires);
            async move {
                pack(&msg, &bob.did, Some(&alice.did), None, &alice.store(), &LocalDidResolver)
                    .await
            }
        };

        // Expired one second ago, and created more than 24 hours ahead: the first two are
        // `expired`, the third clears as the clock advances and is `not_yet_valid`. The kinds are
        // navia-didcomm's own (`Expired`, `NotYetValid`), checked here against a real unpack.
        for (case, created, expires, kind) in [
            ("expired", NOW - 100, NOW - 1, "expired"),
            ("expires now", NOW - 100, NOW, "expired"),
            ("created too far ahead", NOW + 86_401, NOW + FRAME_TTL_SECS, "not_yet_valid"),
        ] {
            let err = unpack(&frame(created, expires).await, &bob.store(), NOW)
                .await
                .expect_err(case);
            assert_eq!(err.kind(), kind, "{case}: {err}");
        }
        // The not-yet-valid frame unpacks once the clock reaches it.
        unpack(&frame(NOW + 86_401, NOW + FRAME_TTL_SECS).await, &bob.store(), NOW + 2)
            .await
            .expect("created 86 399 seconds ahead is inside the skew");
        // The controls: one second left, and created 24 hours ahead (the skew allowed).
        for (case, created, expires) in [
            ("one second left", NOW - 100, NOW + 1),
            ("24 hours ahead", NOW + 86_400, NOW + FRAME_TTL_SECS),
        ] {
            unpack(&frame(created, expires).await, &bob.store(), NOW)
                .await
                .unwrap_or_else(|err| panic!("{case}: {err}"));
        }

        let stale = json_of(&timed(&alice.did, &bob.did, NOW - 100, NOW - 1));
        for result in [
            pack_direct(&stale, &alice.did, &bob.did, &alice.store(), NOW).await.map(|_| ()),
            pack_routed(&stale, &alice.did, &bob.did, &alice.store(), NOW).await.map(|_| ()),
        ] {
            let err = result.expect_err("a frame every receiver refuses is not packed");
            assert_eq!(err.kind(), "invalid_argument", "{err}");
        }
    }
}

both_targets! {
    async fn a_message_from_another_did_than_the_sender_is_not_packed() {
        let w = World::new();
        let as_bob = json_of(&message(&w.bob.did, &w.bob.did));
        for result in [
            pack_direct(&as_bob, &w.alice.did, &w.bob.did, &w.alice.store(), NOW).await.map(|_| ()),
            pack_routed(&as_bob, &w.alice.did, &w.bob.did, &w.alice.store(), NOW).await.map(|_| ()),
        ] {
            assert_eq!(result.unwrap_err().kind(), "invalid_argument");
        }
        // A DID URL is not a DID.
        let to_url = format!("{}#key-2", w.bob.did);
        let msg = json_of(&message(&w.alice.did, &w.bob.did));
        assert!(pack_direct(&msg, &w.alice.did, &to_url, &w.alice.store(), NOW).await.is_err());
    }
}

both_targets! {
    async fn a_recipient_without_a_routing_key_is_not_routable() {
        let w = World::new();
        // The mediator names no routing key: nothing can take a routed frame for it.
        let msg = json_of(&message(&w.alice.did, &w.mediator.did));
        let err = pack_routed(&msg, &w.alice.did, &w.mediator.did, &w.alice.store(), NOW)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "not_routable", "{err}");

        // Two routing keys would need two forwards: refused, not packed wrong.
        let two = Peer::new(&[w.mediator.did.clone(), w.mallory.did.clone()]);
        let msg = json_of(&message(&w.alice.did, &two.did));
        let err = pack_routed(&msg, &w.alice.did, &two.did, &w.alice.store(), NOW)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "unsupported", "{err}");
    }
}

both_targets! {
    async fn a_max_size_body_packs_routed_under_the_socket_cap_and_unpacks() {
        let w = World::new();
        // 1 MiB, the largest body the FFI takes: about 2.4 times that on the wire.
        let body = "a".repeat(1 << 20);
        let msg = Message::build("big".to_owned(), TYPE.to_owned(), json!(body))
            .from(w.alice.did.clone())
            .to(w.bob.did.clone())
            .finalize();
        let packed = pack_routed(&json_of(&msg), &w.alice.did, &w.bob.did, &w.alice.store(), NOW)
            .await
            .expect("a 1 MiB body packs");
        assert!(packed.frame.len() < MAX_FRAME_LEN, "{} bytes", packed.frame.len());
        assert!(packed.frame.len() > 2 << 20, "the body is in the frame");

        let queued = open_forward(&packed.frame, &w.bob.did, &w.mediator).await;
        let got = unpack(&queued, &w.bob.store(), NOW).await.expect("bob unpacks it");
        assert_eq!(got.body, body);
    }
}

both_targets! {
    async fn a_body_that_json_escaping_grows_past_the_cap_is_refused_before_it_is_sent() {
        let w = World::new();
        // 2 MiB of newlines is 4 MiB of JSON: under the 8 MiB a message may be, and the layers take
        // it past the 4 MiB the mediator's socket takes, routed or direct.
        let msg = Message::build("big".to_owned(), TYPE.to_owned(), json!("\n".repeat(2 << 20)))
            .from(w.alice.did.clone())
            .to(w.bob.did.clone())
            .finalize();
        let msg = json_of(&msg);
        let routed = pack_routed(&msg, &w.alice.did, &w.bob.did, &w.alice.store(), NOW).await;
        let direct = pack_direct(&msg, &w.alice.did, &w.bob.did, &w.alice.store(), NOW).await;
        for (call, err) in [
            ("pack_routed", routed.map(|_| ()).unwrap_err()),
            ("pack_direct", direct.map(|_| ()).unwrap_err()),
        ] {
            assert_eq!(err.kind(), "invalid_argument", "{call}: {err}");
            assert!(err.to_string().contains("4 MiB"), "{call}: {err}");
        }
    }
}

both_targets! {
    async fn unpack_error_text_names_no_did() {
        let w = World::new();
        let frame = pack(
            &message(&w.alice.did, &w.bob.did),
            &w.bob.did,
            None,
            None,
            &w.mallory.store(),
            &LocalDidResolver,
        )
        .await;
        let err = unpack(&frame, &w.bob.store(), NOW).await.unwrap_err();
        let text = err.to_string();
        assert!(!text.contains(&w.alice.did) && !text.contains(&w.bob.did), "{text}");
    }
}
