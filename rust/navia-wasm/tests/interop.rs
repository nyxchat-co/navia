//! Interop: navia-wasm against the stack the gateway and the Android app run.
//!
//! The Android app and the gateway pack with the messaging library (`pack_routed`, `pack_direct`), on
//! navia-didcomm and an Askar secrets store, and the mediator opens the forward and
//! queues the inner frame. These tests do exactly that on the host, with navia-wasm's code paths
//! (the ones the browser module runs) on the other side:
//!
//! - the app packs a whistle frame to a DID minted by navia-wasm; navia-wasm unpacks it and proves
//!   the sender;
//! - navia-wasm packs a reply the way the gateway does; the app unpacks it.
//!
//! The frames have the shape the app sends: a `navia-whistle/1.0/open` to the org's opener DID,
//! basic messages and `delivered` receipts to a thread DID, the app's DIDs minted
//! `generateDid(SERVICE_ENDPOINT, [FIXED_MEDIATOR_DID])`. The forgery matrix is
//! `tests/forgeries.rs`.
//!
//! Native only: the messaging library does not build for wasm32.

#![cfg(not(target_arch = "wasm32"))]

use std::time::{SystemTime, UNIX_EPOCH};

use askar_storage::generate_raw_store_key;
use navia_didcomm::{AttachmentData, Message, PackEncryptedOptions, PadFloor};
use navia_messaging::messaging::DidcommMessaging;
use navia_wasm::messaging::{
    generate_did, pack_direct, pack_routed, unpack, SealedDid, FRAME_TTL_SECS,
};
use navia_wasm::resolver::LocalDidResolver;
use navia_wasm::secrets::SecretStore;
use navia_wasm::vault::Vault;
use serde_json::{json, Value};

const TYPE_OPEN: &str = "https://didcomm.org/navia-whistle/1.0/open";
const TYPE_BASIC: &str = "https://example.org/protocols/basic/1.0/message";
const TYPE_DELIVERED: &str = "https://didcomm.org/navia/1.0/delivered";
const TYPE_CLOSE: &str = "https://didcomm.org/navia-whistle/1.0/close";
const TYPE_AUTH: &str = "https://didcomm.org/navia/1.0/auth";
const TYPE_FORWARD: &str = "https://didcomm.org/routing/2.0/forward";

/// One Askar store plays the mediator and every app (as in the gateway's own tests); navia-wasm
/// plays the organisation, with the opener and thread DIDs it minted.
struct World {
    _dir: tempfile::TempDir,
    app: DidcommMessaging,
    mediator: String,
    source: String,
    newcomer: String,
    vault: Vault,
    opener: SealedDid,
    thread: SealedDid,
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("navia.db");
        let app = DidcommMessaging::provision_sqlite(
            path.to_str().expect("utf-8 path"),
            generate_raw_store_key(None).expect("store key"),
        )
        .await
        .expect("provision the store");

        // The mediator, with no routing keys; the apps' DIDs as the app mints them.
        let mediator = app
            .generate_did("wss://mediator.test/ws".to_owned(), Vec::new())
            .await
            .expect("mint the mediator");
        let mut app_dids = Vec::new();
        for _ in 0..2 {
            app_dids.push(
                app.generate_did(
                    "https://app.test/didcomm".to_owned(),
                    vec![mediator.clone()],
                )
                .await
                .expect("mint an app DID"),
            );
        }
        let [source, newcomer]: [String; 2] = app_dids.try_into().expect("two app DIDs");

        // The organisation's DIDs, minted by navia-wasm and sealed under the OVK.
        let vault = Vault::generate().expect("vault");
        let opener = generate_did(
            "https://gateway.test/didcomm",
            std::slice::from_ref(&mediator),
            &vault,
        )
        .expect("mint the opener");
        let thread = generate_did(
            "https://gateway.test/didcomm",
            std::slice::from_ref(&mediator),
            &vault,
        )
        .expect("mint the thread DID");
        Self {
            _dir: dir,
            app,
            mediator,
            source,
            newcomer,
            vault,
            opener,
            thread,
        }
    }

    /// The secrets of one of the organisation's DIDs, sealed, as the browser gets them.
    fn secrets(&self, did: &SealedDid) -> SecretStore {
        SecretStore::sealed(&self.vault, did.sealed_secrets.clone()).expect("sealed store")
    }

    /// What the mediator does with a forward it is sent: opens it, finding no sender, and queues the
    /// one attachment as `{"json": <frame>}`, from which the gateway splits the frame
    /// (`frame::parse`).
    async fn through_the_mediator(&self, forward: &str) -> String {
        let (forward, metadata) = self
            .app
            .unpack_any(forward)
            .await
            .expect("the mediator opens the forward");
        assert!(!metadata.sender_proven, "a mediator learns no sender");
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

    /// What the app does to send `msg` from `from` to `to` (NaviaManager.packMessage): a sealed
    /// frame for the recipient's mediator, which the mediator then opens.
    async fn app_sends(&self, msg: &Message, to: &str, from: &str) -> String {
        let packed = self
            .app
            .pack_routed(msg, to, from)
            .await
            .expect("the app packs the message");
        self.through_the_mediator(&packed.frame).await
    }
}

/// Seconds since the Unix epoch: the time every unpack here is given.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}

fn message(type_: &str, body: Value, from: &str, to: &str) -> Message {
    Message::build(
        format!("m-{}", uuid::Uuid::new_v4().simple()),
        type_.to_owned(),
        body,
    )
    .from(from.to_owned())
    .to(to.to_owned())
    .created_time(now())
    .expires_time(now() + FRAME_TTL_SECS)
    .finalize()
}

fn message_to_all(type_: &str, body: Value, from: &str, to: &[&str]) -> Message {
    let mut builder = Message::build(
        format!("m-{}", uuid::Uuid::new_v4().simple()),
        type_.to_owned(),
        body,
    )
    .from(from.to_owned())
    .created_time(now())
    .expires_time(now() + FRAME_TTL_SECS);
    for did in to {
        builder = builder.to((*did).to_owned());
    }
    builder.finalize()
}

fn json_of(message: &Message) -> String {
    serde_json::to_string(message).expect("message JSON")
}

/// A message body as `unpack` returns it: a string verbatim, anything else as compact JSON text.
fn text_of(body: &Value) -> String {
    body.as_str()
        .map_or_else(|| body.to_string(), str::to_owned)
}

#[tokio::test]
async fn an_open_packed_by_the_app_unpacks_in_navia_wasm() {
    let w = World::new().await;
    let open = message(
        TYPE_OPEN,
        json!({
            "org_id": "demo_news",
            "nonce": "dGVzdC1ub25jZQ",
            "protocol": "1.0",
            "lang": "en",
            "text": "Let me in. \u{1F512} Zdravo."
        }),
        &w.newcomer,
        &w.opener.did,
    );

    // The app: NaviaManager.packMessage, a sealed frame for the mediator.
    let frame = w.app_sends(&open, &w.opener.did, &w.newcomer).await;

    let unpacked = unpack(&frame, &w.secrets(&w.opener), now())
        .await
        .expect("navia-wasm unpacks it");
    assert_eq!(unpacked.id, open.id);
    assert_eq!(unpacked.msg_type, TYPE_OPEN);
    // The sender is the newcomer, proven: neither the other app DIDs nor the opener itself.
    assert_eq!(unpacked.from, w.newcomer);
    assert_ne!(unpacked.from, w.source);
    assert_ne!(unpacked.from, w.opener.did);
    assert_eq!(unpacked.to, vec![w.opener.did.clone()]);
    assert_eq!(unpacked.body, text_of(&open.body));
    assert_eq!(Some(unpacked.created_time), open.created_time);
    assert_eq!(Some(unpacked.expires_time), open.expires_time);
}

#[tokio::test]
async fn basic_messages_receipts_and_closes_to_a_thread_did_unpack() {
    let w = World::new().await;
    let cases = [
        message(
            TYPE_BASIC,
            json!("First message from the source."),
            &w.source,
            &w.thread.did,
        ),
        message(
            TYPE_BASIC,
            json!({"text": "A reply to it", "reply_to": {"id": "abc", "from": w.thread.did, "kind": "text", "text": "snippet"}}),
            &w.source,
            &w.thread.did,
        ),
        message(
            TYPE_DELIVERED,
            json!({"ids": ["a", "b"]}),
            &w.source,
            &w.thread.did,
        ),
        message(
            TYPE_CLOSE,
            json!({"reason": "source_left"}),
            &w.source,
            &w.thread.did,
        ),
    ];
    for sent in cases {
        let frame = w.app_sends(&sent, &w.thread.did, &w.source).await;
        let got = unpack(&frame, &w.secrets(&w.thread), now())
            .await
            .expect("unpack");
        assert_eq!(got.id, sent.id);
        assert_eq!(got.msg_type, sent.type_);
        assert_eq!(got.body, text_of(&sent.body), "{}", sent.type_);
        assert_eq!(got.from, w.source, "{}", sent.type_);
    }
}

#[tokio::test]
async fn a_reply_packed_by_navia_wasm_unpacks_on_the_app() {
    let w = World::new().await;
    let reply = message(
        TYPE_BASIC,
        json!("Thank you, we are looking into it."),
        &w.thread.did,
        &w.source,
    );

    // The browser: pack_routed from the thread DID, a sealed frame for the mediator.
    let packed = pack_routed(
        &json_of(&reply),
        &w.thread.did,
        &w.source,
        &w.secrets(&w.thread),
        now(),
    )
    .await
    .expect("navia-wasm packs the reply");
    assert_eq!(packed.service_endpoint, "https://app.test/didcomm");
    let frame = w.through_the_mediator(&packed.frame).await;

    // What the mediator stores names no sender key: the forward the browser sends and the frame
    // the mediator queues are anoncrypt, so neither header has `skid` or `apu`.
    for (what, wire) in [("forward", &packed.frame), ("attachment", &frame)] {
        let header = protected_header(wire);
        assert!(header.get("skid").is_none(), "{what}: {header}");
        assert!(header.get("apu").is_none(), "{what}: {header}");
        assert_eq!(header["alg"], "ECDH-ES+A256KW", "{what}");
    }

    // The app: NaviaManager.unpackMessage.
    let (got, metadata) = w
        .app
        .unpack_proven(&frame)
        .await
        .expect("the app unpacks it");
    assert_eq!(got.id, reply.id);
    assert_eq!(got.body, reply.body);
    assert_eq!(got.from.as_deref(), Some(w.thread.did.as_str()));
    assert!(metadata.sender_proven && metadata.encrypted);
    assert_eq!(
        did_of_kid(metadata.encrypted_from_kid.as_deref().expect("authcrypted")),
        w.thread.did
    );
    // Nothing is signed.
    assert!(metadata.sign_from.is_none());
}

#[tokio::test]
async fn the_conversation_runs_both_ways_on_one_thread() {
    let w = World::new().await;
    // source -> thread
    let hello = message(TYPE_BASIC, json!("hello"), &w.source, &w.thread.did);
    let frame = w.app_sends(&hello, &w.thread.did, &w.source).await;
    let got = unpack(&frame, &w.secrets(&w.thread), now()).await.unwrap();
    assert_eq!(got.from, w.source);
    // thread -> source, to the sender the first frame proved
    let back = message(
        TYPE_BASIC,
        json!("hello yourself"),
        &w.thread.did,
        &got.from,
    );
    let packed = pack_routed(
        &json_of(&back),
        &w.thread.did,
        &got.from,
        &w.secrets(&w.thread),
        now(),
    )
    .await
    .unwrap();
    let frame = w.through_the_mediator(&packed.frame).await;
    let (got, _) = w.app.unpack_proven(&frame).await.unwrap();
    assert_eq!(got.body, json!("hello yourself"));
}

#[tokio::test]
async fn a_direct_frame_to_the_mediator_unpacks_on_the_mediator() {
    let w = World::new().await;
    // The AUTH and advertise frames: pack_direct, addressed to the mediator itself.
    let auth = message(
        TYPE_AUTH,
        json!({"nonce": "n1"}),
        &w.thread.did,
        &w.mediator,
    );
    let frame = pack_direct(
        &json_of(&auth),
        &w.thread.did,
        &w.mediator,
        &w.secrets(&w.thread),
        now(),
    )
    .await
    .expect("pack_direct");
    let (got, metadata) = w
        .app
        .unpack_proven(&frame)
        .await
        .expect("the mediator unpacks");
    assert_eq!(got.type_, TYPE_AUTH);
    assert_eq!(got.from.as_deref(), Some(w.thread.did.as_str()));
    assert!(metadata.sender_proven);
    assert_eq!(
        did_of_kid(metadata.encrypted_from_kid.as_deref().unwrap()),
        w.thread.did
    );

    // And the other way round: the messaging library's pack_direct, navia-wasm's unpack.
    let ack = message(
        "https://didcomm.org/navia/1.0/ack",
        json!({"id": "x"}),
        &w.mediator,
        &w.opener.did,
    );
    let frame = w
        .app
        .pack_direct(&ack, &w.opener.did, &w.mediator)
        .await
        .expect("pack_direct");
    let got = unpack(&frame, &w.secrets(&w.opener), now())
        .await
        .expect("navia-wasm unpacks");
    assert_eq!(got.from, w.mediator);
}

#[tokio::test]
async fn an_anoncrypt_frame_from_the_app_proves_nobody() {
    let w = World::new().await;
    // anoncrypt with no sender and no signature
    let anon = message(TYPE_BASIC, json!("from nobody"), &w.source, &w.opener.did);
    let packed = w
        .app
        .pack_encrypted(
            &anon,
            &[&w.opener.did],
            None,
            &PackEncryptedOptions::no_forward(),
        )
        .await
        .expect("anoncrypt")
        .remove(0)
        .0;
    // The plaintext names `source` as `from`, and navia-wasm refuses to vouch for it.
    let err = unpack(&packed, &w.secrets(&w.opener), now())
        .await
        .expect_err("navia-wasm refuses it");
    assert_eq!(err.kind(), "sender_not_proven", "{err}");
}

#[tokio::test]
async fn a_frame_for_another_recipient_or_a_tampered_one_does_not_unpack() {
    let w = World::new().await;
    let open = message(TYPE_OPEN, json!({"text": "hi"}), &w.newcomer, &w.opener.did);
    let frame = w.app_sends(&open, &w.opener.did, &w.newcomer).await;

    // The thread DID's secrets are not the opener's.
    let err = unpack(&frame, &w.secrets(&w.thread), now())
        .await
        .expect_err("wrong recipient");
    assert_eq!(err.kind(), "secret_not_found", "{err}");

    // The right DID, the wrong OVK: the sealed secrets do not open.
    let wrong =
        SecretStore::sealed(&Vault::generate().unwrap(), w.opener.sealed_secrets.clone()).unwrap();
    assert!(unpack(&frame, &wrong, now()).await.is_err());

    // One flipped character of the ciphertext.
    let mut value: Value = serde_json::from_str(&frame).unwrap();
    let ct = value["ciphertext"].as_str().unwrap().to_owned();
    let mut chars: Vec<char> = ct.chars().collect();
    chars[5] = if chars[5] == 'A' { 'B' } else { 'A' };
    value["ciphertext"] = Value::String(chars.into_iter().collect());
    assert!(unpack(&value.to_string(), &w.secrets(&w.opener), now())
        .await
        .is_err());

    // Not JSON, empty, and oversized.
    assert!(unpack("not json", &w.secrets(&w.opener), now())
        .await
        .is_err());
    assert!(unpack("", &w.secrets(&w.opener), now()).await.is_err());
    let huge = "x".repeat(navia_wasm::messaging::MAX_MESSAGE_LEN + 1);
    assert_eq!(
        unpack(&huge, &w.secrets(&w.opener), now())
            .await
            .unwrap_err()
            .kind(),
        "invalid_argument"
    );
}

/// The protected header of a JWE frame, decoded.
fn protected_header(frame: &str) -> Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let frame: Value = serde_json::from_str(frame).unwrap();
    let protected = frame["protected"].as_str().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected).unwrap()).unwrap()
}

/// `frame`, an authcrypted JWE, with its sender key id set to `kid`. `skid` and `apu` both name
/// the sender key and must agree; with both rewritten the unpack gets past the header checks and
/// reaches the sender's DID resolution. Nothing is re-encrypted, so the frame could never decrypt:
/// what it tests is that the refusal comes from the resolver, before any key is touched.
fn with_sender_kid(frame: &str, kid: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut frame: Value = serde_json::from_str(frame).unwrap();
    let protected = frame["protected"].as_str().unwrap().to_owned();
    let mut header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected).unwrap()).unwrap();
    header["skid"] = json!(kid);
    header["apu"] = json!(URL_SAFE_NO_PAD.encode(kid));
    frame["protected"] = json!(URL_SAFE_NO_PAD.encode(header.to_string()));
    frame.to_string()
}

#[tokio::test]
async fn a_sender_on_an_unsupported_did_method_is_refused_by_the_resolver() {
    let w = World::new().await;
    let open = message(TYPE_OPEN, json!({"text": "hi"}), &w.newcomer, &w.opener.did);
    // An authcrypt JWE: its protected header names the sender key (an anoncrypt envelope has none).
    let frame = w
        .app
        .pack_direct(&open, &w.opener.did, &w.newcomer)
        .await
        .unwrap();

    // Control: the rewrite itself does not change the failure into something else. The same frame
    // with a sender that is a real did:peer gets past resolution and fails later.
    let err = unpack(
        &with_sender_kid(&frame, &w.source),
        &w.secrets(&w.opener),
        now(),
    )
    .await
    .expect_err("not the sender's key");
    assert_ne!(err.kind(), "unsupported", "{err}");

    // The header names a did:web, a did:pkh and a did:ethr: unsupported, with no lookup (a lookup
    // would fetch https://attacker.test/.well-known/did.json).
    for kid in [
        "did:web:attacker.test#key-1",
        "did:pkh:eip155:1:0xabc#key-1",
        "did:ethr:0xabc#key-1",
    ] {
        let err = unpack(&with_sender_kid(&frame, kid), &w.secrets(&w.opener), now())
            .await
            .expect_err(kid);
        assert_eq!(err.kind(), "unsupported", "{kid}: {err}");
    }
}

#[tokio::test]
async fn a_forward_naming_an_unsupported_next_hop_is_not_followed() {
    let w = World::new().await;
    // A forward, authcrypted to the opener, whose `next` is a did:web: unpack would resolve it to
    // decide whether to unwrap the attachment.
    let forward = Message::build(
        format!("m-{}", uuid::Uuid::new_v4().simple()),
        TYPE_FORWARD.to_owned(),
        json!({"next": "did:web:attacker.test"}),
    )
    .from(w.source.clone())
    .to(w.opener.did.clone())
    .created_time(now())
    .expires_time(now() + FRAME_TTL_SECS)
    .attachment(navia_didcomm::Attachment::json(json!({"x": 1})).finalize())
    .finalize();
    let packed = w
        .app
        .pack_direct(&forward, &w.opener.did, &w.source)
        .await
        .expect("pack the forward");
    match unpack(&packed, &w.secrets(&w.opener), now()).await {
        // Either the resolver's refusal surfaces ...
        Err(err) => assert_eq!(err.kind(), "unsupported", "{err}"),
        // ... or the forward comes back as it is, not followed.
        Ok(got) => {
            assert_eq!(got.msg_type, TYPE_FORWARD);
            assert_eq!(got.from, w.source);
        }
    }
}

#[tokio::test]
async fn a_signature_by_an_unsupported_did_method_is_refused_by_the_resolver() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let w = World::new().await;
    // A hand-built JWS (the shape of navia-didcomm's signed test vector) whose signer is a
    // did:web: unpack resolves the signer's DID before it verifies anything.
    let payload = json!({
        "id": "x", "typ": "application/didcomm-plain+json",
        "type": TYPE_BASIC, "body": "hi",
    })
    .to_string();
    for (kid, kind) in [
        ("did:web:attacker.test#key-1", "unsupported"),
        ("did:peer:2#key-1", "malformed"),
    ] {
        let jws = json!({
            "payload": URL_SAFE_NO_PAD.encode(&payload),
            "signatures": [{
                "protected": URL_SAFE_NO_PAD.encode(json!({
                    "typ": "application/didcomm-signed+json", "alg": "EdDSA"
                }).to_string()),
                "signature": URL_SAFE_NO_PAD.encode([0u8; 64]),
                "header": {"kid": kid},
            }]
        })
        .to_string();
        let err = unpack(&jws, &w.secrets(&w.opener), now())
            .await
            .expect_err(kid);
        assert_eq!(err.kind(), kind, "{kid}: {err}");
    }
}

#[tokio::test]
async fn packing_without_the_senders_secrets_fails_cleanly() {
    let w = World::new().await;
    let note = message(TYPE_BASIC, json!("x"), &w.thread.did, &w.source);
    // The opener's secrets, not the thread's.
    let err = pack_routed(
        &json_of(&note),
        &w.thread.did,
        &w.source,
        &w.secrets(&w.opener),
        now(),
    )
    .await
    .expect_err("no keys for the thread DID");
    assert_eq!(err.kind(), "secret_not_found", "{err}");

    // A recipient on an unsupported DID method.
    let to_web = message(TYPE_BASIC, json!("x"), &w.thread.did, "did:web:example.com");
    for result in [
        pack_routed(
            &json_of(&to_web),
            &w.thread.did,
            "did:web:example.com",
            &w.secrets(&w.thread),
            now(),
        )
        .await
        .map(|_| ()),
        pack_direct(
            &json_of(&to_web),
            &w.thread.did,
            "did:web:example.com",
            &w.secrets(&w.thread),
            now(),
        )
        .await
        .map(|_| ()),
    ] {
        assert_eq!(result.expect_err("did:web").kind(), "unsupported");
    }
}

#[tokio::test]
async fn a_frame_for_two_dids_does_not_unpack_with_both_dids_secrets() {
    // Pins a limit of navia-didcomm: unpack finds the secrets for every recipient key of the
    // frame and then "validates that all our keys belong to the same DID"
    // (`message/unpack/authcrypt.rs:123`), so a resolver that holds the keys of both recipient
    // DIDs makes the frame malformed. The messaging library's own store does the same, which is why a
    // call here takes one DID's secrets (`SecretStore::sealed` refuses a mix). navia-wasm packs for
    // one recipient only, so the frame for two is packed with navia-didcomm.
    let w = World::new().await;
    let sender = generate_did(
        "https://gateway.test/didcomm",
        std::slice::from_ref(&w.mediator),
        &w.vault,
    )
    .unwrap();
    let note = message_to_all(
        TYPE_BASIC,
        json!("to two"),
        &sender.did,
        &[&w.opener.did, &w.thread.did],
    );
    let frame = note
        .pack_encrypted(
            &[&w.opener.did, &w.thread.did],
            Some(&sender.did),
            None,
            &LocalDidResolver,
            &w.secrets(&sender),
            &PackEncryptedOptions {
                pad: Some(PadFloor::Control),
                ..PackEncryptedOptions::no_forward()
            },
        )
        .await
        .expect("pack to two")
        .remove(0)
        .0;

    // One DID's secrets: fine. Both DIDs' secrets in one resolver: Malformed.
    assert!(unpack(&frame, &w.secrets(&w.opener), now()).await.is_ok());
    // The plain (unsealed) form, which the store's one-DID rule does not cover, so that the limit
    // under test is navia-didcomm's.
    let mut both = Vec::new();
    for did in [&w.opener, &w.thread] {
        for entry in &did.sealed_secrets {
            both.push(open_secret(&w.vault, entry).await);
        }
    }
    let err = unpack(&frame, &SecretStore::plain(both), now())
        .await
        .expect_err("two DIDs");
    assert_eq!(err.kind(), "malformed", "{err}");
}

/// A sealed secret in the clear, for the one test above that needs a store of two DIDs.
async fn open_secret(
    vault: &Vault,
    entry: &navia_wasm::secrets::SealedSecret,
) -> navia_didcomm::secrets::Secret {
    use navia_didcomm::secrets::SecretsResolver;
    let store = SecretStore::sealed(vault, vec![entry.clone()]).unwrap();
    store.get_secret(&entry.id).await.unwrap().unwrap()
}

fn did_of_kid(kid: &str) -> &str {
    kid.split_once('#').map_or(kid, |(did, _)| did)
}
