//! The wasm-bindgen exports, called as the page calls them, in headless Chrome: strings and
//! `Uint8Array`s in, strings, `Uint8Array`s, result classes and key handles out.

#![cfg(target_arch = "wasm32")]

use js_sys::Uint8Array;
use navia_wasm::wasm::*;
use serde_json::{json, Value};
use wasm_bindgen::{JsError, JsValue};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

fn message(from: &str, to: &str, text: &str) -> String {
    json!({
        "id": format!("m-{text}"),
        "typ": "application/didcomm-plain+json",
        "type": "https://example.org/protocols/basic/1.0/message",
        "from": from,
        "to": [to],
        "body": text,
    })
    .to_string()
}

/// The text of a thrown error, from the `JsError` an export returned.
fn message_of(err: JsError) -> String {
    let value: JsValue = err.into();
    js_sys::Error::from(value).message().into()
}

#[wasm_bindgen_test]
fn the_exports_carry_a_message_from_one_did_to_another_through_a_mediator() {
    let vault = Vault::generate().unwrap();
    let mediator = generate_did("wss://mediator.test/ws", "[]", &vault).unwrap();
    let routing = json!([mediator.did]).to_string();
    let alice = generate_did("https://a.test/didcomm", &routing, &vault).unwrap();
    let bob = generate_did("https://b.test/didcomm", &routing, &vault).unwrap();
    assert!(did_is_valid(&alice.did));

    // pack_routed: a sealed-sender forward for the mediator the recipient's DID names. The
    // forward carries no sender, so it is not a message the mediator's own unpack takes.
    let packed = pack_routed(
        &message(&alice.did, &bob.did, "hello bob"),
        &alice.did,
        &bob.did,
        &alice.sealed_secrets,
        &vault,
    )
    .unwrap();
    assert_eq!(packed.service_endpoint, "https://b.test/didcomm");
    assert!(!packed.ack_id.is_empty());
    let err = unpack(&packed.frame, &mediator.sealed_secrets, &vault)
        .err()
        .expect("a forward has no sender");
    assert!(message_of(err).starts_with("[sender_not_proven] "));

    // pack_direct: authcrypt, unsigned. Bob proves the sender and reads the times.
    let direct = pack_direct(
        &message(&alice.did, &bob.did, "hello bob"),
        &alice.did,
        &bob.did,
        &alice.sealed_secrets,
        &vault,
    )
    .unwrap();
    let got = unpack(&direct, &bob.sealed_secrets, &vault).unwrap();
    assert_eq!(got.body, "hello bob");
    assert_eq!(got.from, alice.did);
    assert_eq!(got.to, vec![bob.did.clone()]);
    assert_eq!(
        got.msg_type,
        "https://example.org/protocols/basic/1.0/message"
    );
    assert_eq!(got.channel, Channel::Bare);
    // The clock is the browser's: created now, valid for 30 days.
    let now = js_sys::Date::now() / 1000.0;
    assert!((got.created_time - now).abs() < 60.0);
    assert_eq!(got.expires_time - got.created_time, 2_592_000.0);

    // Another vault: nothing opens, and the error says which class it is.
    let other = Vault::generate().unwrap();
    let err = unpack(&direct, &bob.sealed_secrets, &other)
        .err()
        .expect("wrong vault");
    assert!(message_of(err).starts_with("[didcomm] "));
}

#[wasm_bindgen_test]
fn the_key_handles_round_trip_and_throw_kinded_errors() {
    let prf = Uint8Array::from(&[7u8; 32][..]);
    let kek = Kek::from_prf(&prf).unwrap();

    let operator = OperatorKey::generate().unwrap();
    assert_eq!(operator.identity().length(), 64);
    let sealed_operator = kek
        .seal_operator_key(&operator, b"op-1/sk")
        .unwrap()
        .to_vec();
    assert_eq!(sealed_operator.len(), 12 + 32 + 16);
    let operator = kek.open_operator_key(b"op-1/sk", &sealed_operator).unwrap();

    let vault = Vault::generate().unwrap();
    let sealed_vault = operator
        .seal_vault(&vault, "org-1", "op-1", JsValue::from_f64(1.0))
        .unwrap()
        .to_vec();
    assert_eq!(sealed_vault.len(), 64);
    let content_key = ContentKey::generate().unwrap();
    let sealed_ck = vault
        .seal_content_key(&content_key, b"ck")
        .unwrap()
        .to_vec();
    let sealed_text = content_key.seal(b"row-1", b"payload").unwrap().to_vec();

    let vault = operator
        .open_vault("org-1", "op-1", JsValue::from_f64(1.0), &sealed_vault)
        .unwrap();
    let content_key = vault.open_content_key(b"ck", &sealed_ck).unwrap();
    assert_eq!(
        content_key.open(b"row-1", &sealed_text).unwrap().to_vec(),
        b"payload"
    );

    // The exact kind and text a caller branches on.
    let err = content_key.open(b"row-2", &sealed_text).unwrap_err();
    assert_eq!(message_of(err), "[decrypt] decryption failed");
    let err = operator
        .open_vault("org-1", "op-2", JsValue::from_f64(1.0), &sealed_vault)
        .err()
        .expect("another seat");
    assert_eq!(
        message_of(err),
        "[vault_unauthenticated] vault key is not the one this seat sealed"
    );

    // A PRF output of another size is refused, and another one gives a KEK that opens nothing.
    for size in [0usize, 31, 33] {
        let err = Kek::from_prf(&Uint8Array::from(&vec![7u8; size][..]))
            .err()
            .expect("a PRF output that is not 32 bytes");
        assert!(message_of(err).starts_with("[invalid_argument]"));
    }
    let other = Kek::from_prf(&Uint8Array::from(&[8u8; 32][..])).unwrap();
    let err = other
        .open_operator_key(b"op-1/sk", &sealed_operator)
        .err()
        .expect("another passkey");
    assert_eq!(message_of(err), "[decrypt] decryption failed");

    // The invite secret is the one key that leaves as bytes; its auth token and tag are derived.
    let invite = generate_invite_secret().unwrap();
    assert_eq!(invite.length(), 32);
    assert_eq!(invite_auth(&invite).unwrap().length(), 32);
    let tag = invite_inviter_tag(
        &invite,
        "org-1",
        "op-2",
        "op-1",
        &operator.identity().to_vec(),
    )
    .unwrap();
    assert_eq!(tag.length(), 32);

    // A vault key sealed under another, and wrapped to a verified seat.
    let child = Vault::generate().unwrap();
    let sealed_child = vault.seal_child(&child, b"thread-1/k1").unwrap().to_vec();
    assert!(vault.open_child(b"thread-1/k1", &sealed_child).is_ok());
    let err = vault
        .open_child(b"thread-2/k1", &sealed_child)
        .err()
        .expect("another aad");
    assert_eq!(message_of(err), "[decrypt] decryption failed");
    assert!(!version().is_empty());
}

#[wasm_bindgen_test]
fn an_invite_runs_through_the_exported_classes_and_a_foreign_key_gets_no_handle() {
    let (admin, invitee, gateway) = (
        OperatorKey::generate().unwrap(),
        OperatorKey::generate().unwrap(),
        OperatorKey::generate().unwrap(),
    );
    assert_eq!(admin.identity().length(), 64);
    assert_ne!(admin.identity().to_vec(), invitee.identity().to_vec());

    // The admin's browser: a grant over the invite key, a tag that names the admin.
    let me = admin.verified("org-1", "op-1").unwrap();
    assert_eq!(me.operator_id(), "op-1");
    assert_eq!(me.identity().to_vec(), admin.identity().to_vec());
    let secret = generate_invite_secret().unwrap();
    let grant = admin
        .grant_invite("org-1", "op-2", &secret)
        .unwrap()
        .to_vec();
    assert_eq!(grant.len(), 96);
    let inviter_identity = admin.identity().to_vec();
    let tag = invite_inviter_tag(&secret, "org-1", "op-2", "op-1", &inviter_identity)
        .unwrap()
        .to_vec();
    assert_eq!(tag.len(), 32);

    // The invitee's browser: pins the admin by the tag, claims.
    let pinned = VerifiedOperatorKey::from_invite_tag(
        &secret,
        "org-1",
        "op-2",
        "op-1",
        &inviter_identity,
        &tag,
    )
    .unwrap();
    assert_eq!(pinned.identity().to_vec(), inviter_identity);
    let claim = invitee
        .claim_invite("org-1", "op-2", &secret)
        .unwrap()
        .to_vec();
    assert_eq!(claim.len(), 64);
    let endorsement = invitee.endorse(&pinned).to_vec();
    assert!(invitee
        .verify_endorsed("org-1", "op-1", &inviter_identity, &endorsement)
        .is_ok());

    // The admin's browser again: the roster says who is the invitee; the signatures decide, and
    // the vault key goes in a signed wrap that only the invitee opens, from the admin it pinned.
    let invitee_identity = invitee.identity().to_vec();
    let handle = admin
        .verify_invited("org-1", "op-2", &invitee_identity, &grant, &claim)
        .unwrap();
    assert_eq!(handle.operator_id(), "op-2");
    let vault = Vault::generate().unwrap();
    let ck = ContentKey::generate().unwrap();
    let sealed_ck = vault.seal_content_key(&ck, b"ck").unwrap().to_vec();
    let aad = b"lead-grant/org-1/op-2/1";
    let wrapped = admin.wrap_vault(&vault, &handle, aad).unwrap().to_vec();
    assert_eq!(wrapped.len(), 156);
    let trust = invitee.trust_key_giver(&pinned).to_vec();
    assert_eq!(trust.len(), 64);
    assert_ne!(
        trust, endorsement,
        "a key-giver trust is not an endorsement"
    );
    let giver = invitee
        .verify_key_giver("org-1", "op-1", &inviter_identity, &trust)
        .unwrap();
    assert_eq!(giver.operator_id(), "op-1");
    assert_eq!(giver.identity().to_vec(), inviter_identity);
    let got = invitee.open_wrap(&giver, aad, &wrapped).unwrap();
    assert!(got.open_content_key(b"ck", &sealed_ck).is_ok());
    // A seat is its key: the same key under another operator id still opens, so the sender that
    // must fail is a different key that this browser trusted as a key giver too.
    let other_identity = gateway.identity().to_vec();
    let other_seat = gateway.verified("org-1", "op-3").unwrap();
    let other_trust = invitee.trust_key_giver(&other_seat).to_vec();
    let other_giver = invitee
        .verify_key_giver("org-1", "op-3", &other_identity, &other_trust)
        .unwrap();
    for (sender, aad) in [(&other_giver, &aad[..]), (&giver, b"other")] {
        let err = invitee
            .open_wrap(sender, aad, &wrapped)
            .err()
            .expect("a wrap that does not match");
        assert_eq!(
            message_of(err),
            "[vault_unauthenticated] vault key is not the one this seat sealed"
        );
    }
    // An endorsement is no key-giver trust, and the other way round.
    let err = invitee
        .verify_key_giver("org-1", "op-1", &inviter_identity, &endorsement)
        .err()
        .expect("an endorsement as a key giver");
    assert_eq!(
        message_of(err),
        "[operator_unverified] operator key is not verified"
    );
    let err = invitee
        .verify_endorsed("org-1", "op-1", &inviter_identity, &trust)
        .err()
        .expect("a key-giver trust as an endorsement");
    assert_eq!(
        message_of(err),
        "[operator_unverified] operator key is not verified"
    );

    // The gateway's key under the invitee's claim, and a swapped half: not verified.
    let err = admin
        .verify_invited(
            "org-1",
            "op-2",
            &gateway.identity().to_vec(),
            &grant,
            &claim,
        )
        .err()
        .expect("a key the invitee never claimed");
    assert_eq!(
        message_of(err),
        "[operator_unverified] operator key is not verified"
    );
    let mut swapped = invitee_identity.clone();
    swapped[..32].copy_from_slice(&gateway.identity().to_vec()[..32]);
    let err = admin
        .verify_invited("org-1", "op-2", &swapped, &grant, &claim)
        .err()
        .expect("a swapped X25519 half");
    assert_eq!(
        message_of(err),
        "[operator_unverified] operator key is not verified"
    );

    // A wrong inviter: the tag does not check, and the text says nothing more.
    for (id, identity) in [
        ("op-1", gateway.identity().to_vec()),
        ("op-9", inviter_identity.clone()),
    ] {
        let err =
            VerifiedOperatorKey::from_invite_tag(&secret, "org-1", "op-2", id, &identity, &tag)
                .err()
                .expect("a wrong inviter");
        assert_eq!(
            message_of(err),
            "[operator_unverified] operator key is not verified"
        );
    }

    // A code typed in, and the admin's endorsement of it.
    let code = invitee.fingerprint("org-1", "op-2").unwrap();
    assert_eq!(code.len(), 29);
    let typed = VerifiedOperatorKey::from_fingerprint(
        "org-1",
        "op-2",
        &invitee_identity,
        &code.to_lowercase(),
    )
    .unwrap();
    let endorsement = admin.endorse(&typed).to_vec();
    assert!(admin
        .verify_endorsed("org-1", "op-2", &invitee_identity, &endorsement)
        .is_ok());
    let err =
        VerifiedOperatorKey::from_fingerprint("org-1", "op-2", &gateway.identity().to_vec(), &code)
            .err()
            .expect("a code for another key");
    assert_eq!(
        message_of(err),
        "[operator_unverified] operator key is not verified"
    );
}

#[wasm_bindgen_test]
fn hostile_dids_are_refused_before_did_peer_sees_them() {
    assert!(!did_is_valid("did:peer:2"));
    assert!(!did_is_valid(&format!("did:key:z{}", "1".repeat(133))));
    let vault = Vault::generate().unwrap();
    let err = generate_did("https://x.test", &json!(["did:peer:2"]).to_string(), &vault)
        .err()
        .expect("a routing key that is not a DID");
    assert!(message_of(err).starts_with("[invalid_argument]"));
}

// Attachments

const BLOB_ID: &str = "0m2JeFP9JgrI1NtrYYWwSg";

/// A thrown error's text, from a result whose success type has no `Debug`.
fn thrown<T>(result: Result<T, JsError>) -> String {
    match result {
        Ok(_) => panic!("expected a thrown error"),
        Err(err) => message_of(err),
    }
}

/// Encrypts `content` through the exports, in pieces of `piece` bytes, and returns the object and
/// the descriptor item it makes.
fn upload(content: &[u8], kind: &str, media_type: &str, piece: usize) -> (Vec<u8>, Value) {
    let key = AttachmentKey::generate().unwrap();
    let mut encryptor = BlobEncryptor::new(&key, content.len() as f64).unwrap();
    let mut object = encryptor.header().to_vec();
    assert_eq!(object.len(), 72);
    for part in content.chunks(piece) {
        object.extend(encryptor.push(part).unwrap().to_vec());
    }
    object.extend(encryptor.finish().unwrap().to_vec());
    assert_eq!(object.len() as f64, encryptor.ct_size());
    assert_eq!(encryptor.size(), content.len() as f64);

    let mut item: Value =
        serde_json::from_str(&encryptor.descriptor_members(BLOB_ID).unwrap()).unwrap();
    assert_eq!(item["alg"], "nyx-blob-1");
    assert_eq!(item["blob"], BLOB_ID);
    item["kind"] = json!(kind);
    item["media_type"] = json!(media_type);
    (object, item)
}

#[wasm_bindgen_test]
fn an_item_is_encrypted_by_the_operator_and_opened_by_the_descriptor_alone() {
    let mut content = b"%PDF-1.7\n".to_vec();
    content.extend((0..150_000u32).map(|i| (i % 251) as u8));
    let (object, item) = upload(&content, "file", "application/pdf", 40_000);
    let body = json!({ "v": 1, "text": "the report", "items": [item] }).to_string();

    // The receiving side: validate the body, then open the object it names, in odd pieces.
    let summary: Value = serde_json::from_str(&parse_attachment_body(&body).unwrap()).unwrap();
    assert_eq!(summary["text"], "the report");
    assert_eq!(summary["items"][0]["kind"], "file");
    assert_eq!(summary["items"][0]["ct_size"], object.len());
    assert!(summary["items"][0].get("key").is_none());
    let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
    let mut opened = Vec::new();
    for piece in object.chunks(33_333) {
        opened.extend(decryptor.push(piece).unwrap().to_vec());
    }
    decryptor.finish().unwrap();
    assert!(opened == content);
    assert!(decryptor.head_ready());
    let sniffed = sniff_head("file", &decryptor.head().to_vec()).unwrap();
    assert!(sniffed.fits);
    assert_eq!(sniffed.media_type, "application/pdf");
    assert_eq!(sniffed.extension.as_deref(), Some("pdf"));
    assert!(
        !sniff_head("image", &decryptor.head().to_vec())
            .unwrap()
            .fits
    );
    assert_eq!(decryptor.remaining(), 0.0);

    // The same through a key handle taken from the item, with the sizes and digest given apart.
    let key = AttachmentKey::from_descriptor_item(&body, 0).unwrap();
    let item = &summary["items"][0];
    let digest = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        URL_SAFE_NO_PAD
            .decode(item["digest"].as_str().unwrap())
            .unwrap()
    };
    let mut decryptor = BlobDecryptor::new(
        &key,
        item["size"].as_f64().unwrap(),
        item["padded_size"].as_f64().unwrap(),
        &digest,
    )
    .unwrap();
    assert!(decryptor.push(&object).unwrap().length() as usize >= 65_536);
    decryptor.finish().unwrap();
}

#[wasm_bindgen_test]
fn a_damaged_object_throws_the_check_that_failed() {
    let content = vec![0x5Au8; 100_000];
    let (object, item) = upload(&content, "file", "application/octet-stream", 100_000);
    let body = json!({ "v": 1, "items": [item] }).to_string();

    let mut flipped = object.clone();
    flipped[72 + 65_552 + 3] ^= 1;
    let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
    let message = thrown(decryptor.push(&flipped));
    assert_eq!(
        message,
        "[blob_chunk_authentication] blob: chunk_authentication at chunk 1"
    );
    // It stays failed.
    assert!(thrown(decryptor.push(&object[..10])).starts_with("[blob_chunk_authentication]"));
    assert!(thrown(decryptor.finish()).starts_with("[blob_chunk_authentication]"));

    let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
    decryptor.push(&object[..object.len() - 20]).unwrap();
    assert_eq!(
        thrown(decryptor.finish()),
        "[blob_truncated] blob: truncated"
    );

    let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
    let mut longer = object.clone();
    longer.push(0);
    assert_eq!(
        thrown(decryptor.push(&longer)),
        "[blob_trailing_data] blob: trailing_data"
    );

    // Another item's key opens nothing of this one.
    let (_, other) = upload(&content, "file", "application/octet-stream", 100_000);
    let other_body = json!({ "v": 1, "items": [other] }).to_string();
    let wrong = AttachmentKey::from_descriptor_item(&other_body, 0).unwrap();
    let summary: Value = serde_json::from_str(&parse_attachment_body(&body).unwrap()).unwrap();
    let digest = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        URL_SAFE_NO_PAD
            .decode(summary["items"][0]["digest"].as_str().unwrap())
            .unwrap()
    };
    let mut decryptor = BlobDecryptor::new(
        &wrong,
        100_000.0,
        summary["items"][0]["padded_size"].as_f64().unwrap(),
        &digest,
    )
    .unwrap();
    assert!(thrown(decryptor.push(&object)).starts_with("[blob_commitment_mismatch]"));
}

#[wasm_bindgen_test]
fn content_of_a_kind_the_item_did_not_declare_never_reaches_js() {
    // A PDF that the descriptor calls an image, long enough for three chunks.
    let mut pdf = b"%PDF-1.7\n".to_vec();
    pdf.extend((0..150_000u32).map(|i| (i % 251) as u8));
    let (object, item) = upload(&pdf, "image", "image/jpeg", 50_000);
    let body = json!({ "v": 1, "items": [item] }).to_string();

    // Whole, and in pieces that cut the first chunk: no call returns a byte of it.
    for piece in [object.len(), 70_000, 5_000] {
        let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
        let mut returned = 0;
        let mut refusal = None;
        for part in object.chunks(piece) {
            match decryptor.push(part) {
                Ok(content) => returned += content.length(),
                Err(err) => {
                    refusal = Some(message_of(err));
                    break;
                }
            }
        }
        assert_eq!(returned, 0, "piece {piece}");
        let refusal = refusal.expect("refused");
        assert!(refusal.starts_with("[refused] "), "{refusal}");
        assert!(refusal.contains("application/pdf"), "{refusal}");
        // It stays refused, and shows nothing.
        assert!(thrown(decryptor.push(&object[..10])).starts_with("[refused]"));
        assert!(thrown(decryptor.finish()).starts_with("[refused]"));
        assert!(!decryptor.head_ready());
        assert_eq!(decryptor.head().length(), 0);
    }

    // The same bytes under the kind they are: opened, and in full.
    let (object, item) = upload(&pdf, "file", "application/pdf", 50_000);
    let body = json!({ "v": 1, "items": [item] }).to_string();
    let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
    let mut opened = decryptor.push(&object).unwrap().to_vec();
    decryptor.finish().unwrap();
    opened.truncate(pdf.len());
    assert!(opened == pdf);

    // An image that is an image opens too; a kind this module does not know is no decryptor.
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    jpeg.extend(vec![7u8; 1_000]);
    let (object, item) = upload(&jpeg, "image", "image/jpeg", 300);
    let body = json!({ "v": 1, "items": [item] }).to_string();
    let mut decryptor = BlobDecryptor::for_descriptor_item(&body, 0).unwrap();
    assert!(decryptor.push(&object).unwrap().length() as usize >= jpeg.len());
    decryptor.finish().unwrap();
    let (_, mut item) = upload(&jpeg, "image", "image/jpeg", 300);
    item["kind"] = json!("sticker");
    let body = json!({ "v": 1, "items": [item] }).to_string();
    assert!(thrown(BlobDecryptor::for_descriptor_item(&body, 0)).starts_with("[invalid_argument]"));
}

#[wasm_bindgen_test]
fn sizes_and_inputs_that_make_no_sense_throw_instead_of_trapping() {
    let key = AttachmentKey::generate().unwrap();
    for size in [
        -1.0,
        0.5,
        f64::NAN,
        f64::INFINITY,
        104_857_601.0,
        4_294_967_396.0,
    ] {
        assert!(
            thrown(BlobEncryptor::new(&key, size)).starts_with("[invalid_argument]"),
            "{size}"
        );
    }
    assert!(thrown(BlobDecryptor::new(&key, 10.0, 9.0, &[0; 32]))
        .starts_with("[blob_invalid_parameters]"));
    assert!(thrown(BlobDecryptor::new(&key, 1.0, 1.0, &[0; 5]))
        .starts_with("[blob_invalid_parameters]"));
    assert!(thrown(BlobDecryptor::for_descriptor_item("{}", 0)).starts_with("[invalid_argument]"));
    assert!(thrown(BlobDecryptor::for_descriptor_item("not json", 0)).starts_with("[malformed]"));
    assert!(
        thrown(AttachmentKey::from_descriptor_item(r#"{"items":[{}]}"#, 0))
            .starts_with("[descriptor]")
    );

    // A push that fails ends the object: it cannot be finished, nor pushed to again.
    let mut encryptor = BlobEncryptor::new(&key, 4.0).unwrap();
    assert!(thrown(encryptor.push(&[0u8; 5])).starts_with("[blob_content_size]"));
    assert!(thrown(encryptor.finish()).starts_with("[invalid_argument]"));
    assert!(thrown(encryptor.push(&[])).starts_with("[invalid_argument]"));
    assert!(thrown(encryptor.digest()).starts_with("[invalid_argument]"));

    // Too much or too little content, and a finished object that is pushed to again.
    let mut encryptor = BlobEncryptor::new(&key, 4.0).unwrap();
    assert!(thrown(encryptor.push(&[0u8; 5])).starts_with("[blob_content_size]"));
    let mut encryptor = BlobEncryptor::new(&key, 4.0).unwrap();
    encryptor.push(&[0u8; 3]).unwrap();
    assert!(thrown(encryptor.digest()).starts_with("[invalid_argument]"));
    assert!(thrown(encryptor.finish()).starts_with("[blob_content_size]"));
    let mut encryptor = BlobEncryptor::new(&key, 0.0).unwrap();
    encryptor.finish().unwrap();
    assert!(thrown(encryptor.push(&[])).starts_with("[invalid_argument]"));
    assert_eq!(encryptor.digest().unwrap().length(), 32);
    assert!(thrown(encryptor.descriptor_members("short")).starts_with("[invalid_argument]"));

    assert!(thrown(sniff_head("document", b"x")).starts_with("[invalid_argument]"));
    assert!(thrown(policy_admits("[]", "file", 1.0)).starts_with("[malformed]"));
    assert!(thrown(check_organisation_image(&[])).starts_with("[image_refused]"));
    assert!(thrown(check_thumbnail("not a thumbnail")).starts_with("[image_refused]"));
    assert!(thrown(padded_size(-1.0)).starts_with("[invalid_argument]"));
    assert!(thrown(ciphertext_size(1e12)).starts_with("[invalid_argument]"));
    assert!(parse_attachment_body(&"x".repeat(200_000)).is_err());
}

#[wasm_bindgen_test]
fn the_attachment_key_is_sealed_under_the_content_key_through_the_exports() {
    let ck = ContentKey::generate().unwrap();
    let key = AttachmentKey::generate().unwrap();
    let sealed = ck
        .seal_attachment_key(&key, "wh_thread_1", "msg-9", "att-1")
        .unwrap()
        .to_vec();
    assert_eq!(sealed.len(), 12 + 32 + 16);
    let back = ck
        .open_attachment_key("wh_thread_1", "msg-9", "att-1", &sealed)
        .unwrap();

    // The handle that came back opens what the original sealed.
    let mut encryptor = BlobEncryptor::new(&key, 3.0).unwrap();
    let mut object = encryptor.header().to_vec();
    object.extend(encryptor.push(b"abc").unwrap().to_vec());
    object.extend(encryptor.finish().unwrap().to_vec());
    let mut decryptor = BlobDecryptor::new(
        &back,
        3.0,
        encryptor.padded_size(),
        &encryptor.digest().unwrap().to_vec(),
    )
    .unwrap();
    assert_eq!(decryptor.push(&object).unwrap().to_vec(), b"abc");
    decryptor.finish().unwrap();

    for (thread, message, attachment) in [
        ("wh_thread_2", "msg-9", "att-1"),
        ("wh_thread_1", "msg-8", "att-1"),
        ("wh_thread_1", "msg-9", "att-2"),
    ] {
        assert_eq!(
            thrown(ck.open_attachment_key(thread, message, attachment, &sealed)),
            "[decrypt] decryption failed"
        );
    }
    assert!(thrown(ck.seal_attachment_key(&key, "", "m", "a")).starts_with("[invalid_argument]"));
    assert!(
        thrown(ck.seal_attachment_key(&key, "t\0x", "m", "a")).starts_with("[invalid_argument]")
    );
}

#[wasm_bindgen_test]
fn an_organisation_image_goes_out_in_the_one_size_class() {
    // A header-only JPEG with an EXIF segment before its frame.
    let mut jpeg = vec![
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0, 0,
    ];
    jpeg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 0x08, 0x02, 0x58, 0x03, 0x20, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1,
    ]);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    let size = check_organisation_image(&jpeg).unwrap();
    assert_eq!((size.width, size.height), (800, 600));

    let key = AttachmentKey::generate().unwrap();
    let mut encryptor = BlobEncryptor::for_organisation_image(&key, jpeg.len() as f64).unwrap();
    let mut object = encryptor.header().to_vec();
    object.extend(encryptor.push(&jpeg).unwrap().to_vec());
    object.extend(encryptor.finish().unwrap().to_vec());
    assert_eq!(object.len(), 2_097_736);
    assert_eq!(encryptor.padded_size(), 2_097_152.0);
    assert_eq!(encryptor.ct_size(), 2_097_736.0);
    assert_eq!(ciphertext_size(2_097_152.0).unwrap(), 2_097_736.0);
    assert_eq!(padded_size(1_000.0).unwrap(), 65_536.0);
    assert_eq!(padded_size(200_000.0).unwrap(), 229_376.0);
    assert!(thrown(padded_size(104_857_601.0)).starts_with("[invalid_argument]"));

    assert!(source_receives_image(
        r#"{"features":["attachments/1"],"attachments":{"send":[],"receive":["image"],"max_bytes":2097152}}"#
    ));
    assert!(!source_receives_image("{}"));
    assert!(policy_admits("{}", "file", 1_000.0).unwrap());
    assert!(!policy_admits("{}", "video", 1_000.0).unwrap());
    assert!(!policy_sends_images("{}").unwrap());
    assert!(policy_sends_images(r#"{"send":["image"]}"#).unwrap());
    assert_eq!(sanitize_filename("../a\u{202e}b.pdf "), "_ab.pdf");
}

// Export

#[wasm_bindgen_test]
fn the_export_streams_an_age_file_that_age_opens() {
    let identity = age::x25519::Identity::generate();
    let data: Vec<u8> = (0..150_000u32).map(|i| (i % 253) as u8).collect();

    let mut stream = age_encrypt_stream(&identity.to_public().to_string()).unwrap();
    let mut file = Vec::new();
    for part in data.chunks(40_000) {
        file.extend(stream.push(part).unwrap().to_vec());
    }
    file.extend(stream.finish().unwrap().to_vec());
    assert!(age::decrypt(&identity, &file).unwrap() == data);
    assert!(thrown(stream.push(b"x")).starts_with("[invalid_argument]"));

    // The passphrase form; the passphrase is a Uint8Array that is copied and wiped.
    let secret = Uint8Array::from(&b"correct horse battery"[..]);
    let mut stream = age_encrypt_stream_passphrase(&secret, 15.0).unwrap();
    let mut file = stream.push(&data).unwrap().to_vec();
    file.extend(stream.finish().unwrap().to_vec());
    let identity = age::scrypt::Identity::new(age::secrecy::SecretString::from(
        "correct horse battery".to_owned(),
    ));
    assert!(age::decrypt(&identity, &file).unwrap() == data);

    assert!(thrown(age_encrypt_stream("nope")).starts_with("[invalid_argument]"));
    assert!(thrown(age_encrypt_stream_passphrase(&secret, 14.0)).starts_with("[invalid_argument]"));
    assert!(thrown(age_encrypt_stream_passphrase(
        &Uint8Array::new_with_length(0),
        15.0
    ))
    .starts_with("[invalid_argument]"));
    // Under 12 bytes is refused, at the cheapest work factor and at the app's.
    for short in [&b"x"[..], b"elevenbytes"] {
        for log_n in [15.0, 18.0] {
            assert!(thrown(age_encrypt_stream_passphrase(
                &Uint8Array::from(short),
                log_n
            ))
            .starts_with("[invalid_argument]"));
        }
    }
    for log_n in [10.0, 14.0] {
        assert!(
            thrown(age_encrypt_stream_passphrase(&secret, log_n)).starts_with("[invalid_argument]")
        );
    }
    assert!(thrown(age_encrypt_stream_passphrase(
        &Uint8Array::from(&[0xFF; 12][..]),
        15.0
    ))
    .starts_with("[invalid_argument]"));

    // 21 and 22 cannot be allocated in 32-bit memory (age would panic, which is a trap), and 277
    // and 278 are not 21 and 22: each is a thrown error, and the module stays usable.
    for log_n in [
        21.0,
        22.0,
        277.0,
        278.0,
        4_294_967_314.0,
        -1.0,
        18.5,
        f64::NAN,
        f64::INFINITY,
    ] {
        assert!(
            thrown(age_encrypt_stream_passphrase(&secret, log_n)).starts_with("[invalid_argument]"),
            "{log_n}"
        );
    }
    // Still usable after the refusals (15 is the cheap end of the range).
    let mut stream = age_encrypt_stream_passphrase(&secret, 15.0).unwrap();
    stream.finish().unwrap();
}

#[wasm_bindgen_test]
fn a_decryptor_from_a_key_handle_opens_the_sealed_key_and_enforces_the_kind() {
    let ck = ContentKey::generate().unwrap();
    let mut pdf = b"%PDF-1.7\n".to_vec();
    pdf.extend((0..150_000u32).map(|i| (i % 251) as u8));
    let (object, item) = upload(&pdf, "file", "application/pdf", 40_000);
    let body = json!({ "v": 1, "items": [item] }).to_string();
    let summary: Value = serde_json::from_str(&parse_attachment_body(&body).unwrap()).unwrap();
    let item = &summary["items"][0];
    let size = item["size"].as_f64().unwrap();
    let padded = item["padded_size"].as_f64().unwrap();
    let digest = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        URL_SAFE_NO_PAD
            .decode(item["digest"].as_str().unwrap())
            .unwrap()
    };

    // The key reaches the worker only sealed; a handle is all it holds.
    let sealed = ck
        .seal_attachment_key(
            &AttachmentKey::from_descriptor_item(&body, 0).unwrap(),
            "t1",
            "m1",
            "a1",
        )
        .unwrap()
        .to_vec();
    let key = ck.open_attachment_key("t1", "m1", "a1", &sealed).unwrap();

    let mut decryptor =
        BlobDecryptor::for_attachment_key(&key, "file", size, padded, &digest).unwrap();
    let mut opened = Vec::new();
    for piece in object.chunks(33_333) {
        opened.extend(decryptor.push(piece).unwrap().to_vec());
    }
    decryptor.finish().unwrap();
    opened.truncate(pdf.len());
    assert!(opened == pdf);

    // The wrong kind: refused inside wasm, no byte returned, and the decryptor stays dead.
    for piece in [object.len(), 70_000, 5_000] {
        let mut decryptor =
            BlobDecryptor::for_attachment_key(&key, "image", size, padded, &digest).unwrap();
        let mut returned = 0;
        let mut refusal = None;
        for part in object.chunks(piece) {
            match decryptor.push(part) {
                Ok(content) => returned += content.length(),
                Err(err) => {
                    refusal = Some(message_of(err));
                    break;
                }
            }
        }
        assert_eq!(returned, 0, "piece {piece}");
        let refusal = refusal.expect("refused");
        assert!(refusal.starts_with("[refused] "), "{refusal}");
        assert!(refusal.contains("application/pdf"), "{refusal}");
        assert!(thrown(decryptor.push(&object[..10])).starts_with("[refused]"));
        assert!(thrown(decryptor.finish()).starts_with("[refused]"));
        assert!(!decryptor.head_ready());
        assert_eq!(decryptor.head().length(), 0);
    }

    // Kind, size and digest mismatches.
    assert!(thrown(BlobDecryptor::for_attachment_key(
        &key, "sticker", size, padded, &digest
    ))
    .starts_with("[invalid_argument]"));
    assert!(thrown(BlobDecryptor::for_attachment_key(
        &key, "file", -1.0, padded, &digest
    ))
    .starts_with("[invalid_argument]"));
    assert!(thrown(BlobDecryptor::for_attachment_key(
        &key,
        "file",
        padded + 1.0,
        padded,
        &digest
    ))
    .starts_with("[blob_invalid_parameters]"));
    assert!(thrown(BlobDecryptor::for_attachment_key(
        &key, "file", size, padded, &[0; 5]
    ))
    .starts_with("[blob_invalid_parameters]"));
    // A digest that is not the object's fails at finish.
    let mut decryptor =
        BlobDecryptor::for_attachment_key(&key, "file", size, padded, &[0; 32]).unwrap();
    decryptor.push(&object).unwrap();
    assert!(thrown(decryptor.finish()).starts_with("[blob_digest_mismatch]"));
}

#[wasm_bindgen_test]
fn a_rotation_goes_from_the_rotator_to_a_seat_that_holds_a_handle_for_it() {
    const UNAUTHENTICATED: &str =
        "[vault_unauthenticated] vault key is not the one this seat sealed";
    let (rotator, seat) = (
        OperatorKey::generate().unwrap(),
        OperatorKey::generate().unwrap(),
    );
    let seat_handle = VerifiedOperatorKey::from_fingerprint(
        "org-1",
        "op-2",
        &seat.identity().to_vec(),
        &seat.fingerprint("org-1", "op-2").unwrap(),
    )
    .unwrap();
    let rotator_handle = VerifiedOperatorKey::from_fingerprint(
        "org-1",
        "op-1",
        &rotator.identity().to_vec(),
        &rotator.fingerprint("org-1", "op-1").unwrap(),
    )
    .unwrap();
    let (old, new) = (Vault::generate().unwrap(), Vault::generate().unwrap());
    let ck = ContentKey::generate().unwrap();
    let sealed_ck = new.seal_content_key(&ck, b"ck").unwrap().to_vec();

    let wrapped = rotator
        .wrap_rotation(&old, &new, &seat_handle, JsValue::from_f64(2.0))
        .unwrap()
        .to_vec();
    assert_eq!(wrapped.len(), 156);
    let opened = seat
        .open_rotation(
            &old,
            "org-1",
            "op-2",
            &rotator_handle,
            JsValue::from_f64(2.0),
            &wrapped,
        )
        .unwrap();
    assert!(opened.open_content_key(b"ck", &sealed_ck).is_ok());
    // Every refusal reads the same.
    let mut tampered = wrapped.clone();
    tampered[100] ^= 1;
    for (epoch, blob) in [
        (JsValue::from_f64(1.0), wrapped.clone()),
        (JsValue::from_f64(2.0), tampered),
        (JsValue::from_f64(2.0), wrapped[..155].to_vec()),
        // What a `u32` argument would read as epoch 2: nothing reduces the epoch.
        (JsValue::from_f64(4_294_967_298.0), wrapped.clone()),
        (JsValue::from_f64(8_589_934_594.0), wrapped.clone()),
        (JsValue::from_f64(-4_294_967_294.0), wrapped.clone()),
        (JsValue::from_f64(2.5), wrapped.clone()),
        (JsValue::from_f64(f64::NAN), wrapped.clone()),
        (JsValue::from_str("2"), wrapped.clone()),
        (JsValue::NULL, wrapped.clone()),
        (JsValue::UNDEFINED, wrapped.clone()),
    ] {
        let err = seat
            .open_rotation(&old, "org-1", "op-2", &rotator_handle, epoch, &blob)
            .err()
            .expect("a refused rotation");
        assert_eq!(message_of(err), UNAUTHENTICATED);
    }
    // A seat that holds another vault key than the one replaced is refused.
    let err = seat
        .open_rotation(
            &new,
            "org-1",
            "op-2",
            &rotator_handle,
            JsValue::from_f64(2.0),
            &wrapped,
        )
        .err()
        .expect("another outgoing vault key");
    assert_eq!(message_of(err), UNAUTHENTICATED);
    let err = rotator
        .open_rotation(
            &old,
            "org-1",
            "op-2",
            &rotator_handle,
            JsValue::from_f64(2.0),
            &wrapped,
        )
        .err()
        .expect("another recipient");
    assert_eq!(message_of(err), UNAUTHENTICATED);
    // The wrapping side takes only a whole epoch of at least 1 as well.
    for epoch in [
        JsValue::from_f64(0.0),
        JsValue::from_f64(4_294_967_298.0),
        JsValue::from_f64(2.5),
        JsValue::from_str("2"),
    ] {
        let err = rotator
            .wrap_rotation(&old, &new, &seat_handle, epoch)
            .expect_err("an epoch out of range");
        assert!(message_of(err).starts_with("[invalid_argument] "));
    }

    // The DID secrets move under the new key and come back sealed.
    let minted = generate_did("https://a.test/didcomm", "[]", &old).unwrap();
    let moved = old
        .reseal_secrets(&minted.did, &minted.sealed_secrets, &new)
        .unwrap();
    assert_ne!(moved, minted.sealed_secrets);
    assert!(!moved.contains("\"d\""));
    assert!(new.reseal_secrets(&minted.did, &moved, &old).is_ok());
    let err = old
        .reseal_secrets(&minted.did, &moved, &new)
        .expect_err("sealed under the new key");
    assert_eq!(message_of(err), "[decrypt] decryption failed");
}

#[wasm_bindgen_test]
fn the_vault_seals_take_a_whole_epoch_and_name_a_seal_of_another_one() {
    // Not a whole number of at least 1: refused, never reduced (4294967298 is 2 as a `u32`).
    let refused = || {
        [
            JsValue::from_str("2"),
            JsValue::from_f64(2.5),
            JsValue::from_f64(4_294_967_298.0),
            JsValue::UNDEFINED,
        ]
    };
    let seat = OperatorKey::generate().unwrap();
    let vault = Vault::generate().unwrap();
    let epoch_2 = || JsValue::from_f64(2.0);
    let own = seat
        .seal_vault(&vault, "org-1", "op-1", epoch_2())
        .unwrap()
        .to_vec();

    for epoch in refused() {
        let err = seat
            .seal_vault(&vault, "org-1", "op-1", epoch.clone())
            .expect_err("an epoch out of range");
        assert!(message_of(err).starts_with("[invalid_argument] "));
        let err = seat
            .open_vault("org-1", "op-1", epoch, &own)
            .err()
            .expect("an epoch out of range");
        assert_eq!(
            message_of(err),
            "[vault_unauthenticated] vault key is not the one this seat sealed"
        );
    }

    // A genuine seal of another epoch is named as such.
    const OTHER_EPOCH: &str = "[vault_epoch] vault key is sealed for another epoch";
    let three = || JsValue::from_f64(3.0);
    let err = seat
        .open_vault("org-1", "op-1", three(), &own)
        .err()
        .expect("another epoch");
    assert_eq!(message_of(err), OTHER_EPOCH);
}
