//! `group-calls-vectors.json` is the file both phone apps check; the desktop must give the same outputs.

use navia_call::{keys, secrets};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/group-calls-vectors.json")).unwrap()
}

fn bytes32(v: &Value, name: &str) -> [u8; 32] {
    hex::decode(v[name].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap()
}

#[test]
fn secret_derivations_match_the_phones() {
    let v = vectors();
    let secret = bytes32(&v, "secret_hex");
    assert_eq!(
        hex::encode(secrets::join_token(&secret)),
        text(&v, "join_token_hex")
    );
    assert_eq!(secrets::room(&secret), text(&v, "room"));
    assert_eq!(
        hex::encode(secrets::pid_key(&secret)),
        text(&v, "pid_key_hex")
    );
    assert_eq!(
        hex::encode(secrets::ratchet_salt(&secret)),
        text(&v, "ratchet_salt_hex")
    );
    assert_eq!(
        secrets::room_auth(&secrets::join_token(&secret)),
        text(&v, "room_auth")
    );
    let nonce: [u8; 8] = hex::decode(text(&v, "pid_nonce_hex"))
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        secrets::pid_of(&secret, &nonce, text(&v, "group_did")),
        text(&v, "pid")
    );
}

#[test]
fn key_message_matches_the_phones() {
    let v = vectors();
    let key = bytes32(&v, "key_hex");
    assert_eq!(text(&v, "key_provider_bytes_hex"), text(&v, "key_hex"));
    let json = secrets::key_message_json(text(&v, "call_id"), text(&v, "pid"), 0, &key);
    assert_eq!(json, text(&v, "key_message_json"));
}

#[test]
fn key_provider_options_are_the_phones() {
    let o = keys::key_provider_options("7c9e6679-7425-40de-944b-e07fc1f90ae7");
    assert_eq!(o.ratchet_salt, b"7c9e6679-7425-40de-944b-e07fc1f90ae7");
    assert_eq!(o.uncrypted_magic_bytes, b"NYX-GCALL");
    assert_eq!(
        (o.ratchet_window_size, o.key_ring_size, o.failure_tolerance),
        (16, 16, -1)
    );
    assert!(o.discard_frame_when_cryptor_not_ready);
    assert_eq!(o.key_size, 256);
    assert!(matches!(
        o.key_derivation_algorithm,
        livekit::e2ee::key_provider::KeyDerivationAlgorithm::HKDF
    ));
}

#[test]
fn provider_takes_and_ratchets_raw_keys() {
    let provider = keys::key_provider("call-1");
    let id = livekit::prelude::ParticipantIdentity("pid-a".into());
    let key = [7u8; 32];
    assert!(provider.set_key(&id, keys::KEY_INDEX, key.to_vec()));
    assert_eq!(provider.get_key(&id, keys::KEY_INDEX).unwrap(), key);
    let ratcheted = provider.ratchet_key(&id, keys::KEY_INDEX).unwrap();
    assert_eq!(ratcheted.len(), 32);
    assert_ne!(ratcheted, key);
    // The same call id ratchets the same way on every device; a different call id does not.
    let other = keys::key_provider("call-2");
    other.set_key(&id, keys::KEY_INDEX, key.to_vec());
    assert_ne!(other.ratchet_key(&id, keys::KEY_INDEX).unwrap(), ratcheted);
}

#[test]
fn ratchet_matches_the_vector() {
    // One ratchet step of libwebrtc's frame cryptor: HKDF-SHA256(secret = key, salt = call id, info = 128 zero bytes).
    let v = vectors();
    let provider = keys::key_provider(text(&v, "call_id"));
    let id = livekit::prelude::ParticipantIdentity("pid-a".into());
    provider.set_key(&id, keys::KEY_INDEX, bytes32(&v, "key_hex").to_vec());
    let once = provider.ratchet_key(&id, keys::KEY_INDEX).unwrap();
    assert_eq!(hex::encode(&once), text(&v, "ratchet_once_hex"));
    assert_ne!(provider.ratchet_key(&id, keys::KEY_INDEX).unwrap(), once);
}
