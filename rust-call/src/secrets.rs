use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};

const VERIFIER_LABEL: &[u8] = b"navia/gcall-verifier/1";

/// What a call's 32-byte secret becomes: HKDF-SHA256, empty salt, 32 bytes out, one `info` word per use.
fn derive(secret: &[u8; 32], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, secret)
        .expand(info.as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

pub fn join_token(secret: &[u8; 32]) -> [u8; 32] {
    derive(secret, "navia/gcall-join/1")
}

pub fn room(secret: &[u8; 32]) -> String {
    hex::encode(&derive(secret, "navia/gcall-room/1")[..16])
}

pub fn pid_key(secret: &[u8; 32]) -> [u8; 32] {
    derive(secret, "navia/gcall-pid/1")
}

pub fn ratchet_salt(secret: &[u8; 32]) -> [u8; 32] {
    derive(secret, "navia/gcall-salt/1")
}

/// What `gcall-open` carries as `room_auth`.
pub fn room_auth(join_token: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(
        Sha256::new()
            .chain_update(VERIFIER_LABEL)
            .chain_update(join_token)
            .finalize(),
    )
}

/// `hex(nonce || tag)`, `tag = HMAC-SHA256(pid_key, nonce || group DID)[..8]`.
pub fn pid_of(secret: &[u8; 32], nonce: &[u8; 8], group_did: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&pid_key(secret)).expect("HMAC takes any key length");
    mac.update(nonce);
    mac.update(group_did.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("{}{}", hex::encode(nonce), hex::encode(&tag[..8]))
}

#[derive(Serialize)]
struct KeyMessage<'a> {
    t: &'static str,
    call: &'a str,
    pid: &'a str,
    i: i32,
    k: String,
}

/// The plaintext of a `key` data message, before the pairwise ratchet encrypts it.
pub fn key_message_json(call_id: &str, pid: &str, index: i32, key: &[u8; 32]) -> String {
    let message = KeyMessage {
        t: "key",
        call: call_id,
        pid,
        i: index,
        k: STANDARD.encode(key),
    };
    serde_json::to_string(&message).expect("a plain struct serializes")
}
