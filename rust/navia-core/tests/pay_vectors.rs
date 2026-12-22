//! The payment-token exports of navia-core (`navia_core::ffi::pay`) against the vectors of
//! `nyx-pay` (`tests/fixtures/pay/issue.json`, a copy of its `vectors/issue.json`): the same calls
//! and the same byte arrays Kotlin and Swift make.
//!
//! The file is nyx-pay's without its `issue_full` case (a 1024-token batch of 700 KB that no test
//! here uses). It holds test keys only. The batch-4 request and response, the four tokens and the keys
//! document are the issuer's; the blinding of a request is random, so a request cannot be
//! reproduced here, and the RFC 9578 vectors that pin it byte for byte are in `core::pay::tests`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use blind_rsa_signatures::{SecretKeySha384PSSDeterministic as SecretKey, Signature};
use ed25519_dalek::Signer;
use navia_core::ffi::pay::{
    pay_blind_batch, pay_finalize_batch, pay_verify_keys_document, PayBlinded, PayError,
    PayKeyEntry,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ISSUE: &str = include_str!("fixtures/pay/issue.json");
const TOKEN_LEN: usize = 354;
const REQUEST_LEN: usize = 259;
/// `version(1) || spki_len(2) || spki(342) || challenge_digest(32) || n(4)`, then 288 per token.
const STATE_HEADER_LEN: usize = 1 + 2 + 342 + 32 + 4;
const STATE_ITEM_LEN: usize = 32 + 256;
/// 2026-12-07T00:00:00Z: after the vector document is signed, before it expires (2027-02-01).
const NOW: i64 = 1_796_601_600;
/// 2027-02-01T00:00:00Z, the `expires_at` of the vector document.
const EXPIRES: i64 = 1_801_440_000;
/// The first use: the app holds no document yet.
const NO_MIN: u64 = 0;

fn vectors() -> Value {
    serde_json::from_str(ISSUE).expect("fixture is JSON")
}

fn hex_of(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().expect("member")).expect("hex")
}

fn b64_of(v: &Value, name: &str) -> Vec<u8> {
    B64.decode(v[name].as_str().expect("member"))
        .expect("base64url")
}

fn keys_json() -> String {
    vectors()["keys_document"].to_string()
}

fn directory_key() -> Vec<u8> {
    b64_of(&vectors()["directory"], "public_key_b64url")
}

fn epoch() -> String {
    vectors()["epoch"].as_str().expect("epoch").to_string()
}

/// The key entry the app sees in the vector's keys document.
fn entry() -> PayKeyEntry {
    let keys = pay_verify_keys_document(keys_json(), directory_key(), NO_MIN, NOW)
        .expect("the vector document verifies");
    keys.keys.into_iter().next().expect("one key")
}

/// What the app does: blind `n` tokens for the vector's epoch.
fn blind(n: u32) -> Result<PayBlinded, PayError> {
    pay_blind_batch(keys_json(), directory_key(), NO_MIN, NOW, epoch(), n)
}

/// A blinding state in the layout `core::pay::tokens` documents, built from the vector's nonces
/// and blinding inverses: what a wallet that blinded these four tokens would have stored.
fn vector_state() -> Vec<u8> {
    let v = vectors();
    let tokens = v["tokens"].as_array().expect("tokens");
    let spki = entry().spki;
    let mut state = vec![1u8];
    state.extend_from_slice(&(spki.len() as u16).to_be_bytes());
    state.extend_from_slice(&spki);
    state.extend_from_slice(&hex_of(&v, "challenge_digest_hex"));
    state.extend_from_slice(&(tokens.len() as u32).to_be_bytes());
    for t in tokens {
        state.extend_from_slice(&hex_of(t, "nonce_hex"));
        state.extend_from_slice(&hex_of(t, "blinding_inverse_hex"));
    }
    state
}

/// The vector's keys document with `change` applied, signed by a key of ours.
fn signed_by_us(change: impl FnOnce(&mut Value)) -> (String, Vec<u8>) {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let mut document = vectors()["keys_document"].clone();
    change(&mut document);
    document.as_object_mut().expect("object").remove("sig");
    let signature = signer.sign(&serde_json_canonicalizer::to_vec(&document).expect("jcs"));
    document["sig"] =
        json!({"alg": "Ed25519", "key_id": "t", "value": B64.encode(signature.to_bytes())});
    (
        document.to_string(),
        signer.verifying_key().to_bytes().to_vec(),
    )
}

#[test]
fn the_vector_response_unblinds_to_the_four_vector_tokens() {
    let v = vectors();
    assert_eq!(entry().key_id, hex_of(&v["key"], "token_key_id_hex"));

    let tokens = pay_finalize_batch(vector_state(), b64_of(&v["issue"], "response_b64url"))
        .expect("finalizes");

    let expected: Vec<Vec<u8>> = v["tokens"]
        .as_array()
        .expect("tokens")
        .iter()
        .map(|t| hex_of(t, "token_hex"))
        .collect();
    assert_eq!(tokens, expected);
    assert!(tokens.iter().all(|token| token.len() == TOKEN_LEN));
}

#[test]
fn the_vector_request_has_the_layout_a_fresh_batch_has() {
    let v = vectors();
    let key_id = entry().key_id;
    let request = b64_of(&v["issue"], "request_b64url");
    let fresh = blind(4).expect("blinds");

    assert_eq!(request.len(), 4 * REQUEST_LEN);
    assert_eq!(fresh.request.len(), request.len());
    for (theirs, ours) in request
        .as_chunks::<REQUEST_LEN>()
        .0
        .iter()
        .zip(fresh.request.as_chunks::<REQUEST_LEN>().0.iter())
    {
        // type 2, then the last byte of the key id, then 256 bytes of blinded message.
        assert_eq!(theirs[..3], [0, 2, key_id[31]]);
        assert_eq!(ours[..3], theirs[..3]);
    }
    // The vector's own blinded messages are the ones in its token records.
    for (item, t) in request
        .as_chunks::<REQUEST_LEN>()
        .0
        .iter()
        .zip(v["tokens"].as_array().expect("tokens"))
    {
        assert_eq!(item[..], hex_of(t, "request_hex")[..]);
    }
}

#[test]
fn a_fresh_batch_round_trips_through_the_issuer_and_every_token_verifies() {
    let v = vectors();
    let key_id = entry().key_id;
    let secret = SecretKey::from_der(&b64_of(&v["key"], "sk_pkcs8_b64url")).expect("test key");
    let public = secret.public_key().expect("public key");

    let PayBlinded { request, state } = blind(3).expect("blinds");
    // What the issuer does: sign each blinded message, in order.
    let response: Vec<u8> = request
        .as_chunks::<REQUEST_LEN>()
        .0
        .iter()
        .flat_map(|item| secret.blind_sign(&item[3..]).expect("signs").0)
        .collect();
    let tokens = pay_finalize_batch(state, response).expect("finalizes");

    assert_eq!(tokens.len(), 3);
    let challenge_digest = hex_of(&v, "challenge_digest_hex");
    for token in &tokens {
        assert_eq!(token.len(), TOKEN_LEN);
        assert_eq!(token[..2], [0, 2]);
        assert_eq!(token[34..66], challenge_digest[..]);
        assert_eq!(token[66..98], key_id[..]);
        let (input, authenticator) = token.split_at(98);
        public
            .verify(&Signature(authenticator.to_vec()), None, input)
            .expect("the token verifies under the issuer key");
    }
    let nonces: std::collections::HashSet<_> = tokens.iter().map(|t| t[2..34].to_vec()).collect();
    assert_eq!(nonces.len(), 3, "every token has its own nonce");
}

#[test]
fn one_wrong_signature_fails_the_whole_batch() {
    let v = vectors();
    let state = vector_state();
    let response = b64_of(&v["issue"], "response_b64url");

    for position in [0, 255, 256, 600, response.len() - 1] {
        let mut tampered = response.clone();
        tampered[position] ^= 0x01;
        assert_eq!(
            pay_finalize_batch(state.clone(), tampered).expect_err("tampered"),
            PayError::BadResponse,
            "byte {position}"
        );
    }
    // The last of four signatures swapped for the first one's: still 1024 bytes.
    let mut swapped = response.clone();
    let first = swapped[..256].to_vec();
    swapped[768..].copy_from_slice(&first);
    assert_eq!(
        pay_finalize_batch(state.clone(), swapped).expect_err("swapped"),
        PayError::BadResponse
    );
    // A response of another length is not a response to this batch.
    for len in [0, 256, 1023, 1025, 1280] {
        let mut resized = response.clone();
        resized.resize(len, 0);
        assert_eq!(
            pay_finalize_batch(state.clone(), resized).expect_err("length"),
            PayError::BadResponse,
            "{len} bytes"
        );
    }
}

#[test]
fn a_state_that_is_not_a_state_is_refused_and_one_for_another_key_does_not_verify() {
    let v = vectors();
    let state = vector_state();
    let response = b64_of(&v["issue"], "response_b64url");
    let at = |index: usize, mutate: fn(&mut u8)| {
        let mut changed = state.clone();
        mutate(&mut changed[index]);
        changed
    };

    // Not the layout of this version.
    let mut no_items = state[..STATE_HEADER_LEN].to_vec();
    no_items[STATE_HEADER_LEN - 4..].copy_from_slice(&0u32.to_be_bytes());
    let malformed = [
        ("another version", at(0, |b| *b = 2)),
        ("a key length that is not the key", at(2, |b| *b ^= 1)),
        ("a key that is not a canonical key", at(3 + 8, |b| *b ^= 1)),
        (
            "a count that is not the length",
            at(STATE_HEADER_LEN - 1, |b| *b = 5),
        ),
        ("a count of zero", no_items),
        ("a state cut short", state[..state.len() - 1].to_vec()),
        ("a state with a tail", [state.clone(), vec![0]].concat()),
        ("an empty state", Vec::new()),
        ("only a header", state[..STATE_HEADER_LEN - 1].to_vec()),
    ];
    for (name, state) in malformed {
        assert_eq!(
            pay_finalize_batch(state, response.clone()).expect_err(name),
            PayError::BadState,
            "{name}"
        );
    }

    // A well-formed state of another key or another challenge: the signatures do not verify.
    let other_key = at(3 + 200, |b| *b ^= 1);
    let other_challenge = at(3 + 342, |b| *b ^= 1);
    for (name, state) in [
        ("another key", other_key),
        ("another challenge", other_challenge),
    ] {
        assert_eq!(
            pay_finalize_batch(state, response.clone()).expect_err(name),
            PayError::BadResponse,
            "{name}"
        );
    }
}

#[test]
fn the_blinding_state_carries_the_verified_key() {
    let blinded = blind(2).expect("blinds");
    let state = &blinded.state;

    assert_eq!(state.len(), STATE_HEADER_LEN + 2 * STATE_ITEM_LEN);
    assert_eq!(state[0], 1);
    assert_eq!(state[1..3], 342u16.to_be_bytes());
    assert_eq!(state[3..345], entry().spki[..]);
    assert_eq!(
        state[345..377],
        Sha256::digest(
            [
                &[0u8, 2, 0, 31][..],
                vectors()["issuer_name"].as_str().expect("name").as_bytes(),
                &[0, 0, 0]
            ]
            .concat()
        )[..]
    );
    assert_eq!(state[377..381], 2u32.to_be_bytes());
}

#[test]
fn the_document_is_checked_again_when_blinding_and_a_key_is_never_taken_from_the_caller() {
    let version = vectors()["keys_document"]["version"]
        .as_u64()
        .expect("version");
    let key = directory_key();
    let call = |json: String, key: Vec<u8>, min: u64, now: i64, epoch: &str| {
        pay_blind_batch(json, key, min, now, epoch.to_string(), 1).err()
    };

    assert_eq!(
        call(keys_json(), key.clone(), version, NOW, "2027-01"),
        None
    );
    // The wrong epoch: next month's key is not in this document, and neither is anything else.
    for wrong in ["2027-02", "2026-12", "soon", ""] {
        assert_eq!(
            call(keys_json(), key.clone(), NO_MIN, NOW, wrong),
            Some(PayError::UnknownEpoch),
            "epoch {wrong:?}"
        );
    }
    // Expired, replayed after a newer document, or not signed by the directory.
    assert_eq!(
        call(keys_json(), key.clone(), NO_MIN, EXPIRES, "2027-01"),
        Some(PayError::Expired)
    );
    assert_eq!(
        call(keys_json(), key.clone(), version + 1, NOW, "2027-01"),
        Some(PayError::Rollback)
    );
    let (ours, our_key) = signed_by_us(|_| {});
    assert_eq!(
        call(ours.clone(), key, NO_MIN, NOW, "2027-01"),
        Some(PayError::NotSigned),
        "a document the directory did not sign"
    );
    // The same document under its own signer does verify: only the trust anchor differs.
    assert_eq!(call(ours, our_key, NO_MIN, NOW, "2027-01"), None);
}

#[test]
fn bad_arguments_are_refused() {
    for n in [0, 1025, u32::MAX] {
        assert_eq!(blind(n).err(), Some(PayError::InvalidArgument), "n = {n}");
    }
    assert_eq!(
        pay_verify_keys_document("{}".into(), vec![0; 31], NO_MIN, NOW).expect_err("short key"),
        PayError::InvalidArgument
    );
    assert_eq!(
        pay_blind_batch("{}".into(), vec![0; 31], NO_MIN, NOW, epoch(), 1).err(),
        Some(PayError::InvalidArgument)
    );
}

#[test]
fn the_export_takes_its_clock_and_its_floor_from_the_app() {
    let version = vectors()["keys_document"]["version"]
        .as_u64()
        .expect("version");
    let key = directory_key();
    let verify = |min: u64, now: i64| pay_verify_keys_document(keys_json(), key.clone(), min, now);

    let keys = verify(NO_MIN, EXPIRES - 1).expect("one second before the end");
    assert_eq!(keys.version, version);
    assert_eq!(keys.batch, vectors()["keys_document"]["batch"]);
    assert_eq!(keys.keys.len(), 1);
    for now in [EXPIRES, EXPIRES + 86_400 * 400] {
        assert_eq!(verify(NO_MIN, now).expect_err("expired"), PayError::Expired);
    }
    assert!(verify(version, NOW).is_ok());
    assert_eq!(
        verify(version + 1, NOW).expect_err("rollback"),
        PayError::Rollback
    );

    // A newer version of the document is read; only an older one is refused.
    let (newer, newer_key) = signed_by_us(|d| d["version"] = json!(version + 3));
    let read = pay_verify_keys_document(newer, newer_key, version, NOW).expect("newer");
    assert_eq!(read.version, version + 3);
}

#[test]
fn errors_print_a_code_and_the_blinded_batch_prints_lengths_only() {
    for error in [
        PayError::MalformedDocument,
        PayError::NotSigned,
        PayError::Expired,
        PayError::Rollback,
        PayError::UnknownEpoch,
        PayError::InvalidArgument,
        PayError::BadState,
        PayError::BadResponse,
        PayError::Internal,
    ] {
        assert_eq!(error.to_string(), error.code());
    }

    let printed = format!("{:?}", blind(1).expect("blinds"));
    assert_eq!(
        printed,
        format!(
            "PayBlinded {{ request: 259 bytes, state: {} bytes }}",
            STATE_HEADER_LEN + STATE_ITEM_LEN
        )
    );
}
