//! The known-answer vectors of navia-ratchet (`navia-ratchet/tests/vectors/ratchet-v3.json`),
//! driven through the UniFFI-facing `RatchetEngine` of navia-core: the same calls and the same
//! byte arrays Kotlin and Swift make, so a wrapper that mangles a blob, a key or an error code
//! fails here.
//!
//! The file is the one the crate's own test replays; nothing here regenerates it. Every binary
//! value in it is standard base64 with padding.

use navia_core::ffi::ratchet::{
    ratchet_is_pre_key, ratchet_kem_hash, ratchet_message_kind, ratchet_pre_key_one_time_key,
    ratchet_pre_key_session_id, RatchetEngine, RatchetMessageKind,
};
use serde::Deserialize;

const FILE: &str = include_str!("../../navia-ratchet/tests/vectors/ratchet-v3.json");

#[derive(Deserialize)]
struct Vectors {
    version: u32,
    pickle_key: String,
    alice_account: String,
    alice_ik: String,
    alice_session: String,
    bob_account: String,
    bob_ik: String,
    bob_otk: String,
    bob_kem: String,
    bob_caps: u8,
    kh: String,
    session_id: String,
    messages: Vec<Step>,
    negative: Vec<Negative>,
}

#[derive(Deserialize)]
struct Step {
    from: String,
    kind: String,
    plaintext: String,
    ct: String,
    state: String,
    epoch: u32,
}

#[derive(Deserialize)]
struct Negative {
    name: String,
    op: String,
    state: String,
    ct: String,
    pinned_ik: Option<String>,
    pickle_key: Option<String>,
    expect: String,
}

/// Standard base64 with padding, which is all the file uses. Written out so the test needs no
/// dependency the library does not already have.
fn unb64(text: &str) -> Vec<u8> {
    fn sextet(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            other => panic!("not base64: {other}"),
        }
    }
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "base64 needs padding");
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for quad in bytes.chunks(4) {
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in &quad[..4 - pad] {
            n = (n << 6) | sextet(c);
        }
        n <<= 6 * pad as u32;
        let triple = n.to_be_bytes();
        out.extend_from_slice(&triple[1..4 - pad]);
    }
    out
}

fn vectors() -> Vectors {
    serde_json::from_str(FILE).expect("the vector file parses")
}

#[test]
fn the_decoder_reads_every_padding_length() {
    assert_eq!(unb64(""), b"");
    assert_eq!(unb64("Zg=="), b"f");
    assert_eq!(unb64("Zm8="), b"fo");
    assert_eq!(unb64("Zm9v"), b"foo");
    assert_eq!(unb64("Zm9vYg=="), b"foob");
}

#[test]
fn the_bundle_in_the_file_hashes_to_kh_and_starts_a_session_bob_accepts() {
    let v = vectors();
    let kem = unb64(&v.bob_kem);
    assert_eq!(kem.len(), 1184);
    assert_eq!(ratchet_kem_hash(kem.clone()), unb64(&v.kh));
    assert_eq!(unb64(&v.kh).len(), 32);

    let engine = RatchetEngine::new(unb64(&v.pickle_key)).unwrap();
    let alice_ik = unb64(&v.alice_ik);
    let session = engine
        .start_outbound(
            unb64(&v.alice_account),
            unb64(&v.bob_ik),
            unb64(&v.bob_otk),
            kem,
            v.bob_caps,
        )
        .expect("the file's bundle starts a session");
    let sent = engine.encrypt(session, b"fresh".to_vec()).unwrap();
    let inbound = engine
        .accept_inbound(unb64(&v.bob_account), Some(alice_ik), sent.ct)
        .expect("Bob accepts a session started from the file's bundle");
    assert_eq!(inbound.plaintext, b"fresh");
}

#[test]
fn every_message_of_the_file_decrypts_through_the_ffi_engine() {
    let v = vectors();
    assert_eq!(v.version, 3);
    let engine = RatchetEngine::new(unb64(&v.pickle_key)).expect("a 32-byte key");
    let alice_ik = unb64(&v.alice_ik);

    assert_eq!(
        engine
            .identity_key(unb64(&v.alice_account))
            .expect("alice's account opens"),
        alice_ik
    );
    assert_eq!(
        engine
            .identity_key(unb64(&v.bob_account))
            .expect("bob's account opens"),
        unb64(&v.bob_ik)
    );
    assert_eq!(
        engine.session_id(unb64(&v.alice_session)).unwrap(),
        v.session_id
    );

    assert!(!v.messages.is_empty());
    for (n, step) in v.messages.iter().enumerate() {
        let ct = unb64(&step.ct);
        let want = unb64(&step.plaintext);
        let state = unb64(&step.state);

        let pre_key = step.kind == "pre_key";
        assert_eq!(ratchet_is_pre_key(ct.clone()), pre_key, "message {n}");
        assert_eq!(
            ratchet_message_kind(ct.clone()).unwrap(),
            if pre_key {
                RatchetMessageKind::PreKey
            } else {
                RatchetMessageKind::Normal
            },
            "message {n}"
        );
        if pre_key {
            assert_eq!(
                ratchet_pre_key_session_id(ct.clone()).unwrap(),
                v.session_id,
                "message {n}"
            );
            if n == 0 {
                assert_eq!(
                    ratchet_pre_key_one_time_key(ct.clone()).unwrap(),
                    unb64(&v.bob_otk),
                    "message {n}"
                );
            }
        } else {
            assert!(
                ratchet_pre_key_one_time_key(ct.clone()).is_err(),
                "message {n}"
            );
        }

        let (session, plaintext) = if n == 0 {
            // Bob's account, the first pre-key message, with Alice's identity key pinned.
            assert_eq!(step.from, "alice");
            let inbound = engine
                .accept_inbound(state, Some(alice_ik.clone()), ct)
                .expect("the first pre-key message is accepted");
            assert_eq!(inbound.peer_ik, alice_ik);
            (inbound.session, inbound.plaintext)
        } else {
            let decrypted = engine.decrypt(state, ct).expect("the message decrypts");
            (decrypted.session, decrypted.plaintext)
        };
        assert_eq!(engine.session_id(session.clone()).unwrap(), v.session_id);
        assert_eq!(
            engine.session_pq_epoch(session).unwrap(),
            step.epoch,
            "epoch after message {n}"
        );
        assert_eq!(plaintext, want, "message {n}");
    }
}

#[test]
fn every_negative_case_gives_its_code() {
    let v = vectors();
    assert!(!v.negative.is_empty());
    for case in &v.negative {
        let key = unb64(case.pickle_key.as_ref().unwrap_or(&v.pickle_key));
        let engine = RatchetEngine::new(key).expect("a 32-byte key");
        let ct = unb64(&case.ct);
        let state = unb64(&case.state);
        let error = match case.op.as_str() {
            "accept_inbound" => engine
                .accept_inbound(state, case.pinned_ik.as_deref().map(unb64), ct)
                .map(|_| ()),
            "decrypt" => engine.decrypt(state, ct).map(|_| ()),
            other => panic!("unknown op {other}"),
        }
        .expect_err(&case.name);
        assert_eq!(error.code(), case.expect, "{}", case.name);
        // The message a Kotlin or Swift caller reads is the code.
        assert_eq!(error.to_string(), case.expect, "{}", case.name);
    }
}

#[test]
fn the_file_still_names_the_codes_the_apps_branch_on() {
    let v = vectors();
    let codes: Vec<&str> = v.negative.iter().map(|n| n.expect.as_str()).collect();
    for code in [
        "duplicate",
        "missing_one_time_key",
        "mismatched_identity_key",
        "bad_mac",
        "bad_pickle",
    ] {
        assert!(codes.contains(&code), "no negative vector for {code}");
    }
}
