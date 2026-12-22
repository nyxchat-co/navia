//! Known-answer vectors (tests/vectors/ratchet-v3.json).
//!
//! `vectors_decrypt` replays the committed file. `generate_vectors` (ignored) writes it; run it
//! once and commit the output, because every run mints new keys. The Kotlin, Swift and wasm
//! tests read the same file.
//!
//! Every binary value is standard base64 with padding. `alice_session` is the session Alice
//! started towards Bob's bundle before anything was sent; `bob_account` holds the one-time key
//! that bundle named; `bob_kem`, `bob_caps` and `kh` (SHA-256 of `bob_kem`) complete the bundle. `messages` are in delivery order. Each carries `state`, the receiver's
//! blob just before the message: Bob's account for the first message, a session blob for the
//! rest, and `epoch`, the receiver's `pq_epoch` after it. A receiver's state also moves when it
//! sends, and a send is not reproducible (it draws a new ratchet key), so the file stores the
//! states instead of replaying the sends.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use navia_ratchet::{
    is_pre_key, message_kind, AccountBlob, MessageKind, RatchetEngine, RatchetError, SessionBlob,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const FILE: &str = include_str!("vectors/ratchet-v3.json");

#[derive(Serialize, Deserialize)]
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

#[derive(Serialize, Deserialize)]
struct Step {
    /// "alice" or "bob".
    from: String,
    /// "pre_key" or "normal".
    kind: String,
    plaintext: String,
    ct: String,
    state: String,
    epoch: u32,
}

#[derive(Serialize, Deserialize)]
struct Negative {
    name: String,
    /// "accept_inbound" or "decrypt".
    op: String,
    /// The account (accept_inbound) or session (decrypt) blob.
    state: String,
    ct: String,
    pinned_ik: Option<String>,
    /// Overrides the file's pickle key.
    pickle_key: Option<String>,
    /// `RatchetError::code()`.
    expect: String,
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

fn key32(text: &str) -> [u8; 32] {
    unb64(text).try_into().unwrap()
}

fn replay(v: &Vectors) {
    assert_eq!(v.version, 3);
    assert_eq!(unb64(&v.bob_kem).len(), 1184);
    assert_eq!(b64(&Sha256::digest(unb64(&v.bob_kem))), v.kh);
    assert_eq!(v.bob_caps, 0);
    let e = RatchetEngine::new(key32(&v.pickle_key));
    let alice_ik = key32(&v.alice_ik);
    let alice_session = SessionBlob::from_bytes(unb64(&v.alice_session));
    let bob_account = AccountBlob::from_bytes(unb64(&v.bob_account));

    assert_eq!(
        e.identity_key(&AccountBlob::from_bytes(unb64(&v.alice_account)))
            .unwrap(),
        alice_ik
    );
    assert_eq!(e.identity_key(&bob_account).unwrap(), key32(&v.bob_ik));
    assert_eq!(e.session_id(&alice_session).unwrap(), v.session_id);

    let mut accepted = false;
    for (n, step) in v.messages.iter().enumerate() {
        let ct = unb64(&step.ct);
        let want = unb64(&step.plaintext);
        let state = unb64(&step.state);
        let kind = match step.kind.as_str() {
            "pre_key" => MessageKind::PreKey,
            "normal" => MessageKind::Normal,
            other => panic!("unknown kind {other}"),
        };
        assert_eq!(message_kind(&ct), Ok(kind), "message {n}");
        assert_eq!(is_pre_key(&ct), kind == MessageKind::PreKey, "message {n}");

        let (plaintext, after) = if n == 0 {
            // Bob's account, the first pre-key message.
            assert_eq!(step.from, "alice");
            let inbound = e
                .accept_inbound(&AccountBlob::from_bytes(state), Some(alice_ik), &ct)
                .unwrap();
            assert_eq!(inbound.peer_ik, alice_ik);
            assert_eq!(e.session_id(&inbound.session).unwrap(), v.session_id);
            accepted = true;
            (inbound.plaintext, inbound.session)
        } else {
            let dec = e.decrypt(&SessionBlob::from_bytes(state), &ct).unwrap();
            assert_eq!(e.session_id(&dec.session).unwrap(), v.session_id);
            (dec.plaintext, dec.session)
        };
        assert_eq!(&plaintext[..], &want[..], "message {n}");
        assert_eq!(
            e.pq_epoch(&after),
            Ok(step.epoch),
            "epoch after message {n}"
        );
    }
    assert!(accepted);

    for case in &v.negative {
        let key = case
            .pickle_key
            .as_deref()
            .map_or_else(|| key32(&v.pickle_key), key32);
        let e = RatchetEngine::new(key);
        let ct = unb64(&case.ct);
        let state = unb64(&case.state);
        let result = match case.op.as_str() {
            "accept_inbound" => e
                .accept_inbound(
                    &AccountBlob::from_bytes(state),
                    case.pinned_ik.as_deref().map(key32),
                    &ct,
                )
                .map(|_| ()),
            "decrypt" => e.decrypt(&SessionBlob::from_bytes(state), &ct).map(|_| ()),
            other => panic!("unknown op {other}"),
        };
        let error = result.expect_err(&case.name);
        assert_eq!(error.code(), case.expect, "{}", case.name);
    }
}

#[test]
fn vectors_decrypt() {
    let v: Vectors = serde_json::from_str(FILE).unwrap();
    replay(&v);
}

#[test]
fn vector_file_covers_every_message_kind_and_direction() {
    let v: Vectors = serde_json::from_str(FILE).unwrap();
    let has = |from: &str, kind: &str| v.messages.iter().any(|m| m.from == from && m.kind == kind);
    assert!(has("alice", "pre_key") && has("alice", "normal"));
    assert!(has("bob", "normal"));
    assert!(v.messages.len() >= 6);
    assert!(v.messages.last().unwrap().epoch >= 2);
    let codes: Vec<_> = v.negative.iter().map(|n| n.expect.as_str()).collect();
    for code in [
        "duplicate",
        "missing_one_time_key",
        "mismatched_identity_key",
        "bad_mac",
        "bad_pickle",
        "malformed",
    ] {
        assert!(codes.contains(&code), "no negative vector for {code}");
    }
}

/// Sends and delivers messages between Alice and Bob and records each delivery as a step.
struct Run {
    e: RatchetEngine,
    alice: SessionBlob,
    bob: SessionBlob,
    steps: Vec<Step>,
}

impl Run {
    fn send(&mut self, alice_sends: bool, plaintext: &[u8]) -> Vec<u8> {
        let sender = if alice_sends {
            &mut self.alice
        } else {
            &mut self.bob
        };
        let sent = self.e.encrypt(sender, plaintext).unwrap();
        *sender = sent.session;
        sent.ct
    }

    fn deliver(&mut self, alice_sends: bool, plaintext: &[u8], ct: &[u8]) {
        let receiver = if alice_sends {
            &mut self.bob
        } else {
            &mut self.alice
        };
        let state = receiver.as_bytes().to_vec();
        let got = self.e.decrypt(receiver, ct).unwrap();
        assert_eq!(&got.plaintext[..], plaintext);
        let epoch = self.e.pq_epoch(&got.session).unwrap();
        *receiver = got.session;
        self.record(alice_sends, plaintext, ct, &state, epoch);
    }

    fn relay(&mut self, alice_sends: bool, plaintext: &[u8]) {
        let ct = self.send(alice_sends, plaintext);
        self.deliver(alice_sends, plaintext, &ct);
    }

    fn record(&mut self, alice_sends: bool, plaintext: &[u8], ct: &[u8], state: &[u8], epoch: u32) {
        self.steps.push(Step {
            from: if alice_sends { "alice" } else { "bob" }.into(),
            kind: if is_pre_key(ct) { "pre_key" } else { "normal" }.into(),
            plaintext: b64(plaintext),
            ct: b64(ct),
            state: b64(state),
            epoch,
        });
    }
}

/// `blob` with its post-quantum section (tag 0x03) removed: a session of the previous version.
fn without_pq_section(key: &[u8; 32], blob: &[u8]) -> Vec<u8> {
    let mut sealing_key = [0u8; 32];
    Hkdf::<Sha256>::new(None, key)
        .expand(b"navia-ratchet/blob/v2", &mut sealing_key)
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&sealing_key).unwrap();
    let (header, rest) = blob.split_at(2);
    let (nonce, sealed) = rest.split_at(24);
    let xnonce = XNonce::try_from(nonce).unwrap();
    let state = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: sealed,
                aad: header,
            },
        )
        .unwrap();
    let mut kept = Vec::new();
    let mut sections = state.as_slice();
    while let Some((tag, rest)) = sections.split_first() {
        let (len, rest) = rest.split_at(4);
        let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
        let (value, rest) = rest.split_at(len);
        if *tag != 0x03 {
            kept.push(*tag);
            kept.extend_from_slice(&(len as u32).to_be_bytes());
            kept.extend_from_slice(value);
        }
        sections = rest;
    }
    let mut out = header.to_vec();
    out.extend_from_slice(nonce);
    out.extend_from_slice(
        &cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: &kept,
                    aad: header,
                },
            )
            .unwrap(),
    );
    out
}

#[test]
#[ignore = "writes tests/vectors/ratchet-v3.json; run once and commit the result"]
fn generate_vectors() {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let e = RatchetEngine::new(key);

    let alice_account = e.new_account().unwrap();
    let alice_ik = e.identity_key(&alice_account).unwrap();
    let bundle = e.bundle(&e.new_account().unwrap()).unwrap();
    let alice_session0 = e
        .start_outbound(
            &alice_account,
            &navia_ratchet::PeerBundle {
                ik: bundle.ik,
                otk: bundle.otk,
                kem: &bundle.kem,
                caps: bundle.caps,
            },
        )
        .unwrap();
    let session_id = e.session_id(&alice_session0).unwrap();

    // Alice sends twice before hearing back, so both are pre-key messages, and neither carries
    // a chunk.
    let p0: &[u8] = b"first message from alice";
    let p1 = "second, still a pre-key message \u{1F510}".as_bytes();
    let m0 = e.encrypt(&alice_session0, p0).unwrap();
    let m1 = e.encrypt(&m0.session, p1).unwrap();
    let bob_in = e
        .accept_inbound(&bundle.account, Some(alice_ik), &m0.ct)
        .unwrap();
    let bob_account_after = bob_in.account;
    let bob_after_m1 = e.decrypt(&bob_in.session, &m1.ct).unwrap().session;
    let mut run = Run {
        e,
        alice: m1.session,
        bob: bob_after_m1,
        steps: Vec::new(),
    };
    let epoch0 = run.e.pq_epoch(&bob_in.session).unwrap();
    run.record(true, p0, &m0.ct, bundle.account.as_bytes(), epoch0);
    let epoch1 = run.e.pq_epoch(&run.bob).unwrap();
    run.record(true, p1, &m1.ct, bob_in.session.as_bytes(), epoch1);

    // Epoch 1: Bob's key, Alice's ciphertext, Bob's first message under the new keys.
    run.relay(false, b"reply one, with the whole key");
    let ciphertext_flight = run.send(true, b"alice answers with the ciphertext");
    run.deliver(
        true,
        b"alice answers with the ciphertext",
        &ciphertext_flight,
    );
    run.relay(false, b"first message under epoch one");
    // Epoch 2, roles swapped: Alice's key, Bob's ciphertext, Alice's first message under it.
    run.relay(true, b"alice sends a key");
    run.relay(false, b"bob sends the ciphertext");
    let under_epoch_two = run.send(true, b"first message under epoch two");
    let bob_before_under_two = run.bob.clone();
    run.deliver(true, b"first message under epoch two", &under_epoch_two);
    // A plaintext past FILL: the frame carries one chunk.
    let long = vec![b'x'; 1600];
    run.relay(false, &long);
    // Epoch 3, with two frames delivered out of order across the change.
    let held = run.send(true, b"sent early, delivered late");
    run.relay(false, b"bob sends the third key");
    run.relay(true, b"alice sends the third ciphertext");
    let first_under_three = run.send(false, b"first message under epoch three");
    run.deliver(
        false,
        b"first message under epoch three",
        &first_under_three,
    );
    run.deliver(true, b"sent early, delivered late", &held);

    let Run {
        e,
        bob: bob_final,
        steps: messages,
        ..
    } = run;
    assert!(messages.last().unwrap().epoch >= 2);

    let other_ik = e.identity_key(&e.new_account().unwrap()).unwrap();
    let flip = |ct: &[u8], at: usize| {
        let mut out = ct.to_vec();
        out[at] ^= 1;
        out
    };
    let with_version = |ct: &[u8], version: u8| {
        let mut out = ct.to_vec();
        out[0] = version;
        out
    };
    let kem_offset = 3 + 7;
    let tag_at = under_epoch_two.len() - 32;
    let negative = vec![
        Negative {
            name: "flipped_kem_ciphertext_bit".into(),
            op: "accept_inbound".into(),
            state: b64(bundle.account.as_bytes()),
            ct: b64(&flip(&m0.ct, kem_offset)),
            pinned_ik: Some(b64(&alice_ik)),
            pickle_key: None,
            expect: RatchetError::BadMac.code().into(),
        },
        Negative {
            name: "flipped_caps_a".into(),
            op: "accept_inbound".into(),
            state: b64(bundle.account.as_bytes()),
            ct: b64(&flip(&m0.ct, 2)),
            pinned_ik: Some(b64(&alice_ik)),
            pickle_key: None,
            expect: RatchetError::BadMac.code().into(),
        },
        Negative {
            name: "envelope_version_1".into(),
            op: "accept_inbound".into(),
            state: b64(bundle.account.as_bytes()),
            ct: b64(&with_version(&m0.ct, 1)),
            pinned_ik: Some(b64(&alice_ik)),
            pickle_key: None,
            expect: RatchetError::Malformed.code().into(),
        },
        Negative {
            name: "replayed_pre_key_after_accept".into(),
            op: "accept_inbound".into(),
            state: b64(bob_account_after.as_bytes()),
            ct: b64(&m0.ct),
            pinned_ik: Some(b64(&alice_ik)),
            pickle_key: None,
            expect: RatchetError::MissingOneTimeKey.code().into(),
        },
        Negative {
            name: "wrong_pinned_identity_key".into(),
            op: "accept_inbound".into(),
            state: b64(bundle.account.as_bytes()),
            ct: b64(&m0.ct),
            pinned_ik: Some(b64(&other_ik)),
            pickle_key: None,
            expect: RatchetError::MismatchedIdentityKey.code().into(),
        },
        Negative {
            name: "duplicate_normal_message".into(),
            op: "decrypt".into(),
            state: b64(bob_final.as_bytes()),
            ct: b64(&under_epoch_two),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::Duplicate.code().into(),
        },
        Negative {
            name: "flipped_mac_byte".into(),
            op: "decrypt".into(),
            state: b64(bob_before_under_two.as_bytes()),
            ct: b64(&flip(&under_epoch_two, tag_at - 1)),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::BadMac.code().into(),
        },
        Negative {
            name: "wrong_pickle_key".into(),
            op: "decrypt".into(),
            state: b64(bob_final.as_bytes()),
            ct: b64(&under_epoch_two),
            pinned_ik: None,
            pickle_key: Some(b64(&[0xEE; 32])),
            expect: RatchetError::BadPickle.code().into(),
        },
        Negative {
            name: "flipped_tag_byte".into(),
            op: "decrypt".into(),
            state: b64(bob_before_under_two.as_bytes()),
            ct: b64(&flip(&under_epoch_two, under_epoch_two.len() - 1)),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::BadMac.code().into(),
        },
        Negative {
            name: "envelope_version_2".into(),
            op: "decrypt".into(),
            state: b64(bob_before_under_two.as_bytes()),
            ct: b64(&with_version(&under_epoch_two, 2)),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::Malformed.code().into(),
        },
        Negative {
            name: "tag_cut_off".into(),
            op: "decrypt".into(),
            state: b64(bob_before_under_two.as_bytes()),
            ct: b64(&under_epoch_two[..tag_at]),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::Malformed.code().into(),
        },
        Negative {
            name: "replay_after_the_epoch_moved".into(),
            op: "decrypt".into(),
            state: b64(bob_final.as_bytes()),
            ct: b64(&ciphertext_flight),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::Duplicate.code().into(),
        },
        Negative {
            name: "session_blob_without_pq_state".into(),
            op: "decrypt".into(),
            state: b64(&without_pq_section(&key, bob_before_under_two.as_bytes())),
            ct: b64(&under_epoch_two),
            pinned_ik: None,
            pickle_key: None,
            expect: RatchetError::BadPickle.code().into(),
        },
    ];

    let v = Vectors {
        version: 3,
        pickle_key: b64(&key),
        alice_account: b64(alice_account.as_bytes()),
        alice_ik: b64(&alice_ik),
        alice_session: b64(alice_session0.as_bytes()),
        bob_account: b64(bundle.account.as_bytes()),
        bob_ik: b64(&bundle.ik),
        bob_otk: b64(&bundle.otk),
        bob_kem: b64(&bundle.kem),
        bob_caps: bundle.caps,
        kh: b64(&Sha256::digest(&bundle.kem)),
        session_id,
        messages,
        negative,
    };
    replay(&v);

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/ratchet-v3.json");
    let mut text = serde_json::to_string_pretty(&v).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}
