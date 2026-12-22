//! Behaviour of the blob API: round trips, the error taxonomy, pickles, envelopes.

mod common;

use common::{engine, established, pair, peer};
use navia_ratchet::{
    is_pre_key, message_kind, pre_key_one_time_key, pre_key_session_id, AccountBlob, MessageKind,
    PeerBundle, RatchetEngine, RatchetError, SessionBlob, KEM_KEY_LEN,
};
use vodozemac::olm::{Account, PreKeyMessage, SessionConfig};

#[test]
fn handshake_and_conversation() {
    let e = engine();
    let p = pair(&e);

    let first = e.encrypt(&p.alice_session, b"first").unwrap();
    assert!(is_pre_key(&first.ct));
    assert_eq!(message_kind(&first.ct), Ok(MessageKind::PreKey));
    let second = e.encrypt(&first.session, b"second").unwrap();
    assert!(
        is_pre_key(&second.ct),
        "still a pre-key message before any reply"
    );

    let inbound = e.accept_inbound(&p.bob_account, None, &first.ct).unwrap();
    assert_eq!(&inbound.plaintext[..], b"first");
    assert_eq!(inbound.peer_ik, p.alice_ik);
    assert_eq!(
        e.session_id(&inbound.session).unwrap(),
        e.session_id(&p.alice_session).unwrap()
    );
    assert_eq!(
        pre_key_session_id(&first.ct).unwrap(),
        e.session_id(&inbound.session).unwrap()
    );

    assert_eq!(pre_key_one_time_key(&first.ct).unwrap(), p.bob_otk);
    assert_eq!(
        pre_key_one_time_key(&first.ct[..first.ct.len().min(40)]),
        Err(RatchetError::Malformed)
    );

    // the second pre-key message goes through the session, the account is not needed again
    let dec = e.decrypt(&inbound.session, &second.ct).unwrap();
    assert_eq!(&dec.plaintext[..], b"second");

    let reply = e.encrypt(&dec.session, b"reply").unwrap();
    assert!(!is_pre_key(&reply.ct));
    assert_eq!(message_kind(&reply.ct), Ok(MessageKind::Normal));
    let got = e.decrypt(&second.session, &reply.ct).unwrap();
    assert_eq!(&got.plaintext[..], b"reply");

    // after the reply Alice sends normal messages
    let third = e.encrypt(&got.session, b"third").unwrap();
    assert!(!is_pre_key(&third.ct));
    assert_eq!(
        &e.decrypt(&reply.session, &third.ct).unwrap().plaintext[..],
        b"third"
    );
}

#[test]
fn empty_and_large_plaintexts_round_trip() {
    let e = engine();
    let (mut alice, mut bob) = established(&e);
    for len in [0usize, 1, 236, 237, 65_516, 65_517, 200_000] {
        let data = vec![0xA5u8; len];
        let sent = e.encrypt(&alice, &data).unwrap();
        let got = e.decrypt(&bob, &sent.ct).unwrap();
        assert_eq!(&got.plaintext[..], &data[..], "len {len}");
        alice = sent.session;
        bob = got.session;
    }
}

#[test]
fn ciphertext_length_follows_the_plaintext_in_cipher_blocks() {
    let e = engine();
    // A pre-key frame carries no chunk, so its inner header is the same size for every length.
    let p = pair(&e);
    let ct_len = |len: usize| {
        e.encrypt(&p.alice_session, &vec![b'a'; len])
            .unwrap()
            .ct
            .len()
    };
    // The Olm cipher is CBC with PKCS#7: the inner plaintext (24-byte nonce, 9-byte header, data
    // and the 16-byte AEAD tag) fills `(len + 49) / 16 + 1` blocks, and nothing else rounds the
    // length. The message is protobuf, so the ciphertext field's own length is a varint: one
    // byte below 128, two from there.
    let cipher_bytes = |len: usize| 16 * ((len + 49) / 16 + 1);
    let varint = |n: usize| match n {
        0..=127 => 1,
        128..=16_383 => 2,
        _ => 3,
    };
    let wire = |len: usize| cipher_bytes(len) + varint(cipher_bytes(len));
    for len in 0..=300usize {
        assert_eq!(ct_len(len) - ct_len(0), wire(len) - wire(0), "len {len}");
    }
    assert_eq!(ct_len(1), ct_len(14), "same block count");
    assert_eq!(ct_len(15) - ct_len(14), 16, "the 15th byte opens a block");
}

#[test]
fn bundle_issues_a_fresh_published_key_each_time() {
    let e = engine();
    let account = e.new_account().unwrap();
    let one = e.bundle(&account).unwrap();
    let two = e.bundle(&one.account).unwrap();
    assert_eq!(one.ik, two.ik);
    assert_eq!(one.ik, e.identity_key(&account).unwrap());
    assert_ne!(one.otk, two.otk);
}

#[test]
fn wrong_pinned_identity_key_is_refused() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"x").unwrap();
    let other = e.identity_key(&e.new_account().unwrap()).unwrap();
    assert_eq!(
        e.accept_inbound(&p.bob_account, Some(other), &first.ct)
            .unwrap_err(),
        RatchetError::MismatchedIdentityKey
    );
    // the account the caller holds still works with the right key
    assert!(e
        .accept_inbound(&p.bob_account, Some(p.alice_ik), &first.ct)
        .is_ok());
}

#[test]
fn replayed_pre_key_message_is_an_error_not_a_panic() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"x").unwrap();
    let inbound = e
        .accept_inbound(&p.bob_account, Some(p.alice_ik), &first.ct)
        .unwrap();
    assert_eq!(
        e.accept_inbound(&inbound.account, Some(p.alice_ik), &first.ct)
            .unwrap_err(),
        RatchetError::MissingOneTimeKey
    );
    // and the same message on the session is a duplicate
    assert_eq!(
        e.decrypt(&inbound.session, &first.ct).unwrap_err(),
        RatchetError::Duplicate
    );
}

#[test]
fn unused_one_time_key_stays_usable_until_a_message_consumes_it() {
    let e = engine();
    let p = pair(&e);
    let a = e.encrypt(&p.alice_session, b"a").unwrap();
    // the key is only removed in the returned account; the caller's old blob still has it
    assert!(e.accept_inbound(&p.bob_account, None, &a.ct).is_ok());
    assert!(e.accept_inbound(&p.bob_account, None, &a.ct).is_ok());
}

#[test]
fn unknown_one_time_key_is_refused() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"x").unwrap();
    // a different account of Bob's that never issued this key
    let stranger = e.new_account().unwrap();
    assert_eq!(
        e.accept_inbound(&stranger, None, &first.ct).unwrap_err(),
        RatchetError::MissingOneTimeKey
    );
}

#[test]
fn non_contributory_peer_keys_are_rejected() {
    let e = engine();
    let p = pair(&e);
    let zero = [0u8; 32];
    let bundle = |ik, otk| PeerBundle {
        ik,
        otk,
        kem: &p.bob_kem,
        caps: 0,
    };
    assert_eq!(
        e.start_outbound(&p.alice_account, &bundle(zero, p.bob_otk))
            .unwrap_err(),
        RatchetError::NonContributoryKey
    );
    assert_eq!(
        e.start_outbound(&p.alice_account, &bundle(p.bob_ik, zero))
            .unwrap_err(),
        RatchetError::NonContributoryKey
    );
}

#[test]
fn non_contributory_base_key_in_a_pre_key_message_is_rejected() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"x").unwrap();
    let pre_key = PreKeyMessage::from_bytes(&first.ct[1091..first.ct.len() - 32]).unwrap();
    let base_key = pre_key.base_key().to_bytes();

    let at = first
        .ct
        .windows(32)
        .position(|w| w == base_key)
        .expect("the base key is in the message");
    let mut forged = first.ct.clone();
    forged[at..at + 32].fill(0);
    assert_eq!(
        e.accept_inbound(&p.bob_account, None, &forged).unwrap_err(),
        RatchetError::NonContributoryKey
    );
}

#[test]
fn gap_of_2001_is_refused_and_2000_is_not() {
    let e = engine();
    let p = pair(&e);
    let mut session = p.alice_session.clone();
    let mut cts = Vec::new();
    for i in 0..=2002u32 {
        let sent = e.encrypt(&session, &i.to_be_bytes()).unwrap();
        session = sent.session;
        cts.push(sent.ct);
    }
    // Bob has seen nothing, so message n is n messages ahead of the chain start.
    assert_eq!(
        e.accept_inbound(&p.bob_account, None, &cts[2001])
            .unwrap_err(),
        RatchetError::Gap
    );
    let ok = e.accept_inbound(&p.bob_account, None, &cts[2000]).unwrap();
    assert_eq!(&ok.plaintext[..], &2000u32.to_be_bytes());

    // After message 0 the chain expects index 1, so 2001 is 2000 ahead and 2002 is 2001 ahead.
    let bob = e.accept_inbound(&p.bob_account, None, &cts[0]).unwrap();
    assert_eq!(
        e.decrypt(&bob.session, &cts[2002]).unwrap_err(),
        RatchetError::Gap
    );
    let far = e.decrypt(&bob.session, &cts[2001]).unwrap();
    assert_eq!(&far.plaintext[..], &2001u32.to_be_bytes());
}

/// `Gap` (like `Duplicate`) is decided before the MAC is checked, so a frame that belongs to
/// another session also gets `Gap` when its chain index is far enough: the verdict only means
/// something for the session the frame was made for. A caller that holds several sessions per
/// peer must try the others on `Gap` as it does on `BadMac`.
#[test]
fn gap_is_decided_before_the_mac_so_another_sessions_frame_gets_gap() {
    let e = engine();
    let (first_alice, _) = established(&e);
    let (second_alice, mut second_bob) = established(&e);

    // The established reply used index 0 of Bob's chain, so the 2001st frame after it (loop
    // value 2000) has index 2001. The first pair's Alice has only seen the other pair's keys, not this chain,
    // so the frame starts a fresh chain at index 0 and is 2001 ahead of it, while Alice's own
    // session is only 2000 ahead (it expects index 1).
    let mut frame = None;
    for i in 0..=2000u32 {
        let sent = e.encrypt(&second_bob, &i.to_be_bytes()).unwrap();
        second_bob = sent.session;
        frame = Some(sent.ct);
    }
    let frame = frame.unwrap();

    assert_eq!(
        e.decrypt(&first_alice, &frame).unwrap_err(),
        RatchetError::Gap
    );
    // The session the frame belongs to decrypts it (2000 ahead of its chain is still in range),
    // so the verdict on the wrong session was not a statement about the frame or the pair.
    let ok = e.decrypt(&second_alice, &frame).unwrap();
    assert_eq!(&ok.plaintext[..], &2000u32.to_be_bytes());
}

#[test]
fn key_older_than_forty_skipped_keys_is_a_duplicate() {
    let e = engine();
    let p = pair(&e);
    let mut session = p.alice_session.clone();
    let mut cts = Vec::new();
    for i in 0..43u32 {
        let sent = e.encrypt(&session, &i.to_be_bytes()).unwrap();
        session = sent.session;
        cts.push(sent.ct);
    }
    let bob = e.accept_inbound(&p.bob_account, None, &cts[0]).unwrap();
    // 1..=41 are skipped; the store keeps the last 40 (2..=41)
    let bob = e.decrypt(&bob.session, &cts[42]).unwrap();
    assert_eq!(
        e.decrypt(&bob.session, &cts[1]).unwrap_err(),
        RatchetError::Duplicate
    );
    let got = e.decrypt(&bob.session, &cts[2]).unwrap();
    assert_eq!(&got.plaintext[..], &2u32.to_be_bytes());
    // used keys are gone
    assert_eq!(
        e.decrypt(&got.session, &cts[2]).unwrap_err(),
        RatchetError::Duplicate
    );
}

#[test]
fn tampered_ciphertext_fails_the_mac() {
    let e = engine();
    let (alice, bob) = established(&e);
    let sent = e.encrypt(&alice, b"secret").unwrap();
    for at in [sent.ct.len() / 2, sent.ct.len() - 1] {
        let mut bad = sent.ct.clone();
        bad[at] ^= 1;
        assert_eq!(
            e.decrypt(&bob, &bad).unwrap_err(),
            RatchetError::BadMac,
            "byte {at}"
        );
    }
    // the untouched one still decrypts: the failed attempts changed nothing
    assert_eq!(&e.decrypt(&bob, &sent.ct).unwrap().plaintext[..], b"secret");
}

#[test]
fn a_session_of_another_pair_fails_the_mac() {
    let e = engine();
    let (alice, _) = established(&e);
    let (_, other_bob) = established(&e);
    let sent = e.encrypt(&alice, b"x").unwrap();
    assert!(e.decrypt(&other_bob, &sent.ct).is_err());
}

#[test]
fn envelope_errors_are_malformed() {
    let e = engine();
    let p = pair(&e);
    let (_, bob) = established(&e);
    let good = e.encrypt(&p.alice_session, b"x").unwrap().ct;

    let mut wrong_version = good.clone();
    wrong_version[0] = 2;
    let mut wrong_type = good.clone();
    wrong_type[1] = 2;
    let mut swapped_type = good.clone();
    swapped_type[1] = 1; // pre-key bytes labelled as a normal message
    for ct in [
        &[][..],
        &[1][..],
        &[1, 0][..],
        &wrong_version,
        &wrong_type,
        &swapped_type,
    ] {
        assert_eq!(
            e.decrypt(&bob, ct).unwrap_err(),
            RatchetError::Malformed,
            "{ct:?}"
        );
        assert_eq!(
            e.accept_inbound(&p.bob_account, None, ct).unwrap_err(),
            RatchetError::Malformed,
            "{ct:?}"
        );
        assert!(!is_pre_key(&wrong_version));
    }
    assert_eq!(message_kind(&wrong_version), Err(RatchetError::Malformed));
    assert_eq!(
        pre_key_session_id(&wrong_type),
        Err(RatchetError::Malformed)
    );
}

#[test]
fn a_normal_message_cannot_open_a_session() {
    let e = engine();
    let (alice, _) = established(&e);
    let normal = e.encrypt(&alice, b"x").unwrap().ct;
    assert_eq!(
        e.accept_inbound(&e.new_account().unwrap(), None, &normal)
            .unwrap_err(),
        RatchetError::Malformed
    );
    assert_eq!(pre_key_session_id(&normal), Err(RatchetError::Malformed));
    assert_eq!(pre_key_one_time_key(&normal), Err(RatchetError::Malformed));
}

#[test]
fn pickle_errors() {
    let e = engine();
    let p = pair(&e);
    let (alice, _) = established(&e);
    let wrong = RatchetEngine::new([8u8; 32]);

    assert_eq!(
        wrong.identity_key(&p.alice_account).unwrap_err(),
        RatchetError::BadPickle
    );
    assert_eq!(
        wrong.bundle(&p.alice_account).unwrap_err(),
        RatchetError::BadPickle
    );
    assert_eq!(
        wrong
            .start_outbound(
                &p.alice_account,
                &PeerBundle {
                    ik: p.bob_ik,
                    otk: p.bob_otk,
                    kem: &p.bob_kem,
                    caps: 0
                }
            )
            .unwrap_err(),
        RatchetError::BadPickle
    );
    assert_eq!(
        wrong.encrypt(&alice, b"x").unwrap_err(),
        RatchetError::BadPickle
    );
    assert_eq!(
        wrong.session_id(&alice).unwrap_err(),
        RatchetError::BadPickle
    );

    let ct = e.encrypt(&alice, b"x").unwrap().ct;
    assert_eq!(
        wrong.decrypt(&alice, &ct).unwrap_err(),
        RatchetError::BadPickle
    );
    let first = e.encrypt(&p.alice_session, b"x").unwrap().ct;
    assert_eq!(
        wrong
            .accept_inbound(&p.bob_account, None, &first)
            .unwrap_err(),
        RatchetError::BadPickle
    );

    // garbage, empty, non-UTF-8 and truncated blobs
    let bytes = alice.as_bytes();
    let garbage = [
        Vec::new(),
        b"not a pickle".to_vec(),
        vec![0xFF, 0xFE, 0x00],
        bytes[..bytes.len() / 2].to_vec(),
    ];
    for blob in garbage {
        assert_eq!(
            e.encrypt(&SessionBlob::from_bytes(blob.clone()), b"x")
                .unwrap_err(),
            RatchetError::BadPickle
        );
        assert_eq!(
            e.bundle(&AccountBlob::from_bytes(blob)).unwrap_err(),
            RatchetError::BadPickle
        );
    }

    // an account is not a session and the other way round
    assert_eq!(
        e.encrypt(
            &SessionBlob::from_bytes(p.alice_account.as_bytes().to_vec()),
            b"x"
        )
        .unwrap_err(),
        RatchetError::BadPickle
    );
    assert_eq!(
        e.bundle(&AccountBlob::from_bytes(alice.as_bytes().to_vec()))
            .unwrap_err(),
        RatchetError::BadPickle
    );
}

#[test]
fn debug_output_holds_no_secrets() {
    let e = RatchetEngine::new([0x5Au8; 32]);
    let p = pair(&e);
    let sent = e.encrypt(&p.alice_session, b"top secret words").unwrap();
    let inbound = e.accept_inbound(&p.bob_account, None, &sent.ct).unwrap();
    let dec = e.decrypt(
        &inbound.session,
        &e.encrypt(&p.alice_session, b"more secret").unwrap().ct,
    );
    let text = format!(
        "{e:?} {:?} {inbound:?} {dec:?} {:?}",
        p.alice_session,
        e.bundle(&p.alice_account).unwrap()
    );
    assert!(!text.contains("secret"), "{text}");
    assert!(!text.contains("90, 90, 90, 90"), "{text}");
    assert!(!text.contains("5a5a"), "{text}");
    assert!(text.contains("RatchetEngine"));
}

#[test]
fn error_codes_are_unique_and_listed() {
    let mut codes: Vec<_> = RatchetError::ALL.iter().map(|e| e.code()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), RatchetError::ALL.len());
    assert_eq!(codes.len(), 9);
}

#[test]
fn bundle_stores_a_record_and_accept_removes_it() {
    let e = engine();
    let p = pair(&e);
    // identity key, count, then 97 bytes per record, under a 2-byte header, nonce and tag
    let record = 32 + 64 + 1;
    let empty = e.new_account().unwrap().as_bytes().len();
    assert_eq!(p.bob_account.as_bytes().len(), empty + record);

    let first = e.encrypt(&p.alice_session, b"x").unwrap();
    let inbound = e.accept_inbound(&p.bob_account, None, &first.ct).unwrap();
    assert_eq!(inbound.account.as_bytes().len(), empty);

    // a second bundle adds one record, not a batch
    let again = e.bundle(&p.bob_account).unwrap();
    assert_eq!(again.account.as_bytes().len(), empty + 2 * record);
    assert_eq!(again.kem.len(), 1184);
    assert_eq!(again.caps, 0);
}

/// Start of the vodozemac pre-key message inside a type-0 envelope.
const PRE_KEY_AT: usize = 1091;
const KEM_CT_AT: usize = 3;
/// Length of the tag at the end of an envelope.
const TAG: usize = 32;

fn flip_at(ct: &[u8], at: usize) -> Vec<u8> {
    let mut out = ct.to_vec();
    out[at] ^= 1;
    out
}

#[test]
fn libcrux_and_rustcrypto_ml_kem_agree() {
    use kem::Decapsulate;
    use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};

    let seed: [u8; 64] = std::array::from_fn(|i| (i * 7 + 3) as u8);
    let randomness: [u8; 32] = std::array::from_fn(|i| (i * 11 + 5) as u8);

    let ours = libcrux_ml_kem::mlkem768::generate_key_pair(seed);
    let (our_ct, our_ss) = libcrux_ml_kem::mlkem768::encapsulate(ours.public_key(), randomness);

    let d: [u8; 32] = seed[..32].try_into().unwrap();
    let z: [u8; 32] = seed[32..].try_into().unwrap();
    let (dk, ek) = MlKem768::generate_deterministic(&d.into(), &z.into());
    let (their_ct, their_ss) = ek.encapsulate_deterministic(&randomness.into()).unwrap();

    assert_eq!(ours.pk().len(), 1184);
    assert_eq!(our_ct.as_slice().len(), 1088);
    assert_eq!(our_ss.len(), 32);
    assert_eq!(&ours.pk()[..], &ek.as_bytes()[..], "encapsulation key");
    assert_eq!(&our_ct.as_slice()[..], &their_ct[..], "ciphertext");
    assert_eq!(&our_ss[..], &their_ss[..], "shared secret");
    // and each decapsulates the other's ciphertext to the same secret
    let back = libcrux_ml_kem::mlkem768::decapsulate(ours.private_key(), &our_ct);
    assert_eq!(&back[..], &dk.decapsulate(&their_ct).unwrap()[..]);
}

#[test]
fn downgrade_and_tamper_table() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"payload").unwrap();
    let ct = first.ct.clone();
    assert_eq!((ct[0], ct[1]), (3, 0));

    let flip = |at: usize| {
        let mut bad = ct.clone();
        bad[at] ^= 1;
        bad
    };
    let mut cases: Vec<(String, Vec<u8>, RatchetError)> = Vec::new();

    let mut v1 = ct.clone();
    v1[0] = 1;
    cases.push(("version 1 pre-key".into(), v1, RatchetError::Malformed));
    let mut v2 = ct.clone();
    v2[0] = 2;
    cases.push(("version 2 pre-key".into(), v2, RatchetError::Malformed));
    let mut v4 = ct.clone();
    v4[0] = 4;
    cases.push(("version 4 pre-key".into(), v4, RatchetError::Malformed));

    let mut no_kem = vec![3, 0, ct[2]];
    no_kem.extend_from_slice(&ct[PRE_KEY_AT..]);
    cases.push(("no ciphertext".into(), no_kem, RatchetError::Malformed));
    let mut short = ct.clone();
    short.remove(KEM_CT_AT);
    cases.push((
        "truncated ciphertext".into(),
        short,
        RatchetError::Malformed,
    ));

    for at in [KEM_CT_AT, KEM_CT_AT + 500, PRE_KEY_AT - 1] {
        cases.push((
            format!("ciphertext bit at {at}"),
            flip(at),
            RatchetError::BadMac,
        ));
    }
    cases.push(("caps_A flipped".into(), flip(2), RatchetError::BadMac));
    cases.push((
        "olm mac flipped".into(),
        flip(ct.len() - TAG - 1),
        RatchetError::BadMac,
    ));
    cases.push((
        "tag flipped".into(),
        flip(ct.len() - 1),
        RatchetError::BadMac,
    ));
    cases.push((
        "tag cut off".into(),
        ct[..ct.len() - TAG].to_vec(),
        RatchetError::Malformed,
    ));

    for (name, bad, want) in &cases {
        for pinned in [None, Some(p.alice_ik)] {
            assert_eq!(
                e.accept_inbound(&p.bob_account, pinned, bad).unwrap_err(),
                *want,
                "{name}"
            );
        }
        // the failed attempt changed nothing: the honest message still opens the session
        let ok = e
            .accept_inbound(&p.bob_account, Some(p.alice_ik), &ct)
            .unwrap_or_else(|err| panic!("{name}: honest attempt failed with {err:?}"));
        assert_eq!(&ok.plaintext[..], b"payload", "{name}");
    }

    let (alice, bob) = common::established(&e);
    let normal = e.encrypt(&alice, b"x").unwrap().ct;
    for version in [1, 2, 4] {
        let mut old = normal.clone();
        old[0] = version;
        assert_eq!(e.decrypt(&bob, &old).unwrap_err(), RatchetError::Malformed);
    }
    for (name, bad, want) in [
        (
            "olm mac flipped",
            flip_at(&normal, normal.len() - TAG - 1),
            RatchetError::BadMac,
        ),
        (
            "tag flipped",
            flip_at(&normal, normal.len() - 1),
            RatchetError::BadMac,
        ),
        ("type flipped", flip_at(&normal, 1), RatchetError::Malformed),
        (
            "tag cut off",
            normal[..normal.len() - TAG].to_vec(),
            RatchetError::Malformed,
        ),
    ] {
        assert_eq!(e.decrypt(&bob, &bad).unwrap_err(), want, "{name}");
    }
    assert_eq!(e.decrypt(&bob, &normal).unwrap().plaintext[..], b"x"[..]);
}

#[test]
fn a_second_pre_key_message_with_a_changed_header_field_fails_the_tag() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"one").unwrap();
    let second = e.encrypt(&first.session, b"two").unwrap();
    let inbound = e.accept_inbound(&p.bob_account, None, &first.ct).unwrap();
    let before = inbound.session.clone();
    // caps_A and the KEM ciphertext are ignored once the session exists; only the tag sees them
    for at in [2, KEM_CT_AT + 500] {
        assert_eq!(
            e.decrypt(&inbound.session, &flip_at(&second.ct, at))
                .unwrap_err(),
            RatchetError::BadMac,
            "byte {at}"
        );
        assert_eq!(inbound.session, before);
    }
    assert_eq!(
        &e.decrypt(&inbound.session, &second.ct).unwrap().plaintext[..],
        b"two"
    );
}

#[test]
fn bundle_tampering_on_the_initiator_side() {
    let e = engine();
    let alice = e.new_account().unwrap();
    let bob = e.bundle(&e.new_account().unwrap()).unwrap();
    let other = e.bundle(&e.new_account().unwrap()).unwrap();

    let attempt = |peer: &PeerBundle<'_>| {
        let session = e.start_outbound(&alice, peer)?;
        let sent = e.encrypt(&session, b"x")?;
        e.accept_inbound(&bob.account, None, &sent.ct).map(|_| ())
    };

    // the honest bundle works
    attempt(&peer(&bob)).unwrap();
    // caps_B changed between the bundle and the initiator
    let mut changed = peer(&bob);
    changed.caps = 1;
    assert_eq!(attempt(&changed).unwrap_err(), RatchetError::BadMac);
    // another party's KEM key with the right ik and otk
    let mut swapped = peer(&bob);
    swapped.kem = &other.kem;
    assert_eq!(attempt(&swapped).unwrap_err(), RatchetError::BadMac);

    // an encapsulation key that fails the FIPS 203 check, and keys of the wrong length
    let mut invalid = bob.kem.clone();
    invalid[0] = 0xFF;
    invalid[1] = 0xFF;
    let mut p = peer(&bob);
    p.kem = &invalid;
    assert_eq!(attempt(&p).unwrap_err(), RatchetError::Malformed);
    for len in [0, 1, KEM_KEY_LEN - 1, KEM_KEY_LEN + 1, 32] {
        let kem = vec![0x42u8; len];
        let mut p = peer(&bob);
        p.kem = &kem;
        assert_eq!(
            attempt(&p).unwrap_err(),
            RatchetError::Malformed,
            "len {len}"
        );
    }
}

#[test]
fn exhaustion_and_replay() {
    let e = engine();
    let alice = e.new_account().unwrap();
    let alice_ik = e.identity_key(&alice).unwrap();
    let mut account = e.new_account().unwrap();
    let empty = account.as_bytes().len();
    let mut sent = Vec::new();
    for n in 0..257u32 {
        let bundle = e.bundle(&account).unwrap();
        account = bundle.account.clone();
        let session = e.start_outbound(&alice, &peer(&bundle)).unwrap();
        sent.push(e.encrypt(&session, &n.to_be_bytes()).unwrap().ct);
    }
    assert_eq!(
        account.as_bytes().len(),
        empty + 256 * 97,
        "capped at 256 records"
    );

    assert_eq!(
        e.accept_inbound(&account, Some(alice_ik), &sent[0])
            .unwrap_err(),
        RatchetError::MissingOneTimeKey,
        "the oldest record was dropped"
    );
    let last = e
        .accept_inbound(&account, Some(alice_ik), &sent[256])
        .unwrap();
    assert_eq!(&last.plaintext[..], &256u32.to_be_bytes());
    let second = e
        .accept_inbound(&last.account, Some(alice_ik), &sent[1])
        .unwrap();
    assert_eq!(&second.plaintext[..], &1u32.to_be_bytes());

    // a replayed pre-key message finds no record, and on the session it is a duplicate
    assert_eq!(
        e.accept_inbound(&last.account, Some(alice_ik), &sent[256])
            .unwrap_err(),
        RatchetError::MissingOneTimeKey
    );
    assert_eq!(
        e.decrypt(&last.session, &sent[256]).unwrap_err(),
        RatchetError::Duplicate
    );
}

#[test]
fn second_pre_key_message_goes_through_decrypt() {
    let e = engine();
    let p = pair(&e);
    let one = e.encrypt(&p.alice_session, b"one").unwrap();
    let two = e.encrypt(&one.session, b"two").unwrap();
    assert_eq!(
        &one.ct[KEM_CT_AT..PRE_KEY_AT],
        &two.ct[KEM_CT_AT..PRE_KEY_AT]
    );
    let inbound = e.accept_inbound(&p.bob_account, None, &one.ct).unwrap();
    let got = e.decrypt(&inbound.session, &two.ct).unwrap();
    assert_eq!(&got.plaintext[..], b"two");
}

#[test]
fn blobs_are_sealed_and_typed() {
    let e = engine();
    let p = pair(&e);
    let first = e.encrypt(&p.alice_session, b"x").unwrap();
    let inbound = e.accept_inbound(&p.bob_account, None, &first.ct).unwrap();
    let reply = e.encrypt(&inbound.session, b"y").unwrap();

    // Alice's session keeps sending pre-key messages until the first message arrives
    assert!(is_pre_key(&e.encrypt(&first.session, b"again").unwrap().ct));
    let got = e.decrypt(&first.session, &reply.ct).unwrap();
    let next = e.encrypt(&got.session, b"z").unwrap();
    assert_eq!(next.ct[1], 1, "normal message after the first reply");
}

#[test]
fn a_v1_inner_message_in_a_v3_envelope_is_malformed() {
    let e = engine();
    let bob = e.bundle(&e.new_account().unwrap()).unwrap();
    let mut old = Account::new();
    old.generate_one_time_keys(1);
    let otk = *old.one_time_keys().values().next().unwrap();
    let mut session = old
        .create_outbound_session(
            SessionConfig::version_1(),
            vodozemac::Curve25519PublicKey::from_bytes(bob.ik),
            otk,
        )
        .unwrap();
    let (_, inner) = session.encrypt(b"old").unwrap().to_parts();

    let mut ct = vec![3, 0, 0];
    ct.extend_from_slice(&[0u8; 1088]);
    ct.extend_from_slice(&inner);
    ct.extend_from_slice(&[0u8; TAG]);
    assert_eq!(
        e.accept_inbound(&bob.account, None, &ct).unwrap_err(),
        RatchetError::Malformed
    );
}

#[test]
fn envelope_table() {
    let e = engine();
    let p = pair(&e);
    let (alice, bob) = established(&e);
    let pre_key = e.encrypt(&p.alice_session, b"x").unwrap().ct;
    let normal = e.encrypt(&alice, b"x").unwrap().ct;

    let mut cases: Vec<(String, Vec<u8>, RatchetError)> = Vec::new();
    for (name, ct) in [("pre-key", &pre_key), ("normal", &normal)] {
        for version in [0, 1, 2, 4, 255] {
            let mut old = ct.clone();
            old[0] = version;
            cases.push((
                format!("{name} version {version}"),
                old,
                RatchetError::Malformed,
            ));
        }
        let mut other_type = ct.clone();
        other_type[1] = 2;
        cases.push((
            format!("{name} type 2"),
            other_type,
            RatchetError::Malformed,
        ));
        cases.push((
            format!("{name} tag cut off"),
            ct[..ct.len() - TAG].to_vec(),
            RatchetError::Malformed,
        ));
        cases.push((
            format!("{name} tag flipped"),
            flip_at(ct, ct.len() - 1),
            RatchetError::BadMac,
        ));
        cases.push((
            format!("{name} olm mac flipped"),
            flip_at(ct, ct.len() - TAG - 1),
            RatchetError::BadMac,
        ));
    }
    cases.push(("empty".into(), Vec::new(), RatchetError::Malformed));
    cases.push(("header only".into(), vec![3, 1], RatchetError::Malformed));
    cases.push((
        "normal, tag only".into(),
        [&[3, 1][..], &[0u8; TAG][..]].concat(),
        RatchetError::Malformed,
    ));
    cases.push((
        "normal, one byte of message".into(),
        [&[3, 1][..], &[0u8; TAG + 1][..]].concat(),
        RatchetError::Malformed,
    ));
    cases.push((
        "pre-key, shortest too short".into(),
        [&[3, 0][..], &vec![0u8; 1 + 1088 + TAG][..]].concat(),
        RatchetError::Malformed,
    ));

    for (name, ct, want) in &cases {
        let got = if name.starts_with("pre-key") {
            e.accept_inbound(&p.bob_account, None, ct).map(|_| ())
        } else {
            e.decrypt(&bob, ct).map(|_| ())
        };
        assert_eq!(got.unwrap_err(), *want, "{name}");
    }
    assert!(message_kind(&normal[..normal.len() - 1]).is_ok());
    assert_eq!(
        message_kind(&[3, 1][..]),
        Err(RatchetError::Malformed),
        "the shortest envelope needs a message and a tag"
    );
}
