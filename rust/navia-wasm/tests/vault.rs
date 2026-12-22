//! The key custody of the operator's browser, through the handle types the wasm layer wraps.
//!
//! Natively and in headless Chrome. A passkey's PRF output is a fixed 32-byte value here.

#[macro_use]
mod common;

use navia_wasm::vault::{self, ContentKey, Kek, KeyGiver, OperatorKey, Vault, VerifiedOperatorKey};

const ORG: &str = "org-1";
/// The vault epoch the seals of these tests are made for.
const EPOCH: u32 = 3;

/// The KEK of a passkey whose PRF output is `seed` repeated.
fn kek(seed: u8) -> Kek {
    Kek::from_prf(&[seed; 32]).expect("kek")
}

both_targets! {
    async fn a_passkeys_kek_opens_the_operator_key_it_sealed_and_nothing_else() {
        let operator = OperatorKey::generate().unwrap();
        let sealed = kek(1).seal_operator_key(&operator, b"op-1/passkey-1").unwrap();

        // The same PRF output, the same KEK: another session opens it.
        let back = kek(1).open_operator_key(b"op-1/passkey-1", &sealed).unwrap();
        assert_eq!(back.identity(), operator.identity());

        // A wrong PRF output (another passkey, or one bit of it) and another row's aad do not.
        let mut flipped = [1u8; 32];
        flipped[31] ^= 1;
        for (what, other, aad) in [
            ("another passkey", kek(2), &b"op-1/passkey-1"[..]),
            ("one bit off", Kek::from_prf(&flipped).unwrap(), b"op-1/passkey-1"),
            ("another aad", kek(1), b"op-1/passkey-2"),
        ] {
            assert_eq!(other.open_operator_key(aad, &sealed).err().expect(what).kind(), "decrypt", "{what}");
        }
    }
}

both_targets! {
    async fn two_passkeys_each_seal_the_same_operator_key_and_each_opens_its_own_copy() {
        let operator = OperatorKey::generate().unwrap();
        let first = kek(1).seal_operator_key(&operator, b"op-1/passkey-1").unwrap();
        let second = kek(2).seal_operator_key(&operator, b"op-1/passkey-2").unwrap();
        assert_ne!(first, second);
        let a = kek(1).open_operator_key(b"op-1/passkey-1", &first).unwrap();
        let b = kek(2).open_operator_key(b"op-1/passkey-2", &second).unwrap();
        assert_eq!(a.identity(), operator.identity());
        assert_eq!(b.identity(), operator.identity());
        // A copy moved to the other passkey's row does not open there.
        assert!(kek(1).open_operator_key(b"op-1/passkey-2", &first).is_err());
        assert!(kek(2).open_operator_key(b"op-1/passkey-1", &first).is_err());
    }
}

both_targets! {
    async fn a_vault_round_trips_from_the_passkey_down_to_a_message() {
        // Enrolment: the first admin's browser.
        let kek = kek(1);
        let operator = OperatorKey::generate().unwrap();
        let sealed_operator = kek.seal_operator_key(&operator, b"org-1/op-1/sk").unwrap();
        assert_eq!(sealed_operator.len(), 12 + 32 + 16);
        let ovk = Vault::generate().unwrap();
        let own_ovk = operator.seal_vault(&ovk, ORG, "op-1", EPOCH).unwrap();
        assert_eq!(own_ovk.len(), vault::OWN_VAULT_LEN);
        assert_eq!(own_ovk.len(), 4 + 12 + 32 + 16);
        let ck = ContentKey::generate().unwrap();
        let sealed_ck = ovk.seal_content_key(&ck, b"org-1/ck").unwrap();
        let text = "an anonymous tip, with ünïcode".as_bytes();
        let aad = b"thread-1/message-1/text";
        let sealed_text = ck.seal(aad, text).unwrap();
        assert_eq!(sealed_text.len(), 12 + text.len() + 16);

        // A new sign-in: derive the KEK again from the same PRF output and walk down.
        let kek = self::kek(1);
        let operator = kek.open_operator_key(b"org-1/op-1/sk", &sealed_operator).unwrap();
        let ovk = operator.open_vault(ORG, "op-1", EPOCH, &own_ovk).unwrap();
        let ck = ovk.open_content_key(b"org-1/ck", &sealed_ck).unwrap();
        assert_eq!(&ck.open(aad, &sealed_text).unwrap()[..], text);
    }
}

both_targets! {
    async fn tampered_associated_data_or_ciphertext_fails() {
        let ck = ContentKey::generate().unwrap();
        let sealed = ck.seal(b"row-1", b"secret text").unwrap();
        assert!(ck.open(b"row-1", &sealed).is_ok());

        // Another row's associated data: a sealed blob copied between rows does not open.
        assert_eq!(ck.open(b"row-2", &sealed).unwrap_err().kind(), "decrypt");
        assert_eq!(ck.open(b"", &sealed).unwrap_err().kind(), "decrypt");

        // Every byte of the blob is covered: nonce, ciphertext and tag.
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(ck.open(b"row-1", &bad).is_err(), "byte {i}");
        }
        // Truncated, and too short to hold a nonce and a tag.
        assert!(ck.open(b"row-1", &sealed[..sealed.len() - 1]).is_err());
        assert!(ck.open(b"row-1", &sealed[..27]).is_err());
        assert!(ck.open(b"row-1", &[]).is_err());
        // Another content key.
        assert!(ContentKey::generate().unwrap().open(b"row-1", &sealed).is_err());
    }
}

both_targets! {
    async fn sealing_is_randomised() {
        let ck = ContentKey::generate().unwrap();
        assert_ne!(ck.seal(b"", b"same").unwrap(), ck.seal(b"", b"same").unwrap());
    }
}

both_targets! {
    async fn a_blob_sealed_for_one_role_does_not_open_in_another() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        // One OVK seals a DID secret and the content key. Each has its own subkey, so even with
        // the same associated data a DID secret does not open as a content key.
        let ovk = Vault::generate().unwrap();
        let did = navia_wasm::messaging::generate_did("https://gateway.test/didcomm", &[], &ovk).unwrap();
        let entry = &did.sealed_secrets[0];
        let blob = URL_SAFE_NO_PAD.decode(&entry.sealed).unwrap();
        let aad = vault::secret_aad(&did.did, &entry.id);
        assert_eq!(ovk.open_content_key(&aad, &blob).err().unwrap().kind(), "decrypt");

        // And the content key, sealed under the OVK, does not open as a text under the CK, nor
        // the other way round.
        let ck = ContentKey::generate().unwrap();
        let sealed_ck = ovk.seal_content_key(&ck, b"aad").unwrap();
        assert!(ck.open(b"aad", &sealed_ck).is_err());
        let sealed_text = ck.seal(b"aad", &[7u8; 32]).unwrap();
        assert!(ovk.open_content_key(b"aad", &sealed_text).is_err());

        // The operator key, sealed under the KEK, is not an OVK-wrapped blob either.
        let kek = kek(1);
        let operator = OperatorKey::generate().unwrap();
        let sealed_operator = kek.seal_operator_key(&operator, b"aad").unwrap();
        let me = operator.verified(ORG, "op-1").unwrap();
        assert_eq!(
            operator.open_rotation(&Vault::generate().unwrap(), ORG, "op-1", &me, 2, &sealed_operator).err().unwrap().kind(),
            "vault_unauthenticated"
        );
        assert_eq!(
            operator.open_vault(ORG, "op-1", EPOCH, &sealed_operator).err().unwrap().kind(),
            "vault_unauthenticated"
        );
    }
}

/// Two enrolled seats of `ORG`: the rotator `op-1` and the recipient `op-2`, each with a handle
/// for the other (`op-2`'s handle for `op-1` by its typed code, `op-1`'s for `op-2` the same way),
/// and the vault key both hold.
struct Seats {
    rotator: OperatorKey,
    recipient: OperatorKey,
    recipient_handle: VerifiedOperatorKey,
    rotator_handle: VerifiedOperatorKey,
    /// `op-2`'s own signed trust in `op-1` as a key giver: the one sender `open_wrap` takes.
    rotator_giver: KeyGiver,
    /// The vault key both seats hold now, the one a rotation replaces.
    current: Vault,
}

/// What `verifier` takes as the key giver `giver` (a seat `id` it holds `handle` for): its own
/// trust statement, checked again as the page does when it reads the record back.
fn key_giver(
    verifier: &OperatorKey,
    id: &str,
    giver: &OperatorKey,
    handle: &VerifiedOperatorKey,
) -> KeyGiver {
    let trust = verifier.trust_key_giver(handle);
    verifier
        .verify_key_giver(handle.org_id(), id, &giver.identity(), &trust)
        .unwrap()
}

fn seats() -> Seats {
    let (rotator, recipient) = (
        OperatorKey::generate().unwrap(),
        OperatorKey::generate().unwrap(),
    );
    let recipient_handle = VerifiedOperatorKey::from_fingerprint(
        ORG,
        "op-2",
        &recipient.identity(),
        &recipient.fingerprint(ORG, "op-2").unwrap(),
    )
    .unwrap();
    let rotator_handle = VerifiedOperatorKey::from_fingerprint(
        ORG,
        "op-1",
        &rotator.identity(),
        &rotator.fingerprint(ORG, "op-1").unwrap(),
    )
    .unwrap();
    let rotator_giver = key_giver(&recipient, "op-1", &rotator, &rotator_handle);
    Seats {
        rotator,
        recipient,
        recipient_handle,
        rotator_handle,
        rotator_giver,
        current: Vault::generate().unwrap(),
    }
}

fn unauthenticated<T>(result: Result<T, navia_wasm::Error>, what: &str) -> String {
    let error = result.err().unwrap_or_else(|| panic!("{what} opened"));
    assert_eq!(error.kind(), "vault_unauthenticated", "{what}");
    error.to_string()
}

both_targets! {
    async fn a_rotation_wrap_opens_for_its_recipient_from_its_rotator_at_its_epoch() {
        let s = seats();
        let new_vault = Vault::generate().unwrap();
        let ck = ContentKey::generate().unwrap();
        let sealed_ck = new_vault.seal_content_key(&ck, b"ck").unwrap();

        let wrapped = s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 2).unwrap();
        assert_eq!(wrapped.len(), vault::ROTATION_WRAP_LEN);
        assert_eq!(wrapped.len(), 32 + 12 + 32 + 16 + 64);
        let opened = s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &wrapped).unwrap();
        // The opened key is the new OVK: what it sealed opens, and the seat can seal it to itself.
        assert!(opened.open_content_key(b"ck", &sealed_ck).is_ok());
        let own = s.recipient.seal_vault(&opened, ORG, "op-2", EPOCH).unwrap();
        assert!(s.recipient.open_vault(ORG, "op-2", EPOCH, &own).unwrap().open_content_key(b"ck", &sealed_ck).is_ok());

        // A fresh ephemeral key and nonce each time; the signature is the rotator's.
        let again = s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 2).unwrap();
        assert_ne!(wrapped, again);
        assert_ne!(wrapped[..32], again[..32]);
        assert!(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &again).is_ok());

        // Epoch 0 is not an epoch: nothing is made for it and nothing opens at it.
        assert_eq!(
            s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 0).err().unwrap().kind(),
            "invalid_argument"
        );
        unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 0, &wrapped), "epoch 0");
        // Ids that cannot be in a statement are refused before the blob is looked at.
        for (org, op) in [("", "op-2"), (ORG, ""), (ORG, &"x".repeat(vault::MAX_ID_LEN + 1)[..])] {
            assert_eq!(
                s.recipient.open_rotation(&s.current, org, op, &s.rotator_handle, 2, &wrapped).err().unwrap().kind(),
                "invalid_argument"
            );
        }
    }
}

both_targets! {
    async fn every_failure_to_open_a_rotation_is_the_same_error() {
        let s = seats();
        let stranger = OperatorKey::generate().unwrap();
        let new_vault = Vault::generate().unwrap();
        let wrapped = s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 2).unwrap();
        let open = |org: &str, op: &str, rotator: &VerifiedOperatorKey, epoch: u32, blob: &[u8]| {
            s.recipient.open_rotation(&s.current, org, op, rotator, epoch, blob)
        };
        assert!(open(ORG, "op-2", &s.rotator_handle, 2, &wrapped).is_ok(), "the precondition");

        let stranger_handle = VerifiedOperatorKey::from_fingerprint(
            ORG, "op-1", &stranger.identity(), &stranger.fingerprint(ORG, "op-1").unwrap(),
        ).unwrap();
        let other_org_handle = VerifiedOperatorKey::from_fingerprint(
            "org-2", "op-1", &s.rotator.identity(), &s.rotator.fingerprint("org-2", "op-1").unwrap(),
        ).unwrap();
        let mut messages = Vec::new();
        // The wrong rotator: another key under the rotator's seat, and the seat's own seat key.
        messages.push(unauthenticated(open(ORG, "op-2", &stranger_handle, 2, &wrapped), "wrong rotator"));
        // The right key, in another organisation.
        messages.push(unauthenticated(open(ORG, "op-2", &other_org_handle, 2, &wrapped), "rotator of another org"));
        // The wrong epoch, either way.
        for epoch in [1, 3, u32::MAX] {
            messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, epoch, &wrapped), "wrong epoch"));
        }
        // The wrong recipient: another seat id, another organisation, another key.
        messages.push(unauthenticated(open(ORG, "op-3", &s.rotator_handle, 2, &wrapped), "another seat id"));
        messages.push(unauthenticated(open("org-2", "op-2", &s.rotator_handle, 2, &wrapped), "another org"));
        messages.push(unauthenticated(
            stranger.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &wrapped),
            "another recipient key",
        ));
        // A wrap made for another recipient, another epoch, or by another rotator.
        let other_recipient = VerifiedOperatorKey::from_fingerprint(
            ORG, "op-2", &stranger.identity(), &stranger.fingerprint(ORG, "op-2").unwrap(),
        ).unwrap();
        let to_stranger = s.rotator.wrap_rotation(&s.current, &new_vault, &other_recipient, 2).unwrap();
        messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &to_stranger), "wrapped to another key"));
        let at_three = s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 3).unwrap();
        messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &at_three), "wrapped for epoch 3"));
        let by_stranger = stranger.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 2).unwrap();
        messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &by_stranger), "signed by another key"));
        // A wrap that links to another outgoing vault key, and a recipient that holds another one.
        let older = Vault::generate().unwrap();
        let from_older = s.rotator.wrap_rotation(&older, &new_vault, &s.recipient_handle, 2).unwrap();
        messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &from_older), "linked to an older vault key"));
        messages.push(unauthenticated(
            s.recipient.open_rotation(&older, ORG, "op-2", &s.rotator_handle, 2, &wrapped),
            "opened under an older vault key",
        ));

        // Every byte of the wrap and of the signature, flipped.
        for i in 0..wrapped.len() {
            let mut bad = wrapped.clone();
            bad[i] ^= 1;
            messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &bad), &format!("byte {i}")));
        }
        // Truncated, extended, empty, and the signature cut off or alone.
        for blob in [
            wrapped[..wrapped.len() - 1].to_vec(),
            wrapped[..vault::WRAP_LEN].to_vec(),
            wrapped[vault::WRAP_LEN..].to_vec(),
            [&wrapped[..], &[0u8][..]].concat(),
            Vec::new(),
        ] {
            messages.push(unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &blob), "a wrong length"));
        }
        // One message for all of them: nothing says which check failed.
        messages.dedup();
        assert_eq!(messages, ["vault key is not the one this seat sealed"]);
        // A signature that does not decode as a point is the same error as one that does not check.
        let mut garbage = wrapped.clone();
        garbage[vault::WRAP_LEN..].fill(0xFF);
        unauthenticated(open(ORG, "op-2", &s.rotator_handle, 2, &garbage), "a garbage signature");
    }
}

both_targets! {
    async fn a_removed_seat_cannot_rotate_the_seats_that_remain() {
        // `m` held the vault key of epoch 1 and was removed by a rotation to epoch 2, so it never
        // learns the vault key of epoch 2. Its operator key is unchanged, and the remaining seat
        // `b` still has a handle for it (an endorsement of its own, say). `m` mints a key of its
        // own and wraps it to `b` for epoch 3, signed correctly and linked to the only outgoing key
        // it has.
        let (a, m, b) = (
            OperatorKey::generate().unwrap(),
            OperatorKey::generate().unwrap(),
            OperatorKey::generate().unwrap(),
        );
        let (ovk1, ovk2, ovk3) = (
            Vault::generate().unwrap(),
            Vault::generate().unwrap(),
            Vault::generate().unwrap(),
        );
        let handle = |key: &OperatorKey, id: &str| {
            VerifiedOperatorKey::from_fingerprint(ORG, id, &key.identity(), &key.fingerprint(ORG, id).unwrap()).unwrap()
        };
        let (a_handle, m_handle, b_handle) = (handle(&a, "op-1"), handle(&m, "op-3"), handle(&b, "op-2"));

        // The genuine rotation, by `a`, is taken by `b`.
        let genuine = a.wrap_rotation(&ovk1, &ovk2, &b_handle, 2).unwrap();
        assert!(b.open_rotation(&ovk1, ORG, "op-2", &a_handle, 2, &genuine).is_ok());

        // `m`'s rotation does not open for `b`, who now holds the vault key of epoch 2, at any
        // epoch, and the error is the one of every other refusal.
        let forged = m.wrap_rotation(&ovk1, &ovk3, &b_handle, 3).unwrap();
        assert!(b.open_rotation(&ovk1, ORG, "op-2", &m_handle, 3, &forged).is_ok(), "the precondition: it is signed and linked to epoch 1");
        for epoch in [1, 2, 3, 4] {
            unauthenticated(b.open_rotation(&ovk2, ORG, "op-2", &m_handle, epoch, &forged), "a removed seat's rotation");
        }
        // Nor does a wrap by a rotator that holds nothing of the organisation's.
        let nothing = Vault::generate().unwrap();
        let blind = m.wrap_rotation(&nothing, &ovk3, &b_handle, 3).unwrap();
        unauthenticated(b.open_rotation(&ovk2, ORG, "op-2", &m_handle, 3, &blind), "a rotation by a seat with no vault key");
        // `a`'s next rotation, linked to the vault key of epoch 2, is taken.
        let next = a.wrap_rotation(&ovk2, &ovk3, &b_handle, 3).unwrap();
        assert!(b.open_rotation(&ovk2, ORG, "op-2", &a_handle, 3, &next).is_ok());
    }
}

both_targets! {
    async fn a_gateway_cannot_make_a_rotation_wrap_without_the_rotators_key() {
        // The gateway knows the recipient's public key, so it can wrap a vault key of its own to it
        // under any associated data. It cannot sign for the rotator.
        let s = seats();
        let gateway = OperatorKey::generate().unwrap();
        let mine = Vault::generate().unwrap();
        let boxed = mine.wrap_to(&s.recipient_handle, b"aad").unwrap();
        assert_eq!(boxed.len(), vault::WRAP_LEN);
        // Unsigned, the wrong length; signed by anyone but the rotator, the wrong signature.
        unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &boxed), "an unsigned wrap");
        let mut signed = boxed.clone();
        signed.extend_from_slice(&gateway.endorse(&s.rotator_handle));
        unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &signed), "a signature of another statement");
        // The rotator's own signature for another statement (an endorsement of the recipient)
        // does not carry over either.
        let mut replayed = boxed;
        replayed.extend_from_slice(&s.rotator.endorse(&s.recipient_handle));
        unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &replayed), "a replayed endorsement");
    }
}

both_targets! {
    async fn a_rotation_wrap_and_the_other_wraps_do_not_open_in_each_others_place() {
        let s = seats();
        let new_vault = Vault::generate().unwrap();
        let wrapped = s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 2).unwrap();
        // A rotation wrap is not a seat's own seal, and not a vault wrap.
        unauthenticated(s.recipient.open_vault(ORG, "op-2", EPOCH, &wrapped), "a rotation as an own seal");
        unauthenticated(s.recipient.open_vault(ORG, "op-2", EPOCH, &wrapped[..vault::WRAP_LEN]), "its wrap as an own seal");
        let own = s.recipient.seal_vault(&new_vault, ORG, "op-2", EPOCH).unwrap();
        let vault_wrap = s.rotator.wrap_vault(&new_vault, &s.recipient_handle, b"aad").unwrap();
        for (what, blob) in [("an own seal", own), ("a vault wrap", vault_wrap)] {
            // Padded to the length of a rotation wrap, so only the content tells them apart.
            let mut padded = blob;
            padded.resize(vault::ROTATION_WRAP_LEN, 0);
            unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &padded), what);
        }
        // An ordinary wrap, under any associated data, is not a rotation: it is the wrong length,
        // and with a signature appended it still does not carry the statement.
        for aad in [&b""[..], b"ovk", b"org-1/op-2/ovk-v1"] {
            let mut plain = new_vault.wrap_to(&s.recipient_handle, aad).unwrap();
            plain.extend_from_slice(&[0u8; vault::SIGNATURE_LEN]);
            unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &plain), "an ordinary wrap");
        }
        // The signature is over the statement and the wrap: grafted onto another wrap of the same
        // vault key it does not check.
        let other = s.rotator.wrap_rotation(&s.current, &new_vault, &s.recipient_handle, 2).unwrap();
        let mut grafted = other[..vault::WRAP_LEN].to_vec();
        grafted.extend_from_slice(&wrapped[vault::WRAP_LEN..]);
        unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &grafted), "a grafted signature");
    }
}

both_targets! {
    async fn an_ovk_wrapped_to_a_verified_own_key_has_its_frozen_layout() {
        let operator = OperatorKey::generate().unwrap();
        let ovk = Vault::generate().unwrap();
        let wrapped = ovk.wrap_to(&operator.verified(ORG, "op-1").unwrap(), b"aad").unwrap();
        assert_eq!(wrapped.len(), 32 + 12 + 32 + 16);
        let ck = ContentKey::generate().unwrap();
        let sealed_ck = ovk.seal_content_key(&ck, b"ck").unwrap();
        assert!(ck.open(b"ck", &sealed_ck).is_err(), "the CK is sealed under the OVK, not as text");
        // A fresh ephemeral key and nonce each time.
        let again = ovk.wrap_to(&operator.verified(ORG, "op-1").unwrap(), b"aad").unwrap();
        assert_ne!(wrapped, again);
        assert_ne!(wrapped[..32], again[..32]);

        // Ids that cannot be in a statement are refused before a handle exists.
        for (org, op) in [("", "op-1"), (ORG, ""), (ORG, &"x".repeat(vault::MAX_ID_LEN + 1)[..])] {
            assert_eq!(operator.verified(org, op).err().unwrap().kind(), "invalid_argument");
        }
    }
}

both_targets! {
    async fn a_seat_opens_only_the_vault_key_it_sealed_itself() {
        let a = OperatorKey::generate().unwrap();
        let ovk = Vault::generate().unwrap();
        let ck = ContentKey::generate().unwrap();
        let sealed_ck = ovk.seal_content_key(&ck, b"ck").unwrap();

        let sealed = a.seal_vault(&ovk, ORG, "op-1", EPOCH).unwrap();
        assert_eq!(sealed.len(), vault::OWN_VAULT_LEN);
        assert_eq!(sealed.len(), 64);
        // A fresh nonce each time.
        assert_ne!(sealed, a.seal_vault(&ovk, ORG, "op-1", EPOCH).unwrap());

        let back = a.open_vault(ORG, "op-1", EPOCH, &sealed).unwrap();
        assert!(back.open_content_key(b"ck", &sealed_ck).is_ok());

        // The seal still opens after the operator key moves to another passkey: it is sealed again
        // under another KEK and has the same secret.
        let old_kek = kek(1);
        let new_kek = kek(2);
        let stored = old_kek.seal_operator_key(&a, b"sk").unwrap();
        let moved = old_kek.open_operator_key(b"sk", &stored).unwrap();
        let restored = new_kek.seal_operator_key(&moved, b"sk").unwrap();
        let reopened = new_kek.open_operator_key(b"sk", &restored).unwrap();
        assert!(reopened.open_vault(ORG, "op-1", EPOCH, &sealed).is_ok());
    }
}

both_targets! {
    async fn a_sealed_vault_key_opens_only_at_the_epoch_it_was_made_for() {
        let a = OperatorKey::generate().unwrap();
        let ovk = Vault::generate().unwrap();
        let other_key = OperatorKey::generate().unwrap();
        let open = |blob: &[u8], epoch| a.open_vault(ORG, "op-1", epoch, blob).map(drop);

        let sealed = a.seal_vault(&ovk, ORG, "op-1", 5).unwrap();
        assert!(open(&sealed, 5).is_ok(), "at its own epoch");
        for epoch in [4, 6, u32::MAX] {
            assert_eq!(kind(open(&sealed, epoch)), "vault_epoch", "at {epoch}");
        }
        assert_eq!(kind(open(&sealed, 0)), "vault_unauthenticated", "at epoch 0");

        // Relabelled to epoch 6, the clear prefix agrees with the expected epoch and the tag
        // still refuses: the epoch is in the associated data too.
        let mut relabelled = sealed.clone();
        relabelled[..4].copy_from_slice(&6u32.to_be_bytes());
        for epoch in [5, 6] {
            assert_eq!(kind(open(&relabelled, epoch)), "vault_unauthenticated", "relabelled, at {epoch}");
        }

        // A seal that is not this key's, of another epoch: no epoch error, as nothing opened.
        let foreign = other_key.seal_vault(&ovk, ORG, "op-1", 6).unwrap();
        assert_eq!(kind(open(&foreign, 5)), "vault_unauthenticated", "another writer's seal");

        assert_eq!(kind(a.seal_vault(&ovk, ORG, "op-1", 0)), "invalid_argument", "sealed at epoch 0");
    }
}

both_targets! {
    async fn a_bad_id_is_invalid_argument_in_each_position_of_both_calls() {
        let a = OperatorKey::generate().unwrap();
        let ovk = Vault::generate().unwrap();
        let sealed = a.seal_vault(&ovk, ORG, "op-1", EPOCH).unwrap();
        let long = "x".repeat(vault::MAX_ID_LEN + 1);
        // Each input reaches its own check: the organisation id, then the operator id.
        for (org, op) in [("", "op-1"), (long.as_str(), "op-1"), (ORG, ""), (ORG, long.as_str())] {
            assert_eq!(
                a.seal_vault(&ovk, org, op, EPOCH).err().unwrap().kind(),
                "invalid_argument",
                "seal ({org:.3}, {op:.3})"
            );
            // The ids are checked before the blob, so even a blob that does not open says so.
            assert_eq!(
                a.open_vault(org, op, EPOCH, &sealed).err().unwrap().kind(),
                "invalid_argument",
                "open ({org:.3}, {op:.3})"
            );
            assert_eq!(
                a.open_vault(org, op, EPOCH, &[]).err().unwrap().kind(),
                "invalid_argument",
                "open empty ({org:.3}, {op:.3})"
            );
            assert_eq!(
                a.open_rotation(&ovk, org, op, &a.verified(ORG, "op-1").unwrap(), 2, &[]).err().unwrap().kind(),
                "invalid_argument",
                "open rotation ({org:.3}, {op:.3})"
            );
        }
        // The longest id there is still works.
        let longest = "x".repeat(vault::MAX_ID_LEN);
        let sealed = a.seal_vault(&ovk, &longest, &longest, EPOCH).unwrap();
        assert!(a.open_vault(&longest, &longest, EPOCH, &sealed).is_ok());
    }
}

both_targets! {
    async fn a_substituted_vault_key_is_refused() {
        // The gateway holds the seat's public key and every blob the seat stored, and makes a
        // vault key of its own.
        let a = OperatorKey::generate().unwrap();
        let gateway_key = OperatorKey::generate().unwrap();
        let real = Vault::generate().unwrap();
        let ovk2 = Vault::generate().unwrap();
        let own = a.seal_vault(&real, ORG, "op-1", EPOCH).unwrap();
        assert!(a.open_vault(ORG, "op-1", EPOCH, &own).is_ok(), "the precondition");

        let refused = |what: &str, ids: (&str, &str), blob: &[u8]| {
            assert_eq!(
                a.open_vault(ids.0, ids.1, EPOCH, blob).err().expect(what).kind(),
                "vault_unauthenticated",
                "{what}"
            );
        };

        // (a) The anonymous box to A's public key, which the gateway can make, under any aad.
        for aad in [&b""[..], b"org-1/op-1/ovk", b"ovk"] {
            let boxed = ovk2.wrap_to(&a.verified(ORG, "op-1").unwrap(), aad).unwrap();
            assert_eq!(boxed.len(), 32 + 12 + 32 + 16);
            refused("an anonymous box", (ORG, "op-1"), &boxed);
        }
        // (b) Another key's own seal, with the right ids.
        refused(
            "another key's own seal",
            (ORG, "op-1"),
            &gateway_key.seal_vault(&ovk2, ORG, "op-1", EPOCH).unwrap(),
        );
        // (c) A's own seal, read for another organisation or another seat.
        refused("another organisation", ("org-2", "op-1"), &own);
        refused("another seat", (ORG, "op-2"), &own);
        let for_org2 = a.seal_vault(&real, "org-2", "op-1", EPOCH).unwrap();
        let for_op2 = a.seal_vault(&real, ORG, "op-2", EPOCH).unwrap();
        refused("a seal made for another organisation", (ORG, "op-1"), &for_org2);
        refused("a seal made for another seat", (ORG, "op-1"), &for_op2);
        // (d) A's own seal, changed: every byte (the epoch prefix too), shorter, longer, empty.
        for i in 0..own.len() {
            let mut bad = own.clone();
            bad[i] ^= 1;
            refused(&format!("byte {i}"), (ORG, "op-1"), &bad);
        }
        refused("one byte short", (ORG, "op-1"), &own[..own.len() - 1]);
        let mut longer = own.clone();
        longer.push(0);
        refused("one byte long", (ORG, "op-1"), &longer);
        refused("empty", (ORG, "op-1"), &[]);
        // (e) Other roles' blobs of the same length: the operator key under a KEK, and a child key.
        let kek = kek(1);
        let sealed_operator = kek.seal_operator_key(&a, b"org-1/op-1/sk").unwrap();
        let mut framed = EPOCH.to_be_bytes().to_vec();
        framed.extend_from_slice(&sealed_operator);
        assert_eq!(framed.len(), vault::OWN_VAULT_LEN);
        refused("the operator key under a KEK", (ORG, "op-1"), &framed);
        let mut child = EPOCH.to_be_bytes().to_vec();
        child.extend_from_slice(&real.seal_child(&ovk2, b"aad").unwrap());
        assert_eq!(child.len(), vault::OWN_VAULT_LEN);
        refused("a child vault key", (ORG, "op-1"), &child);
    }
}

both_targets! {
    async fn a_substituted_content_key_is_refused() {
        let a = OperatorKey::generate().unwrap();
        let aad = b"org-1/ck";

        // What the seat really stored.
        let real = Vault::generate().unwrap();
        let ck = ContentKey::generate().unwrap();
        let own = a.seal_vault(&real, ORG, "op-1", EPOCH).unwrap();
        let ck_sealed = real.seal_content_key(&ck, aad).unwrap();
        let text = ck.seal(b"row-1", b"a real message").unwrap();

        // What the gateway makes: an OVK and a CK of its own, the CK sealed under that OVK.
        let ovk2 = Vault::generate().unwrap();
        let ck_prime = ContentKey::generate().unwrap();
        let ck2 = ovk2.seal_content_key(&ck_prime, aad).unwrap();

        // The real OVK with the gateway's CK does not open it, and says `decrypt`: the caller
        // turns that into a refusal at unlock.
        let opened = a.open_vault(ORG, "op-1", EPOCH, &own).unwrap();
        assert_eq!(opened.open_content_key(aad, &ck2).err().unwrap().kind(), "decrypt");
        // The gateway's OVK is never taken, so its CK is never reached.
        let boxed = ovk2.wrap_to(&a.verified(ORG, "op-1").unwrap(), b"aad").unwrap();
        assert_eq!(
            a.open_vault(ORG, "op-1", EPOCH, &boxed).err().unwrap().kind(),
            "vault_unauthenticated"
        );

        // The real pair opens and reads.
        let ck = opened.open_content_key(aad, &ck_sealed).unwrap();
        assert_eq!(&ck.open(b"row-1", &text).unwrap()[..], b"a real message");
    }
}

both_targets! {
    async fn an_identity_is_64_bytes_and_is_the_same_after_a_seal_and_an_open() {
        let operator = OperatorKey::generate().unwrap();
        let other = OperatorKey::generate().unwrap();
        assert_eq!(operator.identity().len(), vault::IDENTITY_LEN);
        assert_ne!(operator.identity(), other.identity());
        // Both halves differ between two keys: the Ed25519 key is not a constant.
        assert_ne!(operator.identity()[..32], other.identity()[..32]);
        assert_ne!(operator.identity()[32..], other.identity()[32..]);

        // A grant made before the key is sealed verifies after it is opened.
        let secret = vault::generate_invite_secret().unwrap();
        let grant = operator.grant_invite(ORG, "op-2", &secret[..]).unwrap();
        let claim = other.claim_invite(ORG, "op-2", &secret[..]).unwrap();
        let kek = kek(1);
        let sealed = kek.seal_operator_key(&operator, b"sk").unwrap();
        assert_eq!(sealed.len(), 12 + 32 + 16);
        let reopened = kek.open_operator_key(b"sk", &sealed).unwrap();
        assert_eq!(reopened.identity(), operator.identity());
        assert!(reopened.verify_invited(ORG, "op-2", &other.identity(), &grant, &claim).is_ok());
        // And what the reopened key signs verifies under the original.
        let handle = reopened.verify_invited(ORG, "op-2", &other.identity(), &grant, &claim).unwrap();
        assert!(operator
            .verify_endorsed(ORG, "op-2", &other.identity(), &reopened.endorse(&handle))
            .is_ok());
    }
}

/// Operator A invites B to `op-2`: the invite secret, A's grant, B's claim.
fn invite(
    a: &OperatorKey,
    b: &OperatorKey,
) -> (Vec<u8>, [u8; vault::GRANT_LEN], [u8; vault::SIGNATURE_LEN]) {
    let secret = vault::generate_invite_secret().unwrap();
    let grant = a.grant_invite(ORG, "op-2", &secret[..]).unwrap();
    let claim = b.claim_invite(ORG, "op-2", &secret[..]).unwrap();
    (secret.to_vec(), grant, claim)
}

fn kind<T>(result: Result<T, navia_wasm::Error>) -> &'static str {
    result.err().expect("an error").kind()
}

both_targets! {
    async fn an_invited_seat_is_verified_by_the_grant_and_the_claim() {
        let (a, b) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let (secret, grant, claim) = invite(&a, &b);
        let handle = a.verify_invited(ORG, "op-2", &b.identity(), &grant, &claim).unwrap();
        assert_eq!(handle.operator_id(), "op-2");
        assert_eq!(handle.org_id(), ORG);
        assert_eq!(handle.identity(), b.identity());

        // The invited seat takes a rotation from the key that invited it: its handle for the
        // inviter is the one the invite's own statement gives, and nothing else opens it.
        let ovk = Vault::generate().unwrap();
        let wrapped = a.wrap_rotation(&ovk, &ovk, &handle, 2).unwrap();
        let ck = ContentKey::generate().unwrap();
        let sealed_ck = ovk.seal_content_key(&ck, b"ck").unwrap();
        let inviter = VerifiedOperatorKey::from_fingerprint(
            ORG, "op-1", &a.identity(), &a.fingerprint(ORG, "op-1").unwrap(),
        ).unwrap();
        let opened = b.open_rotation(&ovk, ORG, "op-2", &inviter, 2, &wrapped).unwrap();
        assert!(opened.open_content_key(b"ck", &sealed_ck).is_ok());
        assert_eq!(kind(a.open_rotation(&ovk, ORG, "op-2", &inviter, 2, &wrapped)), "vault_unauthenticated");
        // The invite secret is the invitee's own: nothing else of it is in the grant.
        assert!(!grant.windows(32).any(|w| w == &secret[..]));
    }
}

both_targets! {
    async fn forged_invite_proofs_are_operator_unverified() {
        let (a, b) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let (c, gateway) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let (secret, grant, claim) = invite(&a, &b);
        let verify = |org: &str, id: &str, identity: &[u8], grant: &[u8], claim: &[u8]| {
            a.verify_invited(org, id, identity, grant, claim)
        };
        assert!(verify(ORG, "op-2", &b.identity(), &grant, &claim).is_ok(), "the precondition");
        let unverified = |result: Result<VerifiedOperatorKey, navia_wasm::Error>, what: &str| {
            assert_eq!(kind(result), "operator_unverified", "{what}");
        };

        // The gateway's own key under B's claim.
        unverified(verify(ORG, "op-2", &gateway.identity(), &grant, &claim), "gateway identity");
        // B's X25519 half with the gateway's Ed25519 half, and the reverse.
        let (b_id, g_id) = (b.identity(), gateway.identity());
        let mut mixed = [0u8; vault::IDENTITY_LEN];
        mixed[..32].copy_from_slice(&g_id[..32]);
        mixed[32..].copy_from_slice(&b_id[32..]);
        unverified(verify(ORG, "op-2", &mixed, &grant, &claim), "gateway x25519, B's ed25519");
        mixed[..32].copy_from_slice(&b_id[..32]);
        mixed[32..].copy_from_slice(&g_id[32..]);
        unverified(verify(ORG, "op-2", &mixed, &grant, &claim), "B's x25519, gateway ed25519");

        // A claim made with another invite secret.
        let other = vault::generate_invite_secret().unwrap();
        let wrong_claim = b.claim_invite(ORG, "op-2", &other[..]).unwrap();
        unverified(verify(ORG, "op-2", &b.identity(), &grant, &wrong_claim), "another secret");

        // A grant signed by a third operator, presented to A.
        let grant_c = c.grant_invite(ORG, "op-2", &secret).unwrap();
        unverified(verify(ORG, "op-2", &b.identity(), &grant_c, &claim), "grant of a third operator");

        // The right blobs under another seat or another org.
        unverified(verify(ORG, "op-3", &b.identity(), &grant, &claim), "another invitee id");
        unverified(verify("org-2", "op-2", &b.identity(), &grant, &claim), "another org id");

        // One flipped bit anywhere in the grant (its key, its signature) or the claim.
        for i in 0..grant.len() {
            let mut bad = grant;
            bad[i] ^= 1;
            unverified(verify(ORG, "op-2", &b.identity(), &bad, &claim), &format!("grant byte {i}"));
        }
        for i in 0..claim.len() {
            let mut bad = claim;
            bad[i] ^= 0x80;
            unverified(verify(ORG, "op-2", &b.identity(), &grant, &bad), &format!("claim byte {i}"));
        }

        // An endorsement is not a claim, and a claim is not an endorsement.
        let handle = a.verify_invited(ORG, "op-2", &b.identity(), &grant, &claim).unwrap();
        let endorsement = a.endorse(&handle);
        unverified(verify(ORG, "op-2", &b.identity(), &grant, &endorsement), "endorsement as a claim");
        unverified(
            a.verify_endorsed(ORG, "op-2", &b.identity(), &claim),
            "claim as an endorsement",
        );
        unverified(
            a.verify_endorsed(ORG, "op-2", &b.identity(), &grant[32..]),
            "grant signature as an endorsement",
        );
    }
}

both_targets! {
    async fn proofs_of_the_wrong_shape_are_invalid_arguments() {
        let (a, b) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let (_, grant, claim) = invite(&a, &b);
        let id = b.identity();
        let invalid = |result: Result<VerifiedOperatorKey, navia_wasm::Error>, what: &str| {
            assert_eq!(kind(result), "invalid_argument", "{what}");
        };
        invalid(a.verify_invited(ORG, "op-2", &id, &grant[..95], &claim), "short grant");
        invalid(a.verify_invited(ORG, "op-2", &id, &[&grant[..], &[0]].concat(), &claim), "long grant");
        invalid(a.verify_invited(ORG, "op-2", &id, &grant, &claim[..63]), "short claim");
        invalid(a.verify_invited(ORG, "op-2", &id, &grant, &[&claim[..], &[0]].concat()), "long claim");
        invalid(a.verify_invited(ORG, "op-2", &id[..63], &grant, &claim), "short identity");
        invalid(a.verify_invited(ORG, "op-2", &[&id[..], &[0]].concat(), &grant, &claim), "long identity");
        invalid(a.verify_invited("", "op-2", &id, &grant, &claim), "empty org id");
        invalid(a.verify_endorsed(ORG, "op-2", &id, &[0u8; 63]), "short endorsement");
        invalid(a.verify_endorsed(ORG, "op-2", &id[..32], &[0u8; 64]), "32-byte identity");
        // An invite secret is 32 bytes.
        assert_eq!(kind(a.grant_invite(ORG, "op-2", &[0u8; 31])), "invalid_argument");
        assert_eq!(kind(b.claim_invite(ORG, "op-2", &[0u8; 33])), "invalid_argument");
    }
}

both_targets! {
    async fn an_endorsement_is_checked_under_the_endorsers_own_key_and_nobody_elses() {
        let (a, b, c) = (
            OperatorKey::generate().unwrap(),
            OperatorKey::generate().unwrap(),
            OperatorKey::generate().unwrap(),
        );
        let (_, grant, claim) = invite(&a, &b);
        let handle = a.verify_invited(ORG, "op-2", &b.identity(), &grant, &claim).unwrap();
        let endorsement = a.endorse(&handle);
        assert_eq!(endorsement.len(), vault::SIGNATURE_LEN);

        let again = a.verify_endorsed(ORG, "op-2", &b.identity(), &endorsement).unwrap();
        assert_eq!((again.operator_id(), again.identity()), ("op-2", b.identity()));
        // Ed25519 is deterministic.
        assert_eq!(a.endorse(&again), endorsement);

        // No transitive trust: C does not accept A's endorsement, and B does not either.
        assert_eq!(kind(c.verify_endorsed(ORG, "op-2", &b.identity(), &endorsement)), "operator_unverified");
        assert_eq!(kind(b.verify_endorsed(ORG, "op-2", &b.identity(), &endorsement)), "operator_unverified");
        // Another seat id, another org, another identity.
        assert_eq!(kind(a.verify_endorsed(ORG, "op-3", &b.identity(), &endorsement)), "operator_unverified");
        assert_eq!(kind(a.verify_endorsed("org-2", "op-2", &b.identity(), &endorsement)), "operator_unverified");
        assert_eq!(kind(a.verify_endorsed(ORG, "op-2", &c.identity(), &endorsement)), "operator_unverified");
        // A bit flipped in the signature.
        for i in 0..endorsement.len() {
            let mut bad = endorsement;
            bad[i] ^= 1;
            assert_eq!(kind(a.verify_endorsed(ORG, "op-2", &b.identity(), &bad)), "operator_unverified", "byte {i}");
        }
    }
}

both_targets! {
    async fn a_code_typed_in_verifies_the_identity_it_belongs_to() {
        let (a, b) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let code = b.fingerprint(ORG, "op-2").unwrap();
        assert_eq!(code.len(), 24 + 5);
        assert!(code.split('-').all(|group| group.len() == 4));
        assert!(code
            .chars()
            .all(|c| c == '-' || "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c)));
        assert_ne!(code, a.fingerprint(ORG, "op-2").unwrap());

        let from = |entered: &str| VerifiedOperatorKey::from_fingerprint(ORG, "op-2", &b.identity(), entered);
        // As printed, in lower case, without hyphens, with spaces.
        for entered in [
            code.clone(),
            code.to_lowercase(),
            code.replace('-', ""),
            code.replace('-', " "),
            format!("  {code}\n"),
        ] {
            let handle = from(&entered).unwrap();
            assert_eq!((handle.operator_id(), handle.identity()), ("op-2", b.identity()), "{entered:?}");
        }

        // One changed character, a character short, a character long.
        let mut changed: Vec<char> = code.chars().collect();
        changed[0] = if changed[0] == 'A' { 'B' } else { 'A' };
        let changed: String = changed.into_iter().collect();
        let refused = |entered: &str| assert_eq!(kind(from(entered)), "operator_unverified", "{entered}");
        refused(&changed);
        refused(&code[..code.len() - 1]);
        refused(&format!("{code}A"));
        refused("");
        // The code of the same key under another operator id, and another key's code.
        refused(&b.fingerprint(ORG, "op-3").unwrap());
        refused(&b.fingerprint("org-2", "op-2").unwrap());
        refused(&a.fingerprint(ORG, "op-2").unwrap());
        // A code for a key of the wrong shape is not a verification.
        assert_eq!(
            kind(VerifiedOperatorKey::from_fingerprint(ORG, "op-2", &b.identity()[..32], &code)),
            "invalid_argument"
        );
    }
}

/// The inviter tag of the fields of one invite, `op-1` inviting `op-2` in `ORG`.
fn tag_of(
    secret: &[u8],
    org: &str,
    invitee: &str,
    inviter: &str,
    identity: &[u8],
) -> Result<Vec<u8>, navia_wasm::Error> {
    vault::invite_inviter_tag(secret, org, invitee, inviter, identity).map(|tag| tag.to_vec())
}

both_targets! {
    async fn an_invite_tag_names_the_inviter_to_whoever_holds_the_link() {
        let (a, b) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let secret = vault::generate_invite_secret().unwrap();
        let tag = tag_of(&secret[..], ORG, "op-2", "op-1", &a.identity()).unwrap();
        assert_eq!(tag.len(), 32);

        let inviter = VerifiedOperatorKey::from_invite_tag(&secret[..], ORG, "op-2", "op-1", &a.identity(), &tag).unwrap();
        assert_eq!((inviter.org_id(), inviter.operator_id(), inviter.identity()), (ORG, "op-1", a.identity()));
        // The invitee pins the inviter: its endorsement of the handle verifies later.
        let back = b.verify_endorsed(ORG, "op-1", &a.identity(), &b.endorse(&inviter)).unwrap();
        assert_eq!(back.identity(), a.identity());

        // The gateway holds the tag and every public field, and not the secret: another secret,
        // another field or another tag of its own making does not open it.
        let gateway = OperatorKey::generate().unwrap();
        let other = vault::generate_invite_secret().unwrap();
        for (what, secret, org, invitee, inviter_id, identity, tag) in [
            ("another secret", &other[..], ORG, "op-2", "op-1", a.identity(), tag.clone()),
            ("another org", &secret[..], "org-2", "op-2", "op-1", a.identity(), tag.clone()),
            ("another invitee", &secret[..], ORG, "op-3", "op-1", a.identity(), tag.clone()),
            ("another inviter id", &secret[..], ORG, "op-2", "op-9", a.identity(), tag.clone()),
            ("another inviter identity", &secret[..], ORG, "op-2", "op-1", gateway.identity(), tag.clone()),
            ("a tag of the gateway's own", &secret[..], ORG, "op-2", "op-1", gateway.identity(), tag_of(&other[..], ORG, "op-2", "op-1", &gateway.identity()).unwrap()),
            ("an empty tag", &secret[..], ORG, "op-2", "op-1", a.identity(), vec![]),
            ("a short tag", &secret[..], ORG, "op-2", "op-1", a.identity(), tag[..31].to_vec()),
            ("a long tag", &secret[..], ORG, "op-2", "op-1", a.identity(), [&tag[..], &[0u8]].concat()),
        ] {
            let result = VerifiedOperatorKey::from_invite_tag(secret, org, invitee, inviter_id, &identity, &tag);
            assert_eq!(kind(result), "operator_unverified", "{what}");
        }
        for i in 0..tag.len() {
            let mut bad = tag.clone();
            bad[i] ^= 1;
            let result = VerifiedOperatorKey::from_invite_tag(&secret[..], ORG, "op-2", "op-1", &a.identity(), &bad);
            assert_eq!(kind(result), "operator_unverified", "byte {i}");
        }
    }
}

both_targets! {
    async fn an_invite_tag_refuses_input_of_the_wrong_shape() {
        let a = OperatorKey::generate().unwrap();
        let secret = vault::generate_invite_secret().unwrap();
        let long = "x".repeat(vault::MAX_ID_LEN + 1);
        let tag = tag_of(&secret[..], ORG, "op-2", "op-1", &a.identity()).unwrap();
        for (what, secret, org, invitee, inviter, identity) in [
            ("a short secret", &secret[..31], ORG, "op-2", "op-1", &a.identity()[..]),
            ("a long secret", &[0u8; 33][..], ORG, "op-2", "op-1", &a.identity()[..]),
            ("an empty org", &secret[..], "", "op-2", "op-1", &a.identity()[..]),
            ("an empty invitee", &secret[..], ORG, "", "op-1", &a.identity()[..]),
            ("an empty inviter", &secret[..], ORG, "op-2", "", &a.identity()[..]),
            ("a long org", &secret[..], &long[..], "op-2", "op-1", &a.identity()[..]),
            ("a long invitee", &secret[..], ORG, &long[..], "op-1", &a.identity()[..]),
            ("a long inviter", &secret[..], ORG, "op-2", &long[..], &a.identity()[..]),
            ("a short identity", &secret[..], ORG, "op-2", "op-1", &a.identity()[..63]),
            ("an empty identity", &secret[..], ORG, "op-2", "op-1", &[][..]),
        ] {
            assert_eq!(kind(tag_of(secret, org, invitee, inviter, identity)), "invalid_argument", "{what}: make");
            let result = VerifiedOperatorKey::from_invite_tag(secret, org, invitee, inviter, identity, &tag);
            assert_eq!(kind(result), "invalid_argument", "{what}: check");
        }
    }
}

both_targets! {
    async fn an_invite_tag_changes_with_every_bound_field() {
        let (a, b) = (OperatorKey::generate().unwrap(), OperatorKey::generate().unwrap());
        let (secret, other) = (vault::generate_invite_secret().unwrap(), vault::generate_invite_secret().unwrap());
        let base = tag_of(&secret[..], ORG, "op-2", "op-1", &a.identity()).unwrap();
        assert_eq!(base, tag_of(&secret[..], ORG, "op-2", "op-1", &a.identity()).unwrap(), "deterministic");
        let mut seen = vec![base.clone()];
        for (what, tag) in [
            ("the secret", tag_of(&other[..], ORG, "op-2", "op-1", &a.identity())),
            ("the org", tag_of(&secret[..], "org-2", "op-2", "op-1", &a.identity())),
            ("the invitee", tag_of(&secret[..], ORG, "op-3", "op-1", &a.identity())),
            ("the inviter id", tag_of(&secret[..], ORG, "op-2", "op-9", &a.identity())),
            ("the inviter identity", tag_of(&secret[..], ORG, "op-2", "op-1", &b.identity())),
            // The fields are length-prefixed: moving a byte between neighbours is another tag.
            ("the split of org and invitee", tag_of(&secret[..], "org-", "1op-2", "op-1", &a.identity())),
            ("the split of invitee and inviter", tag_of(&secret[..], ORG, "op-", "2op-1", &a.identity())),
        ] {
            let tag = tag.unwrap();
            assert!(!seen.contains(&tag), "{what} leaves the tag as it was");
            seen.push(tag);
        }
    }
}

both_targets! {
    async fn an_invite_auth_token_is_the_links_proof_and_gives_away_nothing_else() {
        let (secret, other) = (vault::generate_invite_secret().unwrap(), vault::generate_invite_secret().unwrap());
        let a = OperatorKey::generate().unwrap();
        let token = vault::invite_auth(&secret[..]).unwrap();
        assert_eq!(token.len(), 32);
        assert_eq!(&token[..], &vault::invite_auth(&secret[..]).unwrap()[..], "deterministic");
        assert_ne!(&token[..], &vault::invite_auth(&other[..]).unwrap()[..], "another secret");
        assert_ne!(&token[..], &secret[..], "not the secret itself");
        let tag = tag_of(&secret[..], ORG, "op-2", "op-1", &a.identity()).unwrap();
        assert_ne!(&token[..], &tag[..], "not the tag");
        for bad in [&secret[..31], &[0u8; 33][..], &[][..]] {
            assert_eq!(kind(vault::invite_auth(bad)), "invalid_argument", "{} bytes", bad.len());
        }
    }
}

both_targets! {
    async fn the_published_invite_vectors_are_reproduced() {
        use sha2::{Digest, Sha256};
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        let doc: serde_json::Value = serde_json::from_str(include_str!("vectors/invite.json")).unwrap();
        let cases = doc["cases"].as_array().unwrap();
        assert!(cases.len() >= 7);
        for case in cases {
            let field = |name: &str| case[name].as_str().unwrap().to_owned();
            let (name, secret, identity) = (field("name"), unhex(&field("secret_hex")), unhex(&field("inviter_identity_hex")));

            let token = vault::invite_auth(&secret).unwrap();
            assert_eq!(hex(&token[..]), field("invite_auth_hex"), "{name}: auth");
            assert_eq!(hex(&Sha256::digest(&token[..])), field("invite_auth_sha256_hex"), "{name}: auth digest");

            let tag = tag_of(&secret, &field("org_id"), &field("invitee_id"), &field("inviter_id"), &identity).unwrap();
            assert_eq!(hex(&tag), field("inviter_tag_hex"), "{name}: tag");
            let handle = VerifiedOperatorKey::from_invite_tag(
                &secret, &field("org_id"), &field("invitee_id"), &field("inviter_id"), &identity, &unhex(&field("inviter_tag_hex")),
            );
            assert_eq!(handle.map(|h| h.identity().to_vec()).unwrap(), identity, "{name}: check");
        }
    }
}

both_targets! {
    async fn a_vault_wrap_opens_for_its_recipient_from_the_sender_it_vouches_for() {
        let s = seats();
        let content = ContentKey::generate().unwrap();
        // The two purposes, each with the fields the caller binds.
        for (purpose, aad) in [
            ("lead-grant", &b"lead-grant\0org-1\0op-2\0\0\0e3"[..]),
            ("thread", b"thread\0org-1\0op-2\0thread-1\0k1\0e3"),
        ] {
            let granted = Vault::generate().unwrap();
            let sealed = granted.seal_content_key(&content, b"ck").unwrap();
            let wrapped = s.rotator.wrap_vault(&granted, &s.recipient_handle, aad).unwrap();
            assert_eq!(wrapped.len(), vault::VAULT_WRAP_LEN, "{purpose}");
            assert_eq!(vault::VAULT_WRAP_LEN, 32 + 12 + 32 + 16 + 64);
            let opened = s.recipient.open_wrap(&s.rotator_giver, aad, &wrapped).unwrap();
            assert!(opened.open_content_key(b"ck", &sealed).is_ok(), "{purpose}: the same key");
            // A fresh ephemeral key each time.
            assert_ne!(wrapped, s.rotator.wrap_vault(&granted, &s.recipient_handle, aad).unwrap());
        }
    }
}

both_targets! {
    async fn a_vault_wrap_from_a_sender_nobody_vouched_for_does_not_open() {
        let s = seats();
        let granted = Vault::generate().unwrap();
        let aad = b"thread\0org-1\0op-2\0thread-1\0k1\0e3";
        let outsider = OperatorKey::generate().unwrap();
        let third = OperatorKey::generate().unwrap();
        let third_handle = third.verified(ORG, "op-3").unwrap();
        let elsewhere = s.rotator.verified("org-2", "op-1").unwrap();
        let third_giver = key_giver(&s.recipient, "op-3", &third, &third_handle);
        let elsewhere_giver = key_giver(&s.recipient, "op-1", &s.rotator, &elsewhere);

        let forged = outsider.wrap_vault(&granted, &s.recipient_handle, aad).unwrap();
        let real = s.rotator.wrap_vault(&granted, &s.recipient_handle, aad).unwrap();
        assert!(s.recipient.open_wrap(&s.rotator_giver, aad, &real).is_ok(), "the precondition");
        for (what, sender, wrapped) in [
            ("a wrap the gateway's key made", &s.rotator_giver, &forged),
            ("a real wrap read as another seat's", &third_giver, &real),
            ("a real wrap read in another organisation", &elsewhere_giver, &real),
        ] {
            unauthenticated(s.recipient.open_wrap(sender, aad, wrapped), what);
        }
        // Wrapped to someone else: the recipient's key does not open it.
        let for_third = s.rotator.wrap_vault(&granted, &third_handle, aad).unwrap();
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &for_third), "a wrap for another recipient");
        // A wrap addressed to the recipient but signed by the outsider: only the vouched sender's
        // signature counts, even if the wrap bytes are the rotator's.
        let mut grafted = real[..vault::WRAP_LEN].to_vec();
        grafted.extend_from_slice(&forged[vault::WRAP_LEN..]);
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &grafted), "a grafted signature");
    }
}

both_targets! {
    async fn a_key_giver_is_only_a_seat_this_key_signed_as_one_and_its_wrap_opens() {
        let s = seats();
        let content = ContentKey::generate().unwrap();
        let granted = Vault::generate().unwrap();
        let sealed = granted.seal_content_key(&content, b"ck").unwrap();
        let aad = b"thread\0org-1\0op-2\0thread-1\0k1\0e3";
        let wrapped = s.rotator.wrap_vault(&granted, &s.recipient_handle, aad).unwrap();

        let trust = s.recipient.trust_key_giver(&s.rotator_handle);
        assert_eq!(trust.len(), vault::SIGNATURE_LEN);
        let giver = s.recipient.verify_key_giver(ORG, "op-1", &s.rotator.identity(), &trust).unwrap();
        assert!(s.recipient.open_wrap(&giver, aad, &wrapped).unwrap().open_content_key(b"ck", &sealed).is_ok());
        assert_ne!(trust, s.recipient.endorse(&s.rotator_handle), "its own kind, not an endorsement");

        let third = OperatorKey::generate().unwrap();
        let stranger = OperatorKey::generate().unwrap();
        let endorsement = s.recipient.endorse(&s.rotator_handle);
        let others_trust = third.trust_key_giver(&s.rotator_handle);
        let strangers_trust = stranger.trust_key_giver(&s.rotator_handle);
        let for_op3 = s.recipient.trust_key_giver(&s.rotator.verified(ORG, "op-3").unwrap());
        let for_org2 = s.recipient.trust_key_giver(&s.rotator.verified("org-2", "op-1").unwrap());
        let mut flipped = trust;
        flipped[0] ^= 1;
        for (what, org, id, identity, signature) in [
            ("an endorsement used as a key giver", ORG, "op-1", s.rotator.identity(), endorsement),
            ("another seat's signature", ORG, "op-1", s.rotator.identity(), others_trust),
            ("a signature of a key nobody holds", ORG, "op-1", s.rotator.identity(), strangers_trust),
            ("a signature for another seat id", ORG, "op-1", s.rotator.identity(), for_op3),
            ("a signature for another organisation", ORG, "op-1", s.rotator.identity(), for_org2),
            ("the signature read for another identity", ORG, "op-1", third.identity(), trust),
            ("a flipped bit", ORG, "op-1", s.rotator.identity(), flipped),
            ("an empty-handed zero signature", ORG, "op-1", s.rotator.identity(), [0u8; vault::SIGNATURE_LEN]),
        ] {
            assert_eq!(kind(s.recipient.verify_key_giver(org, id, &identity, &signature)), "operator_unverified", "{what}");
        }
        assert_eq!(kind(s.recipient.verify_key_giver(ORG, "op-1", &s.rotator.identity(), &trust[..63])), "invalid_argument", "a short signature");
        assert_eq!(kind(s.recipient.verify_key_giver(ORG, "op-1", &s.rotator.identity()[..63], &trust)), "invalid_argument", "a short identity");
        assert_eq!(kind(s.recipient.verify_key_giver("", "op-1", &s.rotator.identity(), &trust)), "invalid_argument", "an empty org");

        // The other direction: a key-giver signature is no endorsement either, so it opens no
        // identity-only handle.
        assert_eq!(kind(s.recipient.verify_endorsed(ORG, "op-1", &s.rotator.identity(), &trust)), "operator_unverified");
        // And the key is the verifier's own: the rotator does not take its own trust for the recipient's.
        assert_eq!(kind(s.rotator.verify_key_giver(ORG, "op-1", &s.rotator.identity(), &trust)), "operator_unverified");
    }
}

both_targets! {
    async fn a_vault_wrap_with_a_tampered_aad_does_not_open() {
        let s = seats();
        let granted = Vault::generate().unwrap();
        let aad = b"thread\0org-1\0op-2\0thread-1\0k1\0e3";
        let wrapped = s.rotator.wrap_vault(&granted, &s.recipient_handle, aad).unwrap();
        // One bound field changed at a time: purpose, org, seat, thread, key id, epoch.
        for changed in [
            &b"lead-grant\0org-1\0op-2\0thread-1\0k1\0e3"[..],
            b"thread\0org-2\0op-2\0thread-1\0k1\0e3",
            b"thread\0org-1\0op-9\0thread-1\0k1\0e3",
            b"thread\0org-1\0op-2\0thread-2\0k1\0e3",
            b"thread\0org-1\0op-2\0thread-1\0k2\0e3",
            b"thread\0org-1\0op-2\0thread-1\0k1\0e4",
            b"",
            &aad[..aad.len() - 1],
        ] {
            unauthenticated(
                s.recipient.open_wrap(&s.rotator_giver, changed, &wrapped),
                &String::from_utf8_lossy(changed),
            );
        }
        let long = vec![0u8; vault::MAX_WRAP_AAD_LEN + 1];
        assert_eq!(kind(s.rotator.wrap_vault(&granted, &s.recipient_handle, &long)), "invalid_argument");
        let longest = vec![0u8; vault::MAX_WRAP_AAD_LEN];
        let at_limit = s.rotator.wrap_vault(&granted, &s.recipient_handle, &longest).unwrap();
        assert!(s.recipient.open_wrap(&s.rotator_giver, &longest, &at_limit).is_ok());
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, &long, &at_limit), "an aad over the limit");
    }
}

both_targets! {
    async fn a_damaged_vault_wrap_does_not_open_and_the_wraps_do_not_stand_in_for_each_other() {
        let s = seats();
        let granted = Vault::generate().unwrap();
        let aad = b"thread\0org-1\0op-2\0thread-1\0k1\0e3";
        let wrapped = s.rotator.wrap_vault(&granted, &s.recipient_handle, aad).unwrap();
        for i in 0..wrapped.len() {
            let mut bad = wrapped.clone();
            bad[i] ^= 1;
            unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &bad), &format!("byte {i}"));
        }
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &wrapped[..wrapped.len() - 1]), "truncated");
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &wrapped[..vault::WRAP_LEN]), "unsigned");
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &[]), "empty");

        // The other wraps, of the same length or padded to it, under any aad.
        let rotation = s.rotator.wrap_rotation(&s.current, &granted, &s.recipient_handle, 2).unwrap();
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &rotation), "a rotation wrap");
        let mut plain = granted.wrap_to(&s.recipient_handle, aad).unwrap();
        plain.extend_from_slice(&[0u8; vault::SIGNATURE_LEN]);
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &plain), "an unsigned wrap");
        unauthenticated(s.recipient.open_rotation(&s.current, ORG, "op-2", &s.rotator_handle, 2, &wrapped), "a vault wrap as a rotation");
        let own = s.recipient.seal_vault(&granted, ORG, "op-2", EPOCH).unwrap();
        let mut padded = own;
        padded.resize(vault::VAULT_WRAP_LEN, 0);
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad, &padded), "an own seal");
    }
}

both_targets! {
    async fn a_child_vault_key_opens_under_its_parent_and_its_aad_only() {
        let (parent, child) = (Vault::generate().unwrap(), Vault::generate().unwrap());
        let content = ContentKey::generate().unwrap();
        let sealed_content = child.seal_content_key(&content, b"tck").unwrap();
        let sealed = parent.seal_child(&child, b"thread-1/k1").unwrap();
        assert_eq!(sealed.len(), 12 + 32 + 16);
        assert_ne!(sealed, parent.seal_child(&child, b"thread-1/k1").unwrap(), "randomised");

        let opened = parent.open_child(b"thread-1/k1", &sealed).unwrap();
        assert!(opened.open_content_key(b"tck", &sealed_content).is_ok(), "the same key");

        for (what, opener, aad, blob) in [
            ("another parent", &Vault::generate().unwrap(), &b"thread-1/k1"[..], &sealed[..]),
            ("another aad", &parent, b"thread-1/k2", &sealed),
            ("an empty aad", &parent, b"", &sealed),
            ("truncated", &parent, b"thread-1/k1", &sealed[..sealed.len() - 1]),
            ("empty", &parent, b"thread-1/k1", &[]),
        ] {
            assert_eq!(opener.open_child(aad, blob).err().expect(what).kind(), "decrypt", "{what}");
        }
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(parent.open_child(b"thread-1/k1", &bad).is_err(), "byte {i}");
        }
        // A child is not the content key sealed under the same parent, and the other way round.
        let sealed_ck = parent.seal_content_key(&content, b"thread-1/k1").unwrap();
        assert!(parent.open_child(b"thread-1/k1", &sealed_ck).is_err());
        assert!(parent.open_content_key(b"thread-1/k1", &sealed).is_err());
    }
}

both_targets! {
    async fn a_handler_holding_one_threads_key_opens_nothing_of_another_thread() {
        let s = seats();
        let org_vault = Vault::generate().unwrap();
        let (tv1, tv2) = (Vault::generate().unwrap(), Vault::generate().unwrap());
        let (tck1, tck2) = (ContentKey::generate().unwrap(), ContentKey::generate().unwrap());
        let tv_sealed = [
            org_vault.seal_child(&tv1, b"thread-1/k1").unwrap(),
            org_vault.seal_child(&tv2, b"thread-2/k1").unwrap(),
        ];
        let tck_sealed = [
            tv1.seal_content_key(&tck1, b"thread-1/k1/tck").unwrap(),
            tv2.seal_content_key(&tck2, b"thread-2/k1/tck").unwrap(),
        ];
        let text2 = tck2.seal(b"thread-2/m1", b"another case").unwrap();

        // The Lead assigns thread 1: the wrap carries TV1 and nothing else.
        let aad = b"thread\0org-1\0op-2\0thread-1\0k1\0e1";
        let wrapped = s.rotator.wrap_vault(&tv1, &s.recipient_handle, aad).unwrap();
        let handler_tv1 = s.recipient.open_wrap(&s.rotator_giver, aad, &wrapped).unwrap();
        let handler_tck1 = handler_tv1.open_content_key(b"thread-1/k1/tck", &tck_sealed[0]).unwrap();
        assert!(handler_tck1.open(b"thread-1/m1", &tck1.seal(b"thread-1/m1", b"mine").unwrap()).is_ok());

        // Thread 2's key and content stay shut: not as a child (the Handler has no parent),
        // not under TV1, and the wrap does not open for thread 2's aad.
        assert!(handler_tv1.open_content_key(b"thread-2/k1/tck", &tck_sealed[1]).is_err());
        assert!(handler_tv1.open_child(b"thread-2/k1", &tv_sealed[1]).is_err());
        assert!(handler_tck1.open(b"thread-2/m1", &text2).is_err());
        let aad2 = b"thread\0org-1\0op-2\0thread-2\0k1\0e1";
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad2, &wrapped), "thread 1's wrap as thread 2's");
        // A rekey appends k2: the old wrap does not open it.
        let aad_k2 = b"thread\0org-1\0op-2\0thread-1\0k2\0e1";
        unauthenticated(s.recipient.open_wrap(&s.rotator_giver, aad_k2, &wrapped), "the old wrap as the next key's");
    }
}

both_targets! {
    async fn a_did_secret_is_bound_to_its_did_key_id_and_vault() {
        use navia_didcomm::secrets::SecretsResolver;
        use navia_wasm::messaging::generate_did;
        use navia_wasm::secrets::SecretStore;

        let ovk = Vault::generate().unwrap();
        let a = generate_did("https://gateway.test/didcomm", &[], &ovk).unwrap();
        let b = generate_did("https://gateway.test/didcomm", &[], &ovk).unwrap();
        assert_eq!(a.sealed_secrets.len(), 2);
        assert_eq!(a.sealed_secrets[0].id, format!("{}#key-1", a.did));

        // Its own secrets open.
        let store = SecretStore::sealed(&ovk, a.sealed_secrets.clone()).unwrap();
        for entry in &a.sealed_secrets {
            let secret = store.get_secret(&entry.id).await.unwrap().expect("held");
            assert_eq!(secret.id, entry.id);
        }
        assert!(store.get_secret("did:peer:2.Vz6other#key-1").await.unwrap().is_none());

        // A sealed secret moved under another DID's key id does not.
        let mut moved = a.sealed_secrets[0].clone();
        moved.id = b.sealed_secrets[0].id.clone();
        let store = SecretStore::sealed(&ovk, vec![moved]).unwrap();
        assert!(store.get_secret(&b.sealed_secrets[0].id).await.is_err());

        // Under another vault, nothing opens.
        let other = Vault::generate().unwrap();
        let store = SecretStore::sealed(&other, a.sealed_secrets.clone()).unwrap();
        assert!(store.get_secret(&a.sealed_secrets[0].id).await.is_err());

        // The sealed form carries no private key in the clear.
        let json = serde_json::to_string(&a.sealed_secrets).unwrap();
        assert!(!json.contains("\"d\""));
        assert!(!json.contains("privateKeyJwk"));
    }
}

both_targets! {
    async fn resealed_secrets_open_under_the_new_vault_and_nowhere_else() {
        use navia_didcomm::secrets::SecretsResolver;
        use navia_wasm::messaging::generate_did;
        use navia_wasm::secrets::{SealedSecret, SecretStore};

        let (old, new) = (Vault::generate().unwrap(), Vault::generate().unwrap());
        let minted = generate_did("https://gateway.test/didcomm", &[], &old).unwrap();
        let json = serde_json::to_string(&minted.sealed_secrets).unwrap();

        let moved_json = old.reseal_secrets(&minted.did, &json, &new).unwrap();
        let moved: Vec<SealedSecret> = serde_json::from_str(&moved_json).unwrap();
        assert_eq!(moved.len(), 2);
        let before = SecretStore::sealed(&old, minted.sealed_secrets.clone()).unwrap();
        let after = SecretStore::sealed(&new, moved.clone()).unwrap();
        for (was, now) in minted.sealed_secrets.iter().zip(&moved) {
            // Same id, same order, a new blob.
            assert_eq!(was.id, now.id);
            assert_ne!(was.sealed, now.sealed);
            // The secret under the new key is the one that was under the old.
            let first = before.get_secret(&was.id).await.unwrap().expect("held");
            let second = after.get_secret(&now.id).await.unwrap().expect("held");
            assert_eq!(first.id, second.id);
            assert_eq!(
                serde_json::to_string(&first).unwrap(),
                serde_json::to_string(&second).unwrap()
            );
        }
        // It opens nowhere else: not under the old key, not under a third.
        let still_old = SecretStore::sealed(&old, moved.clone()).unwrap();
        assert!(still_old.get_secret(&moved[0].id).await.is_err());
        let third = SecretStore::sealed(&Vault::generate().unwrap(), moved).unwrap();
        assert!(third.get_secret(&minted.sealed_secrets[0].id).await.is_err());

        // And back: the moved blobs move again, and an empty array is an empty array.
        let back = new.reseal_secrets(&minted.did, &moved_json, &old).unwrap();
        let back: Vec<SealedSecret> = serde_json::from_str(&back).unwrap();
        let store = SecretStore::sealed(&old, back).unwrap();
        assert!(store.get_secret(&minted.sealed_secrets[1].id).await.is_ok());
        assert_eq!(old.reseal_secrets(&minted.did, "[]", &new).unwrap(), "[]");
    }
}

both_targets! {
    async fn a_reseal_that_does_not_open_returns_nothing_and_says_decrypt() {
        use navia_wasm::messaging::generate_did;
        use navia_wasm::secrets::SealedSecret;

        let (old, new) = (Vault::generate().unwrap(), Vault::generate().unwrap());
        let a = generate_did("https://gateway.test/didcomm", &[], &old).unwrap();
        let b = generate_did("https://gateway.test/didcomm", &[], &old).unwrap();
        let json = serde_json::to_string(&a.sealed_secrets).unwrap();
        assert!(old.reseal_secrets(&a.did, &json, &new).is_ok(), "the precondition");
        let decrypt = |from: &Vault, did: &str, json: &str| {
            assert_eq!(kind(from.reseal_secrets(did, json, &new)), "decrypt", "{json}");
        };

        // The AAD is `did || 0x00 || kid`: another DID, or a kid that is not the blob's.
        decrypt(&old, &b.did, &json);
        decrypt(&old, "", &json);
        let mut swapped = a.sealed_secrets.clone();
        swapped.swap(0, 1);
        let (id0, id1) = (swapped[0].id.clone(), swapped[1].id.clone());
        swapped[0].id = id1;
        swapped[1].id = id0;
        decrypt(&old, &a.did, &serde_json::to_string(&swapped).unwrap());
        let mut moved = a.sealed_secrets.clone();
        moved[0].id = b.sealed_secrets[0].id.clone();
        decrypt(&old, &b.did, &serde_json::to_string(&moved).unwrap());
        // Another vault key, a tampered blob, a blob that is not base64url.
        decrypt(&Vault::generate().unwrap(), &a.did, &json);
        let mut tampered: Vec<SealedSecret> = a.sealed_secrets.clone();
        let mut bytes = tampered[1].sealed.clone().into_bytes();
        bytes[10] = if bytes[10] == b'A' { b'B' } else { b'A' };
        tampered[1].sealed = String::from_utf8(bytes).unwrap();
        decrypt(&old, &a.did, &serde_json::to_string(&tampered).unwrap());
        tampered[1].sealed = "not base64url!".to_owned();
        decrypt(&old, &a.did, &serde_json::to_string(&tampered).unwrap());
        tampered[1].sealed = String::new();
        decrypt(&old, &a.did, &serde_json::to_string(&tampered).unwrap());
        // One bad entry among good ones fails the whole call.
        let mut mixed = a.sealed_secrets.clone();
        mixed.push(b.sealed_secrets[0].clone());
        decrypt(&old, &a.did, &serde_json::to_string(&mixed).unwrap());

        // What is not a call about secrets at all.
        for input in ["", "{}", "[1]", "[{\"id\": \"x\"}]", "null"] {
            assert_eq!(kind(old.reseal_secrets(&a.did, input, &new)), "malformed", "{input}");
        }
        let many = vec![a.sealed_secrets[0].clone(); navia_wasm::secrets::MAX_SEALED_SECRETS + 1];
        assert_eq!(
            kind(old.reseal_secrets(&a.did, &serde_json::to_string(&many).unwrap(), &new)),
            "invalid_argument"
        );
    }
}

both_targets! {
    async fn a_reseal_returns_only_sealed_blobs_never_a_secret() {
        use navia_wasm::messaging::generate_did;

        let (old, new) = (Vault::generate().unwrap(), Vault::generate().unwrap());
        let minted = generate_did("https://gateway.test/didcomm", &[], &old).unwrap();
        let json = serde_json::to_string(&minted.sealed_secrets).unwrap();
        let out = old.reseal_secrets(&minted.did, &json, &new).unwrap();
        // The output is exactly an array of `{id, sealed}`: no other member, so no place for a key.
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        for entry in parsed.as_array().unwrap() {
            let mut members: Vec<&str> = entry.as_object().unwrap().keys().map(String::as_str).collect();
            members.sort_unstable();
            assert_eq!(members, ["id", "sealed"]);
        }
        // Nothing of a JWK in it, and nothing of the plaintext: the secret opened under the old
        // key does not appear in the output, encoded either way.
        for needle in ["\"d\"", "privateKeyJwk", "\"crv\"", "\"kty\""] {
            assert!(!out.contains(needle), "{needle}");
        }
    }
}

both_targets! {
    async fn a_store_takes_one_dids_secrets_and_few() {
        use navia_wasm::messaging::generate_did;
        use navia_wasm::secrets::{SecretStore, MAX_SEALED_SECRETS};

        let ovk = Vault::generate().unwrap();
        let a = generate_did("https://gateway.test/didcomm", &[], &ovk).unwrap();
        let b = generate_did("https://gateway.test/didcomm", &[], &ovk).unwrap();

        // Two DIDs in one store: navia-didcomm would refuse any frame addressed to both.
        let mixed = vec![a.sealed_secrets[0].clone(), b.sealed_secrets[1].clone()];
        assert_eq!(SecretStore::sealed(&ovk, mixed).err().unwrap().kind(), "invalid_argument");

        let many = vec![a.sealed_secrets[0].clone(); MAX_SEALED_SECRETS + 1];
        assert_eq!(SecretStore::sealed(&ovk, many).err().unwrap().kind(), "invalid_argument");
        assert!(SecretStore::sealed(&ovk, a.sealed_secrets.clone()).is_ok());
        assert!(SecretStore::sealed(&ovk, Vec::new()).is_ok());
    }
}
