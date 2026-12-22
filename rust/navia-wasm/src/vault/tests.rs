use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::Result;

use super::statement::{
    build_epoch_statement, build_inviter_tag_statement, build_rotation_statement,
    build_vault_wrap_statement, fingerprint_of, invite_signing_key, statement, KIND_CLAIM,
    KIND_ENDORSE, KIND_FINGERPRINT, KIND_GRANT, KIND_INVITER, KIND_KEY_GIVER, KIND_OWN_VAULT,
    KIND_ROTATION, KIND_VAULT_WRAP,
};
use super::*;

#[test]
fn aes_gcm_matches_a_published_test_vector() {
    // NIST SP 800-38D / the AES-GCM spec's test case 16 (256-bit key, 96-bit IV, AAD).
    let key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let nonce: [u8; NONCE_LEN] = hex("cafebabefacedbaddecaf888").try_into().unwrap();
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plaintext = hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let key: Key = Zeroizing::new(key.try_into().unwrap());
    let sealed = seal_with_nonce(&key, &aad, &plaintext, nonce).unwrap();
    let expected_ct = hex(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    );
    let expected_tag = hex("76fc6ece0f4e1768cddf8853bb2d551b");
    assert_eq!(&sealed[..NONCE_LEN], &nonce);
    assert_eq!(&sealed[NONCE_LEN..sealed.len() - TAG_LEN], &expected_ct[..]);
    assert_eq!(&sealed[sealed.len() - TAG_LEN..], &expected_tag[..]);
    assert_eq!(&open_with(&key, &aad, &sealed).unwrap()[..], &plaintext[..]);
}

#[test]
fn hkdf_matches_rfc_5869_test_case_1() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 42];
    hkdf.expand(&info, &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// The vectors below were computed outside these crates: HKDF, SHA-256, the statement layout
// and base32 with Python's hmac and hashlib, the keys and signatures with OpenSSL 3.6.3
// (`pkey`, `pkeyutl -sign -rawin`, with PKCS#8 prefixes `302e020100300506032b657004220420`
// for an Ed25519 seed and `302e020100300506032b656e04220420` for an X25519 scalar). The
// pipeline reproduced RFC 5869 test case 3, RFC 7748 section 6.1 (Alice) and RFC 8032 test 2.

const ORG: &str = "org-1";
const IDENTITY_A: &str = "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a2097bf1269737c1db7332492fa3eb9fdeaf6b635f24229e0bf1aacd89c494e7c33c";
const IDENTITY_B: &str = "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d5957dffdc9b4df2c319239d78b61e152ae9e37ae70d41b3584590db217a84076d8";

/// Operator A: the X25519 secret `01` x 32.
fn operator_a() -> OperatorKey {
    OperatorKey::from_secret_bytes(Zeroizing::new([1u8; KEY_LEN])).unwrap()
}

/// Operator B: the X25519 secret `02` x 32.
fn operator_b() -> OperatorKey {
    OperatorKey::from_secret_bytes(Zeroizing::new([2u8; KEY_LEN])).unwrap()
}

#[test]
fn the_signing_seed_and_identity_of_two_fixed_operators_match_independent_computations() {
    let (a, b) = (operator_a(), operator_b());
    let seed = |operator: &OperatorKey| {
        let scalar = operator.secret.to_bytes();
        hkdf32(&scalar, &[INFO_OPERATOR_SIGN]).unwrap()
    };
    assert_eq!(
        to_hex(&seed(&a)[..]),
        "4f97d38faca56098d92805a80ce65d59b3bd252d51f362b028420b13bf887ab2"
    );
    assert_eq!(
        to_hex(&seed(&b)[..]),
        "0f8341ae995bfb30b78fb0e2aa5fce4664fdddce4552db582b5271e64e146460"
    );
    assert_eq!(to_hex(&a.identity()), IDENTITY_A);
    assert_eq!(to_hex(&b.identity()), IDENTITY_B);
}

#[test]
fn the_statement_and_the_fingerprints_match_independent_computations() {
    let b = operator_b();
    let message = statement(KIND_FINGERPRINT, ORG, "op-2", &b.identity()).unwrap();
    assert_eq!(
        to_hex(&message),
        format!(
            "{}{}",
            "6e79782d6f72672d7765622f6f702d617574682f763100040005\
             6f72672d3100046f702d32",
            IDENTITY_B
        )
    );
    assert_eq!(
        operator_a().fingerprint(ORG, "op-1").unwrap(),
        "K4KE-1Z8W-2BEF-P0D9-XWGE-45JH"
    );
    assert_eq!(
        b.fingerprint(ORG, "op-2").unwrap(),
        "NX71-CE82-MAA7-RVYR-WQ2W-QX9S"
    );
}

#[test]
fn a_typed_code_is_folded_to_the_alphabet_before_it_is_compared() {
    // A's code has a 0 and a 1: "K4KE-1Z8W-2BEF-P0D9-XWGE-45JH".
    let a = operator_a();
    for entered in [
        "K4KE-1Z8W-2BEF-P0D9-XWGE-45JH",
        "k4ke-1z8w-2bef-p0d9-xwge-45jh",
        "K4KE1Z8W2BEFP0D9XWGE45JH",
        "K4KE 1Z8W 2BEF P0D9 XWGE 45JH",
        "K4KE-IZ8W-2BEF-P0D9-XWGE-45JH",
        "K4KE-LZ8W-2BEF-P0D9-XWGE-45JH",
        "k4ke-lz8w-2bef-pod9-xwge-45jh",
    ] {
        assert!(
            VerifiedOperatorKey::from_fingerprint(ORG, "op-1", &a.identity(), entered).is_ok(),
            "{entered}"
        );
    }
    // U is not in the alphabet and is not folded to anything.
    let result = VerifiedOperatorKey::from_fingerprint(
        ORG,
        "op-1",
        &a.identity(),
        "K4KE-1Z8W-2BEF-P0D9-XWGE-45JU",
    );
    assert_eq!(result.err().map(|e| e.kind()), Some("operator_unverified"));
}

#[test]
fn the_signatures_match_independent_computations() {
    let (a, b) = (operator_a(), operator_b());
    let secret = [7u8; KEY_LEN];

    let invite = invite_signing_key(&secret).unwrap();
    assert_eq!(
        to_hex(&hkdf32(&secret, &[INFO_INVITE_SIGN]).unwrap()[..]),
        "6c8a3e6ed1525ae6ec6dc0eb6560e8182ab24733df05073c1894a38599ddedca"
    );
    assert_eq!(
        to_hex(invite.verifying_key().as_bytes()),
        "eb0987263f059bc9d7f5884c5c4e84a5e9857a03050d216b9f419f7544f40132"
    );

    let grant = a.grant_invite(ORG, "op-2", &secret).unwrap();
    assert_eq!(
        to_hex(&grant),
        "eb0987263f059bc9d7f5884c5c4e84a5e9857a03050d216b9f419f7544f40132\
         aeadfe860e3ad55ca57029f5fb6abc041617a1d4608fe8abfa669993e0a7e682\
         60310ab7bbca03f3d177aedc921f36c700f9cc75aae8fc0661a5e291efa44c0e"
    );
    let claim = b.claim_invite(ORG, "op-2", &secret).unwrap();
    assert_eq!(
        to_hex(&claim),
        "818f1faab9003ecec86d6cf963ede9839fb2aede843c51c6e29333b311d40fa3\
         837cf84406b7e9e1c600095a2ed5f67ab9568ba408343e3e69d127c7a263270d"
    );
    let handle = a
        .verify_invited(ORG, "op-2", &b.identity(), &grant, &claim)
        .unwrap();
    assert_eq!(
        to_hex(&a.endorse(&handle)),
        "356331536ea4798b93c46b2a252f6cc5b0ecfb21f1f159a24a3ee781f6c21c1c\
         2768a6bc2e6244e1ffb5ebefb484e1357e5889f69612bab66edab8435acd710c"
    );
}

#[test]
fn ed25519_matches_rfc_8032_test_2() {
    let seed: [u8; 32] = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        .try_into()
        .unwrap();
    let signature = SigningKey::from_bytes(&seed).sign(&[0x72]);
    assert_eq!(
        to_hex(&signature.to_bytes()),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    );
}

#[test]
fn a_neutral_signing_key_is_refused_by_every_constructor() {
    let (a, b) = (operator_a(), operator_b());
    let secret = [7u8; KEY_LEN];
    let mut neutral = b.identity();
    neutral[KEY_LEN..].fill(0);
    neutral[KEY_LEN] = 1; // y = 1, x = 0: the neutral element of the curve
    let (grant, claim) = (
        a.grant_invite(ORG, "op-2", &secret).unwrap(),
        b.claim_invite(ORG, "op-2", &secret).unwrap(),
    );
    let refused = |result: Result<VerifiedOperatorKey>| {
        assert_eq!(result.err().unwrap().kind(), "invalid_argument");
    };
    refused(a.verify_invited(ORG, "op-2", &neutral, &grant, &claim));
    refused(a.verify_endorsed(ORG, "op-2", &neutral, &[0u8; SIGNATURE_LEN]));
    refused(VerifiedOperatorKey::from_fingerprint(
        ORG,
        "op-2",
        &neutral,
        "NX71-CE82-MAA7-RVYR-WQ2W-QX9S",
    ));
    refused(VerifiedOperatorKey::from_invite_tag(
        &secret,
        ORG,
        "op-2",
        "op-1",
        &neutral,
        &[0u8; KEY_LEN],
    ));
    assert_eq!(
        invite_inviter_tag(&secret, ORG, "op-2", "op-1", &neutral)
            .err()
            .unwrap()
            .kind(),
        "invalid_argument"
    );
}

#[test]
fn a_zero_x25519_half_gets_a_handle_by_its_code_but_is_never_wrapped_to() {
    let b = operator_b();
    let mut zero_x = b.identity();
    zero_x[..KEY_LEN].fill(0);
    let code = fingerprint_of(ORG, "op-2", &zero_x).unwrap();
    let handle = VerifiedOperatorKey::from_fingerprint(ORG, "op-2", &zero_x, &code).unwrap();
    let ovk = Vault::generate().unwrap();
    assert_eq!(
        ovk.wrap_to(&handle, b"aad").unwrap_err().kind(),
        "invalid_argument"
    );
}

#[test]
fn the_own_vault_key_statement_and_seal_match_independent_computations() {
    // Python's hmac and hashlib for the HKDF (checked against RFC 5869 test case 3), the
    // statement laid out by hand from the module doc, and the blob with an AES-256-GCM of
    // OpenSSL's (`cryptography` 48), under the nonce `000102..0b`, the OVK `03` x 32 and the
    // epoch 0x01020304, which pins the byte order.
    let a = operator_a();
    assert_eq!(
        to_hex(&a.own_vault_key().unwrap()[..]),
        "70ecdcb3a2b45d521bfdad4802f7d76828dcf5a313cf7ccc5456ae1ef302d597"
    );
    let aad = build_epoch_statement(KIND_OWN_VAULT, ORG, "op-1", &a.identity(), 0x0102_0304);
    assert_eq!(
        to_hex(&aad),
        format!(
            "{}{}{}",
            "6e79782d6f72672d7765622f6f702d617574682f763100070005\
             6f72672d3100046f702d31",
            IDENTITY_A,
            "01020304"
        )
    );
    let nonce: [u8; NONCE_LEN] = hex("000102030405060708090a0b").try_into().unwrap();
    let ovk = Vault(Zeroizing::new([3u8; KEY_LEN]));
    let mut sealed = 0x0102_0304u32.to_be_bytes().to_vec();
    sealed.extend(seal_with_nonce(&a.own_vault_key().unwrap(), &aad, &ovk.0[..], nonce).unwrap());
    assert_eq!(sealed.len(), OWN_VAULT_LEN);
    assert_eq!(
        to_hex(&sealed),
        "01020304000102030405060708090a0b75c452d6be6f3eb2cb9dba95795a933d33da4bbf6bfbf1a741\
         844c75290e0896ea93040130b1807af7966c1eea2fb981"
    );
    let opened = a.open_vault(ORG, "op-1", 0x0102_0304, &sealed).unwrap();
    assert_eq!(opened.0[..], ovk.0[..]);
}

#[test]
fn the_inviter_tag_and_vault_wrap_statements_match_independent_computations() {
    // The same tools as above. The tag statement is kind 0x05 over (org-1, invitee op-2) with the
    // body u16be(len("op-1")) || "op-1" || identity A; the wrap statement is kind 0x09 over org-1
    // with the recipient B, the sender A and u32be(len("aad")) || "aad".
    assert_eq!(
        to_hex(&build_inviter_tag_statement(ORG, "op-2", "op-1", &hex(IDENTITY_A).try_into().unwrap())),
        "6e79782d6f72672d7765622f6f702d617574682f7631000500056f72672d3100046f702d3200046f702d31a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a2097bf1269737c1db7332492fa3eb9fdeaf6b635f24229e0bf1aacd89c494e7c33c"
    );
    assert_eq!(
        to_hex(&build_vault_wrap_statement(
            ORG,
            &hex(IDENTITY_B).try_into().unwrap(),
            &hex(IDENTITY_A).try_into().unwrap(),
            b"aad"
        )),
        "6e79782d6f72672d7765622f6f702d617574682f7631000900056f72672d31ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d5957dffdc9b4df2c319239d78b61e152ae9e37ae70d41b3584590db217a84076d8a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a2097bf1269737c1db7332492fa3eb9fdeaf6b635f24229e0bf1aacd89c494e7c33c00000003616164"
    );
}

#[test]
fn the_own_vault_key_is_independent_of_the_signing_seed() {
    let a = operator_a();
    let scalar = a.secret.to_bytes();
    assert_ne!(
        a.own_vault_key().unwrap()[..],
        hkdf32(&scalar, &[INFO_OPERATOR_SIGN]).unwrap()[..]
    );
}

#[test]
fn statement_kind_0x06_stays_unused_and_every_kind_is_in_the_list() {
    // The module doc reserves 0x06. No live constant is allowed to take it, and a new kind has
    // to be added to the list of `statements_keep_the_ids_apart` to pass here.
    let source = include_str!("statement.rs");
    let kinds: Vec<&str> = source
        .lines()
        .filter(|line| line.contains("const KIND_"))
        .collect();
    assert_eq!(kinds.len(), 9, "{kinds:?}");
    assert!(kinds.iter().all(|line| !line.contains("0x06")), "{kinds:?}");
    let mut values: Vec<u8> = [
        KIND_GRANT,
        KIND_CLAIM,
        KIND_ENDORSE,
        KIND_FINGERPRINT,
        KIND_INVITER,
        KIND_OWN_VAULT,
        KIND_ROTATION,
        KIND_VAULT_WRAP,
        KIND_KEY_GIVER,
    ]
    .to_vec();
    assert!(!values.contains(&0x06));
    values.sort_unstable();
    values.dedup();
    assert_eq!(
        values,
        [0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0x08, 0x09, 0x0A]
    );
}

#[test]
fn the_rotation_statement_and_wrap_match_independent_computations() {
    // Python's hmac and hashlib for the HKDF (checked against RFC 5869), `cryptography` 48 for
    // X25519, AES-256-GCM and Ed25519. Rotator: operator A as `op-1`; recipient: operator B as
    // `op-2`, both in `org-1`; epoch 2; the outgoing OVK `04` x 32; the new OVK `05` x 32; the
    // ephemeral secret `09` x 32 and the nonce `000102..0b`.
    let (a, b) = (operator_a(), operator_b());
    let old = Vault(Zeroizing::new([4u8; KEY_LEN]));
    let link = "e6199ec52b9436035cc81008800e721092bb0f64bea475dcbec74a57dbeff4a3";
    assert_eq!(to_hex(&old.rotation_link().unwrap()[..]), link);
    let statement_hex = format!(
        "{}{}{}{}{}",
        "6e79782d6f72672d7765622f6f702d617574682f763100080005\
         6f72672d3100046f702d32",
        IDENTITY_B,
        IDENTITY_A,
        "00000002",
        link
    );
    let aad = build_rotation_statement(
        "org-1",
        "op-2",
        &b.identity(),
        &a.identity(),
        2,
        &old.rotation_link().unwrap(),
    );
    assert_eq!(to_hex(&aad), statement_hex);

    let wrap = hex(
        "57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d421\
         000102030405060708090a0b40b2d7e57314b28acde96ec3b5f31d493636a72b\
         36699c38524502d67d0572d3a45d53138303c63550df31744dd6f878",
    );
    let signature = hex(
        "1b445debcffe5116364a8c2b14bb12631a8305beba51e26e47a7eb924b43572c\
         9bbcdc965361cf7f1e050d49dc33c322f856bdb59d1b19fc84abb4bcb858b30e",
    );
    assert_eq!(wrap.len(), WRAP_LEN);
    // A's signature over the statement and the wrap is the independent one.
    let mut message = aad.clone();
    message.extend_from_slice(&wrap);
    assert_eq!(a.signing.sign(&message).to_bytes()[..], signature[..]);

    // And the independent wrap opens under B, from A, at epoch 2, and only there.
    let mut full = wrap.clone();
    full.extend_from_slice(&signature);
    assert_eq!(full.len(), ROTATION_WRAP_LEN);
    let from_a = a.verified(ORG, "op-1").unwrap();
    let opened = b
        .open_rotation(&old, ORG, "op-2", &from_a, 2, &full)
        .unwrap();
    assert_eq!(opened.0[..], [5u8; KEY_LEN][..]);
    for epoch in [1, 3] {
        assert_eq!(
            b.open_rotation(&old, ORG, "op-2", &from_a, epoch, &full)
                .err()
                .map(|e| e.kind()),
            Some("vault_unauthenticated")
        );
    }
    // Another outgoing OVK, such as the new one a removed seat could not know, does not open.
    let other = Vault(Zeroizing::new([5u8; KEY_LEN]));
    assert_eq!(
        b.open_rotation(&other, ORG, "op-2", &from_a, 2, &full)
            .err()
            .map(|e| e.kind()),
        Some("vault_unauthenticated")
    );
    // The docs quote the same bytes and lengths.
    let api = include_str!("../../API.md");
    assert!(
        api.contains(&to_hex(&signature)),
        "API.md quotes another signature"
    );
    assert!(
        api.contains(&to_hex(&wrap[..8])),
        "API.md quotes another wrap"
    );
    assert!(api.contains(&format!("{ROTATION_WRAP_LEN} bytes")));
    assert!(api.contains(&format!("{WRAP_LEN} bytes")));
    // The private open of the wrap alone, under its statement, is the same key.
    assert_eq!(
        b.open_wrapped(&aad, &wrap).unwrap().0[..],
        [5u8; KEY_LEN][..]
    );
    assert!(b.open_wrapped(b"aad", &wrap).is_err());
    assert!(
        b.open_wrapped(&aad, &full).is_err(),
        "a signed wrap is not a bare one"
    );
    assert!(a.open_wrapped(&aad, &wrap).is_err());
}

#[test]
fn a_signature_that_checks_over_a_wrap_that_does_not_open_is_still_refused() {
    // The last arm of `open_rotation`: the rotator's signature is good, the AEAD is not. Only
    // the rotator's own key can make such a blob, so the test signs it by hand: a wrap made for
    // another recipient and a wrap made under the wrong associated data, each correctly signed
    // over the statement.
    let (a, b, c) = (operator_a(), operator_b(), OperatorKey::generate().unwrap());
    let from_a = a.verified(ORG, "op-1").unwrap();
    let vault = Vault::generate().unwrap();
    let old = Vault::generate().unwrap();
    let aad = build_rotation_statement(
        ORG,
        "op-2",
        &b.identity(),
        &a.identity(),
        2,
        &old.rotation_link().unwrap(),
    );
    let sign = |wrap: &[u8]| {
        let mut message = aad.clone();
        message.extend_from_slice(wrap);
        let mut out = wrap.to_vec();
        out.extend_from_slice(&a.signing.sign(&message).to_bytes());
        out
    };
    let good = sign(
        &vault
            .wrap_to(&b.verified(ORG, "op-2").unwrap(), &aad)
            .unwrap(),
    );
    assert!(
        b.open_rotation(&old, ORG, "op-2", &from_a, 2, &good)
            .is_ok(),
        "the precondition"
    );
    for (what, wrap) in [
        (
            "another recipient",
            vault
                .wrap_to(&c.verified(ORG, "op-2").unwrap(), &aad)
                .unwrap(),
        ),
        (
            "another aad",
            vault
                .wrap_to(&b.verified(ORG, "op-2").unwrap(), b"aad")
                .unwrap(),
        ),
    ] {
        assert_eq!(
            b.open_rotation(&old, ORG, "op-2", &from_a, 2, &sign(&wrap))
                .err()
                .map(|e| e.kind()),
            Some("vault_unauthenticated"),
            "{what}"
        );
    }
}

#[test]
fn a_rotation_is_never_wrapped_to_a_low_order_key() {
    let (a, b) = (operator_a(), operator_b());
    let mut zero_x = b.identity();
    zero_x[..KEY_LEN].fill(0);
    let code = fingerprint_of(ORG, "op-2", &zero_x).unwrap();
    let handle = VerifiedOperatorKey::from_fingerprint(ORG, "op-2", &zero_x, &code).unwrap();
    let vault = Vault::generate().unwrap();
    assert_eq!(
        a.wrap_rotation(&vault, &vault, &handle, 2)
            .unwrap_err()
            .kind(),
        "invalid_argument"
    );
}

#[test]
fn a_wrap_to_has_its_frozen_layout_and_opens_only_under_its_aad() {
    // `wrap_to` has no public opener; the private one is what `open_rotation` uses.
    let (a, b) = (operator_a(), operator_b());
    let vault = Vault::generate().unwrap();
    let handle = b.verified(ORG, "op-2").unwrap();
    let wrapped = vault.wrap_to(&handle, b"aad").unwrap();
    assert_eq!(wrapped.len(), WRAP_LEN);
    assert_eq!(WRAP_LEN, 32 + 12 + 32 + 16);
    assert_eq!(b.open_wrapped(b"aad", &wrapped).unwrap().0[..], vault.0[..]);
    assert!(b.open_wrapped(b"other", &wrapped).is_err());
    assert!(a.open_wrapped(b"aad", &wrapped).is_err());
    for i in 0..wrapped.len() {
        let mut bad = wrapped.clone();
        bad[i] ^= 1;
        assert!(b.open_wrapped(b"aad", &bad).is_err(), "byte {i}");
    }
    assert!(b
        .open_wrapped(b"aad", &wrapped[..wrapped.len() - 1])
        .is_err());
    assert!(b.open_wrapped(b"aad", &[]).is_err());
    // A low-order ephemeral point is refused, not opened under a constant key.
    let mut low_order = wrapped.clone();
    low_order[..KEY_LEN].fill(0);
    assert!(b.open_wrapped(b"aad", &low_order).is_err());
}

#[test]
fn statements_keep_the_ids_apart() {
    // ("ab", "c") and ("a", "bc") would collide without the lengths.
    let one = statement(KIND_GRANT, "ab", "c", b"x").unwrap();
    let other = statement(KIND_GRANT, "a", "bc", b"x").unwrap();
    assert_ne!(one, other);
    // Each kind has its own bytes.
    assert_ne!(
        statement(KIND_GRANT, "a", "b", b"x").unwrap(),
        statement(KIND_ENDORSE, "a", "b", b"x").unwrap()
    );
    assert_ne!(
        statement(KIND_KEY_GIVER, "a", "b", b"x").unwrap(),
        statement(KIND_ENDORSE, "a", "b", b"x").unwrap()
    );
    let kinds = [
        KIND_GRANT,
        KIND_CLAIM,
        KIND_ENDORSE,
        KIND_FINGERPRINT,
        KIND_INVITER,
        KIND_OWN_VAULT,
        KIND_ROTATION,
        KIND_VAULT_WRAP,
        KIND_KEY_GIVER,
    ];
    for (i, one) in kinds.iter().enumerate() {
        for other in &kinds[i + 1..] {
            assert_ne!(
                statement(*one, "a", "b", b"x").unwrap(),
                statement(*other, "a", "b", b"x").unwrap()
            );
        }
    }
    assert_eq!(
        statement(KIND_GRANT, "", "b", b"").unwrap_err().kind(),
        "invalid_argument"
    );
    assert_eq!(
        statement(KIND_GRANT, "a", &"x".repeat(MAX_ID_LEN + 1), b"")
            .unwrap_err()
            .kind(),
        "invalid_argument"
    );
    assert!(statement(KIND_GRANT, "a", &"x".repeat(MAX_ID_LEN), b"").is_ok());
}

#[test]
fn the_published_key_giver_vectors_are_reproduced_and_stay_apart_from_endorsements() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/key_giver.json")).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 2);
    for case in cases {
        let field = |name: &str| hex(case[name].as_str().unwrap());
        let text = |name: &str| case[name].as_str().unwrap().to_owned();
        let name = text("name");
        let secret: [u8; KEY_LEN] = field("signer_secret_hex").try_into().unwrap();
        let signer = OperatorKey::from_secret_bytes(Zeroizing::new(secret)).unwrap();
        assert_eq!(
            signer.identity().to_vec(),
            field("signer_identity_hex"),
            "{name}"
        );
        let (org, seat, identity) = (text("org_id"), text("operator_id"), field("identity_hex"));

        assert_eq!(
            statement(KIND_KEY_GIVER, &org, &seat, &identity).unwrap(),
            field("statement_hex"),
            "{name}: statement"
        );
        let handle = VerifiedOperatorKey::new(&org, &seat, &identity).unwrap();
        let signature = signer.trust_key_giver(&handle);
        assert_eq!(
            signature.to_vec(),
            field("signature_hex"),
            "{name}: signature"
        );
        let giver = signer
            .verify_key_giver(&org, &seat, &identity, &field("signature_hex"))
            .unwrap();
        assert_eq!(giver.operator_id(), seat, "{name}");
        assert_eq!(giver.identity().to_vec(), identity, "{name}");

        assert_eq!(
            signer.endorse(&handle).to_vec(),
            field("endorsement_hex"),
            "{name}: endorsement"
        );
        assert_ne!(field("endorsement_hex"), field("signature_hex"), "{name}");
        let as_endorsement =
            signer.verify_endorsed(&org, &seat, &identity, &field("signature_hex"));
        assert_eq!(
            as_endorsement.err().map(|e| e.kind()),
            Some("operator_unverified"),
            "{name}"
        );
        let as_key_giver =
            signer.verify_key_giver(&org, &seat, &identity, &field("endorsement_hex"));
        assert_eq!(
            as_key_giver.err().map(|e| e.kind()),
            Some("operator_unverified"),
            "{name}"
        );
    }
}
