//! RFC 9578 appendix A.2 (token type 2 end to end), the keys document's signature rules and its
//! canonical form against the shared directory vector.

use std::collections::VecDeque;
use std::convert::Infallible;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use blind_rsa_signatures::reexports::rsa::rand_core::{TryCryptoRng, TryRng};
use blind_rsa_signatures::SecretKeySha384PSSDeterministic as SecretKey;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::keys::{check_signature, signing_input};
use super::tokens::{blind_items, finalize_items, TokenKey};
use super::*;

/// 2026-12-07T00:00:00Z: after the vector document is signed, before it expires.
const NOW: i64 = 1_796_601_600;
/// The first use: the app holds no document yet.
const NO_MIN: u64 = 0;
/// 2027-02-01T00:00:00Z, the `expires_at` of the vector document.
const EXPIRES: i64 = 1_801_440_000;

/// A mutation of a keys document.
type Change = fn(&mut Value);

const ISSUE: &str = include_str!("../../../tests/fixtures/pay/issue.json");
const RFC: &str = include_str!("../../../tests/fixtures/pay/rfc_vectors.json");
const DIRECTORY: &str = include_str!("../../../tests/fixtures/pay/directory_fixture.json");

/// Plays back fixed bytes, so the client's nonce, salt and blind can be checked against a vector.
struct Scripted(VecDeque<u8>);

impl TryRng for Scripted {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("blinding draws bytes only")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("blinding draws bytes only")
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        dest.fill_with(|| self.0.pop_front().expect("the script has enough bytes"));
        Ok(())
    }
}

impl TryCryptoRng for Scripted {}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture is JSON")
}

fn bytes(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().expect("member is present")).expect("hex")
}

fn test_signer() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

/// The vector's keys document, signed again with a key of ours after `change`.
fn signed_with(change: impl FnOnce(&mut Value)) -> String {
    let mut document = json_of(ISSUE)["keys_document"].clone();
    change(&mut document);
    document.as_object_mut().expect("object").remove("sig");
    let signature = test_signer().sign(&signing_input(&document).expect("canonical"));
    document["sig"] = json!({
        "alg": "Ed25519",
        "key_id": "test",
        "value": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    document.to_string()
}

fn test_public() -> [u8; 32] {
    test_signer().verifying_key().to_bytes()
}

fn vector_directory_key() -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(
            json_of(ISSUE)["directory"]["public_key_b64url"]
                .as_str()
                .expect("key"),
        )
        .expect("base64url")
}

#[test]
fn rfc9578_type2_vectors_blind_and_unblind_to_the_published_bytes() {
    let all = json_of(RFC);
    let list = all["rfc9578_type2"].as_array().expect("five vectors");
    assert_eq!(list.len(), 5);

    for (index, v) in list.iter().enumerate() {
        let spki = bytes(v, "pkI");
        let key = TokenKey::new(&spki, Sha256::digest(bytes(v, "token_challenge")).into())
            .expect("the RFC key is an RSA-2048 PSS key");

        // The client: nonce, salt and blind drawn in that order, the blind as 256 little-endian
        // bytes, give the vector's request.
        let mut script: VecDeque<u8> = bytes(v, "nonce").into();
        script.extend(bytes(v, "salt"));
        script.extend(bytes(v, "blind").iter().rev());
        let blinded = blind_items(&key, 1, &mut Scripted(script)).expect("blinds");
        assert_eq!(
            blinded.request,
            bytes(v, "token_request"),
            "vector {index}: request"
        );

        // The issuer's published response unblinds to the published token, and a damaged
        // response does not.
        let response = bytes(v, "token_response");
        let tokens = finalize_items(&blinded.state, &response).expect("finalizes");
        assert_eq!(tokens, [bytes(v, "token")], "vector {index}: token");
        let mut damaged = response.clone();
        damaged[10] ^= 1;
        assert_eq!(
            finalize_items(&blinded.state, &damaged).expect_err("bad signature"),
            PayError::BadResponse
        );

        // Our own signer agrees with the published response.
        let pem = String::from_utf8(bytes(v, "skI")).expect("PEM text");
        let secret = SecretKey::from_pem(&pem).expect("PKCS#8 key");
        let signed = secret
            .blind_sign(&blinded.request[3..])
            .expect("signs the blinded message");
        assert_eq!(signed.as_ref(), response, "vector {index}: response");
    }
}

#[test]
fn the_vector_keys_document_verifies_and_lists_the_vector_key() {
    let vector = json_of(ISSUE);
    let document = verify_keys_document(
        &vector["keys_document"].to_string(),
        &vector_directory_key(),
        NO_MIN,
        NOW,
    )
    .expect("verifies");

    assert_eq!(document.batch, vector["keys_document"]["batch"]);
    assert_eq!(document.issuer_onion, vector["issuer_name"]);
    let [key] = document.keys.as_slice() else {
        panic!("one key")
    };
    assert_eq!(key.epoch, vector["epoch"]);
    assert_eq!(
        key.spki,
        URL_SAFE_NO_PAD
            .decode(vector["key"]["spki_b64url"].as_str().expect("spki"))
            .expect("b64")
    );
    assert_eq!(
        key.key_id.to_vec(),
        bytes(&vector["key"], "token_key_id_hex")
    );
}

#[test]
fn the_canonical_form_matches_the_directory_of_navia_server() {
    let fixture = json_of(DIRECTORY);
    let signed = &fixture["directory_signed"];

    let canonical = signing_input(signed).expect("canonicalises");
    assert_eq!(
        String::from_utf8(canonical).expect("UTF-8"),
        fixture["directory_canonical_utf8"]
            .as_str()
            .expect("expected form")
    );

    let key = ed25519_dalek::VerifyingKey::from_bytes(
        &URL_SAFE_NO_PAD
            .decode(fixture["public_key_b64url"].as_str().expect("key"))
            .expect("b64")
            .try_into()
            .expect("32 bytes"),
    )
    .expect("point");
    check_signature(signed, &key).expect("the directory signature verifies");
}

#[test]
fn a_document_that_is_not_signed_by_the_directory_is_refused() {
    let vector = json_of(ISSUE)["keys_document"].clone();
    let key = vector_directory_key();
    let with = |change: fn(&mut Value)| {
        let mut document = vector.clone();
        change(&mut document);
        verify_keys_document(&document.to_string(), &key, NO_MIN, NOW)
    };

    let cases: [(&str, Change); 5] = [
        ("a changed member", |d| d["batch"] = json!(128)),
        ("no signature", |d| {
            d.as_object_mut().expect("object").remove("sig");
        }),
        ("another algorithm", |d| d["sig"]["alg"] = json!("RS256")),
        ("a short signature value", |d| {
            d["sig"]["value"] = json!("AAAA")
        }),
        ("a signature that is not base64url", |d| {
            d["sig"]["value"] = json!("%%%")
        }),
    ];
    for (name, change) in cases {
        assert_eq!(with(change).expect_err(name), PayError::NotSigned, "{name}");
    }

    // Right bytes, wrong directory key.
    assert_eq!(
        verify_keys_document(&vector.to_string(), &test_public(), NO_MIN, NOW)
            .expect_err("other key"),
        PayError::NotSigned
    );
    // A key that is not an Ed25519 key.
    assert_eq!(
        verify_keys_document(&vector.to_string(), &key[..31], NO_MIN, NOW).expect_err("short key"),
        PayError::InvalidArgument
    );
    assert_eq!(
        verify_keys_document("{", &key, NO_MIN, NOW).expect_err("not JSON"),
        PayError::MalformedDocument
    );
}

#[test]
fn an_expired_document_is_refused_and_one_second_before_is_not() {
    let vector = json_of(ISSUE)["keys_document"].to_string();
    let key = vector_directory_key();

    assert!(verify_keys_document(&vector, &key, NO_MIN, EXPIRES - 1).is_ok());
    for now in [EXPIRES, EXPIRES + 1, EXPIRES + 86_400 * 400] {
        assert_eq!(
            verify_keys_document(&vector, &key, NO_MIN, now).expect_err("expired"),
            PayError::Expired,
            "now = {now}"
        );
    }
}

#[test]
fn a_signed_document_of_the_wrong_shape_is_malformed() {
    let cases: [(&str, Change); 9] = [
        ("version 0", |d| d["version"] = json!(0)),
        ("a batch of zero", |d| d["batch"] = json!(0)),
        ("a batch above the maximum", |d| {
            d["batch"] = json!(MAX_BATCH + 1)
        }),
        ("a date that is not RFC 3339", |d| {
            d["expires_at"] = json!("next month")
        }),
        ("an empty issuer", |d| d["issuer_onion"] = json!("")),
        ("a key id that is not the hash of the spki", |d| {
            d["keys"][0]["key_id"] = json!("00".repeat(32));
        }),
        ("a key id in upper case", |d| {
            let id = d["keys"][0]["key_id"].as_str().expect("id").to_uppercase();
            d["keys"][0]["key_id"] = json!(id);
        }),
        ("a month 13", |d| d["keys"][0]["epoch"] = json!("2027-13")),
        ("an epoch listed twice", |d| {
            let key = d["keys"][0].clone();
            d["keys"].as_array_mut().expect("array").push(key);
        }),
    ];
    for (name, change) in cases {
        let document = signed_with(change);
        assert_eq!(
            verify_keys_document(&document, &test_public(), NO_MIN, NOW).expect_err(name),
            PayError::MalformedDocument,
            "{name}"
        );
    }

    // A fractional number cannot be put into the canonical form, so it is refused before the
    // signature is looked at.
    let mut fractional = json_of(ISSUE)["keys_document"].clone();
    fractional["extra"] = json!(1.5);
    assert_eq!(
        verify_keys_document(
            &fractional.to_string(),
            &vector_directory_key(),
            NO_MIN,
            NOW
        )
        .expect_err("fractional"),
        PayError::MalformedDocument
    );

    // A member this version does not know is signed too, and does no harm.
    let document = signed_with(|d| d["note"] = json!("later"));
    assert!(verify_keys_document(&document, &test_public(), NO_MIN, NOW).is_ok());
}

#[test]
fn a_newer_version_is_accepted_and_an_older_one_than_the_app_holds_is_a_rollback() {
    let vector = json_of(ISSUE)["keys_document"].clone();
    let version = vector["version"].as_u64().expect("version");
    let key = vector_directory_key();
    let json = vector.to_string();

    // Equal to what the app holds is fine, and so is any higher document.
    assert_eq!(
        verify_keys_document(&json, &key, version, NOW)
            .expect("same version")
            .version,
        version
    );
    let newer = signed_with(|d| d["version"] = json!(version + 5));
    let document = verify_keys_document(&newer, &test_public(), version, NOW).expect("newer");
    assert_eq!(document.version, version + 5);

    // The same signed bytes, replayed after the app has seen a newer document.
    for min in [version + 1, version + 5, u64::MAX] {
        assert_eq!(
            verify_keys_document(&json, &key, min, NOW).expect_err("rollback"),
            PayError::Rollback,
            "min_version = {min}"
        );
    }
    // A rollback is told apart from an unsigned document, which is looked at first.
    let mut tampered = vector.clone();
    tampered["batch"] = json!(1);
    assert_eq!(
        verify_keys_document(&tampered.to_string(), &key, u64::MAX, NOW).expect_err("unsigned"),
        PayError::NotSigned
    );
}

#[test]
fn blinding_takes_its_key_out_of_a_verified_document_only() {
    let vector = json_of(ISSUE);
    let json = vector["keys_document"].to_string();
    let key = vector_directory_key();
    let epoch = vector["epoch"].as_str().expect("epoch");
    let blind = |json: &str, key: &[u8], min: u64, now: i64, epoch: &str, n: u32| {
        blind_batch(json, key, min, now, epoch, n).err()
    };

    assert_eq!(blind(&json, &key, NO_MIN, NOW, epoch, 2), None);

    // An epoch the document has no key for, in the right form and in a wrong one.
    for wrong in ["2027-02", "2026-12", "soon", ""] {
        assert_eq!(
            blind(&json, &key, NO_MIN, NOW, wrong, 1),
            Some(PayError::UnknownEpoch),
            "epoch {wrong:?}"
        );
    }
    // Everything the verification refuses, the blinding refuses too: expired, rolled back,
    // another directory key, a document signed by nobody we trust.
    assert_eq!(
        blind(&json, &key, NO_MIN, EXPIRES, epoch, 1),
        Some(PayError::Expired)
    );
    assert_eq!(
        blind(&json, &key, u64::MAX, NOW, epoch, 1),
        Some(PayError::Rollback)
    );
    assert_eq!(
        blind(&json, &test_public(), NO_MIN, NOW, epoch, 1),
        Some(PayError::NotSigned)
    );
    let forged = signed_with(|d| {
        // A key of the attacker's own, listed under the real epoch.
        let spki = URL_SAFE_NO_PAD.encode(bytes(&json_of(RFC)["rfc9578_type2"][0], "pkI"));
        let id: [u8; 32] = Sha256::digest(URL_SAFE_NO_PAD.decode(&spki).expect("b64")).into();
        d["keys"][0]["spki"] = json!(spki);
        d["keys"][0]["key_id"] = json!(id.iter().map(|b| format!("{b:02x}")).collect::<String>());
    });
    assert_eq!(
        blind(&forged, &key, NO_MIN, NOW, epoch, 1),
        Some(PayError::NotSigned),
        "a tagging key in a document the directory did not sign"
    );
    for n in [0, MAX_BATCH + 1, u32::MAX] {
        assert_eq!(
            blind(&json, &key, NO_MIN, NOW, epoch, n),
            Some(PayError::InvalidArgument),
            "n = {n}"
        );
    }
}

#[test]
fn a_key_entry_whose_parts_disagree_is_refused() {
    let vector = json_of(ISSUE);
    let document = verify_keys_document(
        &vector["keys_document"].to_string(),
        &vector_directory_key(),
        NO_MIN,
        NOW,
    )
    .expect("verifies");
    let good = document.keys[0].clone();
    assert!(TokenKey::from_entry(&good).is_ok());

    let mut other_id = good.clone();
    other_id.key_id[0] ^= 1;
    let mut other_spki = good.clone();
    other_spki.spki[200] ^= 1;
    let mut no_issuer = good.clone();
    no_issuer.issuer_onion.clear();
    let mut bad_epoch = good.clone();
    bad_epoch.epoch = "soon".into();
    for entry in [other_id, other_spki, no_issuer, bad_epoch] {
        assert_eq!(
            TokenKey::from_entry(&entry).err(),
            Some(PayError::InvalidArgument)
        );
    }
}
