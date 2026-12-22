//! The signed keys document: the monthly issuer keys, authenticated by the directory key.
//!
//! `GET /pay/keys` on the mediator and `GET /v1/keys` on the issuer serve
//! `{version, generated_at, expires_at, issuer_onion, batch, keys: [{epoch, spki, key_id}], sig}`.
//! `sig = {alg, key_id, value}` is an Ed25519 signature over the RFC 8785 (JCS) bytes of the
//! document without `sig`, the same form as the organisation directory of `navia-server`. A
//! client accepts a key only out of a document that passes [`verify_keys_document`]: that stops a
//! compromised issuer or mediator from handing one user a tagging key of its own.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::DateTime;
use ed25519_dalek::{Signature, VerifyingKey, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::tokens::public_key;
use super::PayError;

/// The member of the document that carries the signature and is left out of what it covers.
const SIG_FIELD: &str = "sig";

/// The only signature algorithm of the contract.
const ALG_ED25519: &str = "Ed25519";

/// The largest `batch` a document may announce, and the largest batch [`super::blind_batch`]
/// builds: 1024 requests are 259 KiB up and 256 KiB down.
pub const MAX_BATCH: u32 = 1024;

/// The longest `issuer_onion` accepted. A v3 onion address is 62 characters; the challenge
/// carries its length in two bytes, so this stays far below that limit.
const MAX_ONION_LEN: usize = 255;

/// The key of one monthly epoch, as the client needs it to blind tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The epoch the key belongs to, `YYYY-MM` (UTC calendar month).
    pub epoch: String,
    /// The DER SubjectPublicKeyInfo of the RSASSA-PSS (SHA-384) key.
    pub spki: Vec<u8>,
    /// `SHA-256(spki)`, the RFC 9578 `token_key_id`.
    pub key_id: [u8; 32],
    /// The issuer host the fixed token challenge names.
    pub issuer_onion: String,
}

/// A keys document that passed [`verify_keys_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysDocument {
    /// The document's version, a counter that only grows. An app stores the highest it has seen
    /// and passes it as `min_version` next time, so an older document cannot be replayed.
    pub version: u64,
    /// The issuer host the fixed token challenge names.
    pub issuer_onion: String,
    /// The number of tokens a client requests per credential and epoch.
    pub batch: u32,
    /// When the document was signed, RFC 3339.
    pub generated_at: String,
    /// When the document stops being valid, RFC 3339. Fetch a fresh one before this.
    pub expires_at: String,
    /// The keys, one per epoch, in document order.
    pub keys: Vec<KeyEntry>,
}

#[derive(Deserialize)]
struct RawDocument {
    version: u64,
    generated_at: String,
    expires_at: String,
    issuer_onion: String,
    batch: u64,
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
struct RawKey {
    epoch: String,
    spki: String,
    key_id: String,
}

/// Checks the signature and the expiry of a keys document and returns its keys.
///
/// `directory_public_key` is the raw 32-byte Ed25519 key. The `key_id` inside `sig` is not
/// matched against it: a caller with several directory keys tries each, and a wrong key fails
/// the signature.
///
/// Any `version` from 1 up is read: a newer document only adds members, which are ignored.
/// `min_version` is the highest version the app has accepted before, and a lower one is refused as
/// a rollback, so an old signed document cannot be replayed to bring back a key the directory
/// has since dropped. `now` is the current time in Unix seconds; the document is valid until
/// `expires_at`, and expired when that is not after `now`.
///
/// Every key must be an RSA-2048 PSS key whose `key_id` is the SHA-256 of its SPKI, with the
/// epochs distinct, and the document is refused whole otherwise.
///
/// # Errors
///
/// - `InvalidArgument`: `directory_public_key` is not a valid Ed25519 key
/// - `MalformedDocument`: not JSON, a number that is not an integer, the wrong shape, or a
///   version of 0
/// - `NotSigned`: no `sig`, another algorithm, or a signature that does not verify
/// - `Rollback`: the version is below `min_version`
/// - `Expired`: `expires_at` is not after `now`
pub fn verify_keys_document(
    json: &str,
    directory_public_key: &[u8],
    min_version: u64,
    now: i64,
) -> Result<KeysDocument, PayError> {
    let directory_key = directory_verifying_key(directory_public_key)?;
    let value: Value = serde_json::from_str(json).map_err(|_| PayError::MalformedDocument)?;
    check_signature(&value, &directory_key)?;

    let raw: RawDocument =
        serde_json::from_value(value).map_err(|_| PayError::MalformedDocument)?;
    if raw.version == 0 {
        return Err(PayError::MalformedDocument);
    }
    if raw.version < min_version {
        return Err(PayError::Rollback);
    }
    let batch = u32::try_from(raw.batch)
        .ok()
        .filter(|batch| (1..=MAX_BATCH).contains(batch))
        .ok_or(PayError::MalformedDocument)?;
    if raw.issuer_onion.is_empty() || raw.issuer_onion.len() > MAX_ONION_LEN {
        return Err(PayError::MalformedDocument);
    }
    timestamp(&raw.generated_at)?;
    let expires_at = timestamp(&raw.expires_at)?;
    if expires_at <= now {
        return Err(PayError::Expired);
    }

    let mut keys: Vec<KeyEntry> = Vec::with_capacity(raw.keys.len());
    for key in raw.keys {
        if !is_epoch(&key.epoch) || keys.iter().any(|seen| seen.epoch == key.epoch) {
            return Err(PayError::MalformedDocument);
        }
        let spki = URL_SAFE_NO_PAD
            .decode(&key.spki)
            .map_err(|_| PayError::MalformedDocument)?;
        let key_id: [u8; 32] = Sha256::digest(&spki).into();
        if key.key_id != hex_lower(&key_id) {
            return Err(PayError::MalformedDocument);
        }
        // A key the blinding step could not use is a malformed document, not a late surprise.
        public_key(&spki).map_err(|_| PayError::MalformedDocument)?;
        keys.push(KeyEntry {
            epoch: key.epoch,
            spki,
            key_id,
            issuer_onion: raw.issuer_onion.clone(),
        });
    }

    Ok(KeysDocument {
        version: raw.version,
        issuer_onion: raw.issuer_onion,
        batch,
        generated_at: raw.generated_at,
        expires_at: raw.expires_at,
        keys,
    })
}

fn directory_verifying_key(bytes: &[u8]) -> Result<VerifyingKey, PayError> {
    let raw: [u8; PUBLIC_KEY_LENGTH] = bytes.try_into().map_err(|_| PayError::InvalidArgument)?;
    VerifyingKey::from_bytes(&raw).map_err(|_| PayError::InvalidArgument)
}

/// Verifies `sig` over the canonical bytes of `document` without it.
pub(super) fn check_signature(document: &Value, key: &VerifyingKey) -> Result<(), PayError> {
    let member = document
        .get(SIG_FIELD)
        .and_then(Value::as_object)
        .ok_or(PayError::NotSigned)?;
    if member.get("alg").and_then(Value::as_str) != Some(ALG_ED25519) {
        return Err(PayError::NotSigned);
    }
    let raw = member
        .get("value")
        .and_then(Value::as_str)
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .ok_or(PayError::NotSigned)?;
    let raw: [u8; SIGNATURE_LENGTH] = raw.try_into().map_err(|_| PayError::NotSigned)?;
    let signed = signing_input(document)?;
    // `verify_strict` rejects small-order and non-canonical keys, so the signature binds to
    // exactly one key.
    key.verify_strict(&signed, &Signature::from_bytes(&raw))
        .map_err(|_| PayError::NotSigned)
}

/// The JCS bytes of `document` without its `sig` member: what the directory key signs.
///
/// Numbers are integers only by contract. JCS prints a double through the ECMAScript
/// `Number::toString` algorithm, which implementations routinely get wrong, so a fractional
/// number is refused up front rather than risk two spellings of one document.
pub(super) fn signing_input(document: &Value) -> Result<Vec<u8>, PayError> {
    let mut unsigned = document.clone();
    if let Some(members) = unsigned.as_object_mut() {
        members.remove(SIG_FIELD);
    }
    if has_fractional_number(&unsigned) {
        return Err(PayError::MalformedDocument);
    }
    serde_json_canonicalizer::to_vec(&unsigned).map_err(|_| PayError::MalformedDocument)
}

fn has_fractional_number(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.is_f64(),
        Value::Array(items) => items.iter().any(has_fractional_number),
        Value::Object(members) => members.values().any(has_fractional_number),
        Value::Null | Value::Bool(_) | Value::String(_) => false,
    }
}

fn timestamp(text: &str) -> Result<i64, PayError> {
    DateTime::parse_from_rfc3339(text)
        .map(|time| time.timestamp())
        .map_err(|_| PayError::MalformedDocument)
}

/// `YYYY-MM` with a month from 01 to 12.
pub(super) fn is_epoch(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 7
        && bytes[4] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && matches!(&bytes[5..], [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
