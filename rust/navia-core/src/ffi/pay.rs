//! UniFFI surface of the payment tokens: Privacy Pass token type 2 (blind RSA), blob in and blob
//! out, so the apps keep every piece of state themselves. The logic is `core::pay`; its module
//! docs have the wire layout.
//!
//! There is no network code here. The apps fetch the keys document and post the request to the
//! issuer's onion address through the Tor client, on an isolation key of its own. The clock is
//! the app's: every call that checks an expiry takes `now` in Unix seconds.
//!
//! # Concurrency
//!
//! Every function is a pure free function without shared state, so any number of threads may
//! call them at once. The caller serialises its own use of one stored blinding state: finalize it
//! once, then delete it.
//!
//! # Secrets
//!
//! The blinding state and the tokens cross as byte arrays and are never logged: the records print
//! lengths only and the error messages are fixed codes. The Rust side wipes its own copies of the
//! blinding secrets, and the state a call is given is wiped when the call ends. UniFFI's buffers
//! that carry the arguments and the results across the boundary are not scrubbed here, and the
//! returned arrays, the blinding state among them, are the caller's to zero after use.
//!
//! A panic inside a call is caught by UniFFI and reaches the caller as its internal error; no
//! input makes these functions panic.

use std::fmt;

use zeroize::Zeroizing;

use crate::core::pay::{self, KeyEntry, PayError as CoreError};

/// Why a payment-token call failed. The message of every variant is its stable lower-case code,
/// the same string as `core::pay::PayError::code()`. Branch on the variant; the message is for
/// logs. No message carries key material.
///
/// * `MalformedDocument`: the keys document is not what the contract says; refetch it.
/// * `NotSigned`: the signature does not verify under the directory key; refuse the document and
///   do not retry the same bytes.
/// * `Expired`: the document is past its `expires_at`; refetch it.
/// * `Rollback`: the document's version is below the highest the app has accepted; drop it and
///   refetch, and do not lower `min_version`.
/// * `UnknownEpoch`: the verified document has no key for the epoch; refetch later, since the
///   next month's key is published about a week before it starts.
/// * `InvalidArgument`: a directory key that is not 32 bytes, or a batch size outside the allowed
///   range.
/// * `BadState`: the stored blinding state is not one this version wrote.
/// * `BadResponse`: the issuer's response has the wrong length or a signature that does not
///   verify; no token is returned.
/// * `Internal`: no system clock or no randomness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum PayError {
    /// The keys document does not have the agreed shape.
    #[error("malformed_document")]
    MalformedDocument,
    /// The keys document has no valid signature under the directory key.
    #[error("not_signed")]
    NotSigned,
    /// The keys document is past its `expires_at`.
    #[error("expired")]
    Expired,
    /// The keys document is older than one the app has accepted.
    #[error("rollback")]
    Rollback,
    /// The keys document has no key for the epoch.
    #[error("unknown_epoch")]
    UnknownEpoch,
    /// An argument is unusable.
    #[error("invalid_argument")]
    InvalidArgument,
    /// The blinding state is not one this version wrote for this key.
    #[error("bad_state")]
    BadState,
    /// The issuer's response is the wrong length or has a bad signature.
    #[error("bad_response")]
    BadResponse,
    /// Something that should not happen.
    #[error("internal")]
    Internal,
}

impl PayError {
    /// The stable lower-case code, equal to the message.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            PayError::MalformedDocument => "malformed_document",
            PayError::NotSigned => "not_signed",
            PayError::Expired => "expired",
            PayError::Rollback => "rollback",
            PayError::UnknownEpoch => "unknown_epoch",
            PayError::InvalidArgument => "invalid_argument",
            PayError::BadState => "bad_state",
            PayError::BadResponse => "bad_response",
            PayError::Internal => "internal",
        }
    }
}

// The wildcard maps a variant added to the core error to `Internal` on purpose: the core enum is
// `non_exhaustive`, and a code the apps do not know must not become a build break in a minor release.
impl From<CoreError> for PayError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::MalformedDocument => PayError::MalformedDocument,
            CoreError::NotSigned => PayError::NotSigned,
            CoreError::Expired => PayError::Expired,
            CoreError::Rollback => PayError::Rollback,
            CoreError::UnknownEpoch => PayError::UnknownEpoch,
            CoreError::InvalidArgument => PayError::InvalidArgument,
            CoreError::BadState => PayError::BadState,
            CoreError::BadResponse => PayError::BadResponse,
            _ => PayError::Internal,
        }
    }
}

/// The key of one monthly epoch, as a verified keys document lists it. Public data, for the app
/// to see which epochs it can ask for; the calls that use a key take the document itself.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PayKeyEntry {
    /// The epoch, `YYYY-MM` (UTC calendar month).
    pub epoch: String,
    /// The DER SubjectPublicKeyInfo of the key, raw bytes.
    pub spki: Vec<u8>,
    /// `SHA-256(spki)`, 32 bytes: the RFC 9578 `token_key_id`.
    pub key_id: Vec<u8>,
    /// The issuer host the fixed token challenge names.
    pub issuer_onion: String,
}

/// A keys document that passed `pay_verify_keys_document`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PayKeys {
    /// The document's version. Keep the highest one seen and pass it as `min_version`.
    pub version: u64,
    /// The issuer host; the app posts to this onion address.
    pub issuer_onion: String,
    /// Tokens to request per credential and epoch.
    pub batch: u32,
    /// When the document was signed, RFC 3339.
    pub generated_at: String,
    /// When the document stops being valid, RFC 3339. Fetch a fresh one before this.
    pub expires_at: String,
    /// One key per epoch.
    pub keys: Vec<PayKeyEntry>,
}

/// The result of `pay_blind_batch`.
#[derive(uniffi::Record)]
pub struct PayBlinded {
    /// `n` concatenated 259-byte token requests: the body to send to the issuer, base64url.
    pub request: Vec<u8>,
    /// The blinding state. Store it before sending `request`; it holds secrets.
    pub state: Vec<u8>,
}

// Lengths only: a derived Debug would print the blinding secrets.
impl fmt::Debug for PayBlinded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PayBlinded")
            .field("request", &format_args!("{} bytes", self.request.len()))
            .field("state", &format_args!("{} bytes", self.state.len()))
            .finish()
    }
}

impl From<KeyEntry> for PayKeyEntry {
    fn from(entry: KeyEntry) -> Self {
        Self {
            epoch: entry.epoch,
            spki: entry.spki,
            key_id: entry.key_id.to_vec(),
            issuer_onion: entry.issuer_onion,
        }
    }
}

/// Checks the directory signature, the version and the expiry of a keys document and returns its
/// keys.
///
/// The signature is Ed25519 over the RFC 8785 canonical bytes of the document without `sig`, the
/// same form as the organisation directory.
///
/// # Arguments
///
/// * `json` - the document exactly as the mediator or the issuer served it
/// * `directory_public_key` - the 32-byte Ed25519 directory key; an app with several tries each
/// * `min_version` - the highest document version the app has accepted so far (0 on first use);
///   a lower one is refused as a rollback
/// * `now` - the app's clock, Unix seconds; the document is valid until its `expires_at`
///
/// # Errors
///
/// - `InvalidArgument`: `directory_public_key` is not a valid 32-byte Ed25519 key
/// - `MalformedDocument`: not JSON, a fractional number, the wrong shape, or a version of 0
/// - `NotSigned`: no signature, another algorithm, or one that does not verify
/// - `Rollback`: the version is below `min_version`
/// - `Expired`: `expires_at` is not after `now`
#[uniffi::export]
pub fn pay_verify_keys_document(
    json: String,
    directory_public_key: Vec<u8>,
    min_version: u64,
    now: i64,
) -> Result<PayKeys, PayError> {
    let document = pay::verify_keys_document(&json, &directory_public_key, min_version, now)?;
    Ok(PayKeys {
        version: document.version,
        issuer_onion: document.issuer_onion,
        batch: document.batch,
        generated_at: document.generated_at,
        expires_at: document.expires_at,
        keys: document.keys.into_iter().map(PayKeyEntry::from).collect(),
    })
}

/// Blinds `n` fresh tokens for the key of `epoch` in a keys document.
///
/// The document is verified inside the call, with the checks of `pay_verify_keys_document`, and
/// the key is taken out of it: there is no way to hand in a key that skipped the directory
/// signature. Pass the document's `batch` as `n`, so that every client asks for the same number.
///
/// Store `state` before `request` is sent: a crash between send and receive then loses nothing,
/// and the issuer answers the same bytes again. The state carries the key, so finalizing needs no
/// document.
///
/// # Errors
///
/// - Everything `pay_verify_keys_document` returns
/// - `UnknownEpoch`: the document has no key for `epoch` (`YYYY-MM`)
/// - `InvalidArgument`: `n` is zero or above 1024
/// - `Internal`: no randomness
#[uniffi::export]
pub fn pay_blind_batch(
    keys_json: String,
    directory_public_key: Vec<u8>,
    min_version: u64,
    now: i64,
    epoch: String,
    n: u32,
) -> Result<PayBlinded, PayError> {
    let blinded = pay::blind_batch(
        &keys_json,
        &directory_public_key,
        min_version,
        now,
        &epoch,
        n,
    )?;
    Ok(PayBlinded {
        request: blinded.request,
        state: blinded.state,
    })
}

/// Unblinds the issuer's `response` with the stored `state` into tokens of 354 bytes each, in
/// request order. The key comes from `state`, and every signature is verified under it; a single
/// wrong one fails the whole batch. The Rust copy of `state` is wiped when the call ends.
///
/// # Arguments
///
/// * `state` - The blinding state `pay_blind_batch` returned for this batch
/// * `response` - The issuer's answer: one blind signature per request, concatenated
///
/// # Errors
///
/// - `BadState`: `state` is not what `pay_blind_batch` returned
/// - `BadResponse`: `response` is not `n` blind signatures long, or one does not verify
#[uniffi::export]
pub fn pay_finalize_batch(state: Vec<u8>, response: Vec<u8>) -> Result<Vec<Vec<u8>>, PayError> {
    let state = Zeroizing::new(state);
    Ok(pay::finalize_batch(&state, &response)?)
}
