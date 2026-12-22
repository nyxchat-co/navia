//! Client side of the Nyx payment tokens: Privacy Pass token type 2 (RFC 9578, publicly
//! verifiable, blind RSA-2048) over `RSABSSA-SHA384-PSS-Deterministic` (RFC 9474).
//!
//! A subscriber asks the issuer for a batch of tokens, each blinded so that the issuer signs
//! without seeing it. The mediator later accepts a token under the key of a keys document that
//! the directory key signed. Three steps, all pure and without network code:
//!
//! 1. [`verify_keys_document`]: check the directory signature, the version against a rollback
//!    and the expiry of the keys document, and return the monthly keys.
//! 2. [`blind_batch`]: verify the document again, take the key of one epoch out of it and blind
//!    `n` fresh tokens for it. The request goes to the issuer; the returned state holds the
//!    blinding secrets and the key, and is stored before the request is sent.
//! 3. [`finalize_batch`]: unblind the issuer's response with that state. Every signature is
//!    checked, and one bad signature fails the whole batch.
//!
//! The wire layout and the vectors are those of `nyx-pay` (`vectors/issue.json`).
//!
//! # Secrets
//!
//! The blinding secrets and nonces live in the state. This module wipes its own copies of them
//! and never logs or formats them; the state bytes it returns belong to the caller, who stores
//! them in its key-gated database and zeroes them after use.

mod keys;
mod tokens;

pub use keys::{verify_keys_document, KeyEntry, KeysDocument, MAX_BATCH};
pub use tokens::{blind_batch, finalize_batch, Blinded, NK, REQUEST_LEN, TOKEN_LEN};

#[cfg(test)]
mod tests;

/// Why a payment-token call failed. The code of every variant is stable and lower-case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PayError {
    /// The keys document is not valid JSON or does not have the agreed shape: version, batch,
    /// timestamps, a key whose id is not the SHA-256 of its SPKI, a duplicate epoch.
    #[error("malformed_document")]
    MalformedDocument,
    /// The keys document has no valid Ed25519 signature under the directory key.
    #[error("not_signed")]
    NotSigned,
    /// The keys document is signed and well formed, but its `expires_at` has passed.
    #[error("expired")]
    Expired,
    /// The keys document is signed, but its version is below the highest the app has accepted.
    #[error("rollback")]
    Rollback,
    /// The keys document has no key for the epoch asked for.
    #[error("unknown_epoch")]
    UnknownEpoch,
    /// An argument is unusable: a directory key that is not 32 bytes, a batch size of zero or
    /// above [`MAX_BATCH`], a key entry whose SPKI and key id do not agree.
    #[error("invalid_argument")]
    InvalidArgument,
    /// The stored blinding state is not one this version wrote.
    #[error("bad_state")]
    BadState,
    /// The issuer's response has the wrong length, or one of its signatures does not verify.
    #[error("bad_response")]
    BadResponse,
    /// Something that should not happen: no randomness.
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
