//! The error type of the crate.

use thiserror::Error;
use vodozemac::olm::{DecryptionError, EncryptionError};
use vodozemac::DecodeError;

/// Why a ratchet call failed.
///
/// A flat enum without payloads: the messages never carry key material or message content, and
/// an FFI layer can map each variant to a code. It is not `#[non_exhaustive]` on purpose, so a
/// consumer that matches it without a wildcard stops compiling when a variant is added.
///
/// Every failing call leaves its input blobs untouched (blobs are values, the engine keeps no
/// state), so a caller that gets an error simply keeps the blob it passed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum RatchetError {
    /// The message key was already used, or was discarded after more than 40 later messages of
    /// its chain had arrived (vodozemac `MissingMessageKey`, or the same rule on the
    /// post-quantum chain, which also covers a key epoch more than five behind). Deterministic:
    /// no retry helps on this session. The Olm case is returned before the MAC is checked, so it
    /// only means something for the session the frame belongs to: another session of the pair
    /// can still decrypt the frame.
    #[error("message already received or too old")]
    Duplicate,
    /// The message is more than 2000 messages ahead of its chain (vodozemac `TooBigMessageGap`,
    /// or the post-quantum chain, or a key epoch this session has not derived yet). The Olm case
    /// is returned before the MAC is checked, and a ratchet key the session does not know starts a
    /// fresh chain at index 0, so a frame of another session of the pair gets `Gap` too when its
    /// index is above 2000. Only when no session of the peer decrypts the frame does it mean that
    /// the sessions cannot follow this sender any more.
    #[error("message is too far ahead of the session")]
    Gap,
    /// The MAC of the message does not verify, or its MAC has the wrong length, or the envelope
    /// tag or the inner AEAD fails, or the post-quantum ratchet refuses a part (a key or
    /// ciphertext whose MAC fails, an invalid key, a chunk meant for the other side): a corrupt
    /// frame, a frame for another session, or a sender that has lost its state.
    #[error("message authentication failed")]
    BadMac,
    /// A pre-key message names a one-time key the account does not have: used up, never issued
    /// or already consumed by an earlier pre-key message (a replay).
    #[error("one-time key is not in the account")]
    MissingOneTimeKey,
    /// The identity key of a pre-key message differs from the pinned identity key of the peer.
    #[error("identity key does not match the pinned key")]
    MismatchedIdentityKey,
    /// A Diffie-Hellman input was a low-order point (a key that does not contribute to the
    /// shared secret), from a peer key, a one-time key or a message.
    #[error("non-contributory key")]
    NonContributoryKey,
    /// The input is not what its type says: a bad envelope, an undecodable message, an envelope
    /// version other than 3, a KEM key of the wrong length or one that fails validation, a
    /// session config that is not v2, or a bad inner header. Deterministic: no retry helps.
    #[error("malformed input")]
    Malformed,
    /// The blob does not open under this pickle key: a wrong key, garbage, a blob of the other
    /// kind (an account passed as a session), a truncated blob, or a session blob of an older
    /// version that lacks the post-quantum state.
    #[error("blob cannot be opened with this pickle key")]
    BadPickle,
    /// Something that should not happen: the system has no randomness, an allocation failed, or
    /// the state could not be encoded. Not caused by the input.
    #[error("internal error")]
    Internal,
}

impl RatchetError {
    /// Every variant, for tests and for FFI layers that publish the code list.
    pub const ALL: [RatchetError; 9] = [
        RatchetError::Duplicate,
        RatchetError::Gap,
        RatchetError::BadMac,
        RatchetError::MissingOneTimeKey,
        RatchetError::MismatchedIdentityKey,
        RatchetError::NonContributoryKey,
        RatchetError::Malformed,
        RatchetError::BadPickle,
        RatchetError::Internal,
    ];

    /// A stable lower-case code for logs and for FFI layers. The `match` has no wildcard, so
    /// adding a variant breaks the build here.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            RatchetError::Duplicate => "duplicate",
            RatchetError::Gap => "gap",
            RatchetError::BadMac => "bad_mac",
            RatchetError::MissingOneTimeKey => "missing_one_time_key",
            RatchetError::MismatchedIdentityKey => "mismatched_identity_key",
            RatchetError::NonContributoryKey => "non_contributory_key",
            RatchetError::Malformed => "malformed",
            RatchetError::BadPickle => "bad_pickle",
            RatchetError::Internal => "internal",
        }
    }
}

// The conversions name every vodozemac variant (no wildcard arm), so a vodozemac bump that adds
// one fails to compile here instead of landing in a catch-all. The crate pins `=0.12.0`.

impl From<DecryptionError> for RatchetError {
    fn from(error: DecryptionError) -> Self {
        match error {
            DecryptionError::MissingMessageKey(_) => RatchetError::Duplicate,
            DecryptionError::TooBigMessageGap(..) => RatchetError::Gap,
            DecryptionError::InvalidMAC(_) | DecryptionError::InvalidMACLength(..) => {
                RatchetError::BadMac
            }
            DecryptionError::NonContributoryKey => RatchetError::NonContributoryKey,
            // Only reachable after the MAC verified, so the sender built a bad CBC block.
            DecryptionError::InvalidPadding(_) => RatchetError::Malformed,
        }
    }
}

impl From<EncryptionError> for RatchetError {
    fn from(error: EncryptionError) -> Self {
        match error {
            EncryptionError::NonContributoryKey => RatchetError::NonContributoryKey,
        }
    }
}

impl From<DecodeError> for RatchetError {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::MessageType(_)
            | DecodeError::MissingVersion
            | DecodeError::MessageTooShort(_)
            | DecodeError::InvalidVersion(..)
            | DecodeError::InvalidKey(_)
            | DecodeError::InvalidMacLength(..)
            | DecodeError::Signature(_)
            | DecodeError::ProtoBufError(_)
            | DecodeError::Base64(_) => RatchetError::Malformed,
        }
    }
}
