//! The error type of every fallible call in this crate.
//!
//! The text of an error never carries key material: a secret that does not parse is reported as
//! "not well-formed", not with serde's quote of the offending value, and a failed AEAD open says
//! nothing about which input was wrong.

use navia_didcomm::error::ErrorKind;
use navia_ratchet::RatchetError;

use crate::blob::body::Refusal;
use crate::blob::descriptor::DescriptorError;
use crate::blob::format::{BlobError, EncryptError};
use crate::blob::outbound::ImageRefusal;

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An argument is outside what the call accepts: a key that is not 32 bytes, an oversized
    /// input.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// A DID, JSON document, secret or sealed blob is not well-formed.
    #[error("malformed: {0}")]
    Malformed(String),

    /// AES-GCM refused to open: wrong key, wrong associated data, or a tampered blob. It does not
    /// say which.
    #[error("decryption failed")]
    Decrypt,

    /// An operator key could not be verified: a signature that does not check, or a fingerprint
    /// that does not match. It does not say which check failed or quote what was checked.
    #[error("operator key is not verified")]
    OperatorUnverified,

    /// The vault key a seat was given is not one it may take: its own sealed copy did not open
    /// under its own key for this organisation and seat, or a rotation wrap did not open for this
    /// seat under a signature of the rotator it holds a handle for. It says nothing about which
    /// input was wrong, or whether the blob was another key's, another seat's, another rotator's,
    /// another epoch's or tampered.
    #[error("vault key is not the one this seat sealed")]
    VaultUnauthenticated,

    /// A vault key blob opened, but it was sealed for another epoch than the one the caller
    /// expects. It is raised only after the AEAD open succeeded, so the blob is a genuine one of
    /// another epoch, never a tampered one. It names no epoch.
    #[error("vault key is sealed for another epoch")]
    VaultEpoch,

    /// A DID method other than did:peer and did:key.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// The recipient's DID document names no routing key or no service, so no mediator can take
    /// a routed frame for it.
    #[error("not routable: {0}")]
    NotRoutable(String),

    /// A secret the operation needs is not in the set the caller passed.
    #[error("secret not found")]
    SecretNotFound,

    /// A `nyx-blob-1` object is not valid for its descriptor: the check that
    /// failed is in the error, and in [`Error::kind`] as `blob_<code>`.
    #[error("blob: {0}")]
    Blob(BlobError),

    /// An object could not be written (content of the wrong length, no entropy).
    #[error("blob encryption: {0}")]
    Encrypt(EncryptError),

    /// A descriptor body broke a rule. The error names the rule and the item, never a
    /// value.
    #[error("descriptor refused: {0}")]
    Descriptor(Refusal),

    /// One item's blob members (`blob`, `alg`, `key`, `digest`, `size`, `padded_size`) are not
    /// well-formed. The error names the member, never its value.
    #[error("descriptor item: {0}")]
    DescriptorItem(DescriptorError),

    /// The content of an attachment is not of the kind its descriptor says: the first
    /// bytes name another type. Nothing of the object was handed on.
    #[error("refused: the content is {sniffed}, which is not allowed for this item's kind")]
    Refused {
        /// The media type the first bytes name.
        sniffed: &'static str,
    },

    /// An organisation image or its thumbnail is refused.
    #[error("image refused: {0}")]
    Image(ImageRefusal),

    /// A ratchet call failed (`navia-ratchet`). Its stable code is the [`Error::kind`].
    #[error("ratchet: {0}")]
    Ratchet(RatchetError),

    /// navia-didcomm refused to pack or unpack. Its kind is kept in [`Error::kind`].
    #[error("didcomm {kind:?}: {message}")]
    Didcomm {
        /// navia-didcomm's classification of the failure.
        kind: ErrorKind,
        /// Its message. DIDs may appear in it; secrets do not.
        message: String,
    },
}

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// A short, stable name for the class of failure, for the JS side to branch on.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Error::InvalidArgument(_) => "invalid_argument",
            Error::Malformed(_) => "malformed",
            Error::Decrypt => "decrypt",
            Error::OperatorUnverified => "operator_unverified",
            Error::VaultUnauthenticated => "vault_unauthenticated",
            Error::VaultEpoch => "vault_epoch",
            Error::Unsupported(_) => "unsupported",
            Error::SecretNotFound => "secret_not_found",
            Error::NotRoutable(_) => "not_routable",
            Error::Blob(error) => match error {
                BlobError::InvalidParameters => "blob_invalid_parameters",
                BlobError::Truncated => "blob_truncated",
                BlobError::TrailingData => "blob_trailing_data",
                BlobError::BadMagic => "blob_bad_magic",
                BlobError::UnsupportedVersion => "blob_unsupported_version",
                BlobError::UnsupportedChunkSize => "blob_unsupported_chunk_size",
                BlobError::ReservedNotZero => "blob_reserved_not_zero",
                BlobError::CommitmentMismatch => "blob_commitment_mismatch",
                BlobError::ChunkAuthentication { .. } => "blob_chunk_authentication",
                BlobError::DigestMismatch => "blob_digest_mismatch",
                BlobError::NonZeroPadding => "blob_non_zero_padding",
            },
            Error::Encrypt(error) => match error {
                EncryptError::ContentSizeMismatch => "blob_content_size",
                _ => "invalid_argument",
            },
            Error::Descriptor(_) | Error::DescriptorItem(_) => "descriptor",
            Error::Image(_) => "image_refused",
            Error::Refused { .. } => "refused",
            Error::Ratchet(error) => error.code(),
            Error::Didcomm { kind, .. } => match kind {
                ErrorKind::Malformed => "malformed",
                ErrorKind::Unsupported => "unsupported",
                ErrorKind::SecretNotFound => "secret_not_found",
                ErrorKind::DIDNotResolved | ErrorKind::DIDUrlNotFound => "did_not_resolved",
                ErrorKind::NoCompatibleCrypto => "no_compatible_crypto",
                ErrorKind::IllegalArgument => "invalid_argument",
                ErrorKind::SenderNotProven => "sender_not_proven",
                ErrorKind::Expired => "expired",
                ErrorKind::NotYetValid => "not_yet_valid",
                // The rest are not told apart: the JS side branches on the kinds above.
                ErrorKind::DIDDocumentInvalid
                | ErrorKind::InvalidKeyMaterial
                | ErrorKind::KeyDerivationFailed
                | ErrorKind::EncryptionFailed
                | ErrorKind::DecryptionFailed
                | ErrorKind::SignatureVerificationFailed
                | ErrorKind::SignatureCreationFailed
                | ErrorKind::ProtocolViolation
                | ErrorKind::UnsupportedFormat
                | ErrorKind::MissingRequiredField
                | ErrorKind::CryptoOperationFailed
                | ErrorKind::IoError
                | ErrorKind::InvalidState
                | ErrorKind::Timeout
                | ErrorKind::ResourceExhausted => "didcomm",
            },
        }
    }
}

impl From<BlobError> for Error {
    fn from(err: BlobError) -> Self {
        Error::Blob(err)
    }
}

impl From<EncryptError> for Error {
    fn from(err: EncryptError) -> Self {
        Error::Encrypt(err)
    }
}

impl From<Refusal> for Error {
    fn from(err: Refusal) -> Self {
        Error::Descriptor(err)
    }
}

impl From<DescriptorError> for Error {
    fn from(err: DescriptorError) -> Self {
        Error::DescriptorItem(err)
    }
}

impl From<ImageRefusal> for Error {
    fn from(err: ImageRefusal) -> Self {
        Error::Image(err)
    }
}

impl From<RatchetError> for Error {
    fn from(err: RatchetError) -> Self {
        Error::Ratchet(err)
    }
}

impl From<navia_didcomm::error::Error> for Error {
    fn from(err: navia_didcomm::error::Error) -> Self {
        Error::Didcomm {
            kind: err.kind(),
            message: err.to_string(),
        }
    }
}

impl Error {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Error::InvalidArgument(message.into())
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Error::Malformed(message.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn didcomm(kind: ErrorKind, message: &str) -> Error {
        Error::Didcomm {
            kind,
            message: message.to_owned(),
        }
    }

    #[test]
    fn the_time_window_kinds_come_from_the_didcomm_kind_not_from_its_text() {
        // The wording plays no part: each text is the other kind's.
        assert_eq!(
            didcomm(ErrorKind::NotYetValid, "has expired").kind(),
            "not_yet_valid"
        );
        assert_eq!(
            didcomm(ErrorKind::Expired, "created ahead of the receiver's clock").kind(),
            "expired"
        );
        assert_eq!(
            didcomm(ErrorKind::Expired, "nbf is ahead of the receiver's clock").kind(),
            "expired"
        );
    }

    #[test]
    fn the_vault_key_errors_have_their_own_kinds_and_texts_that_name_no_input() {
        assert_eq!(Error::VaultUnauthenticated.kind(), "vault_unauthenticated");
        assert_eq!(
            format!(
                "[{}] {}",
                Error::VaultUnauthenticated.kind(),
                Error::VaultUnauthenticated
            ),
            "[vault_unauthenticated] vault key is not the one this seat sealed"
        );
        assert_eq!(Error::VaultEpoch.kind(), "vault_epoch");
        assert_eq!(
            format!("[{}] {}", Error::VaultEpoch.kind(), Error::VaultEpoch),
            "[vault_epoch] vault key is sealed for another epoch"
        );
    }
}
