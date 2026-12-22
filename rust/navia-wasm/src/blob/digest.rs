//! The descriptor's `digest`: the SHA-256 of a whole `nyx-blob-1` object, header and every chunk.
//! The sender computes it while writing, the receiver while downloading
//! ([`super::blob::BlobDecryptor`] checks it at the end).

use std::fmt;

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use super::format::BlobError;

/// The length of a [`BlobDigest`].
pub const DIGEST_SIZE: usize = 32;

/// SHA-256 of a whole object.
///
/// Equality is constant-time. `Debug` prints a placeholder: a digest names
/// one piece of content, which is what local dedupe keys on, so it stays out
/// of every log like a blob id.
#[derive(Clone, Copy)]
pub struct BlobDigest([u8; DIGEST_SIZE]);

impl BlobDigest {
    /// The digest of `object`, held whole in memory.
    #[must_use]
    pub fn of(object: &[u8]) -> Self {
        Self(Sha256::digest(object).into())
    }

    /// A digest from its 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_SIZE]) -> Self {
        Self(bytes)
    }

    /// A digest from a descriptor's bytes.
    ///
    /// # Errors
    ///
    /// [`BlobError::InvalidParameters`] unless `bytes` is exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, BlobError> {
        <[u8; DIGEST_SIZE]>::try_from(bytes)
            .map(Self)
            .map_err(|_| BlobError::InvalidParameters)
    }

    /// The 32 bytes, for a descriptor or a database column.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_SIZE] {
        &self.0
    }
}

impl PartialEq for BlobDigest {
    /// Constant-time: the comparison takes as long however many leading bytes
    /// agree.
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for BlobDigest {}

impl fmt::Debug for BlobDigest {
    /// Never prints digest bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobDigest(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn it_is_the_sha256_of_the_object() {
        // SHA-256 of the empty string
        let expected =
            decode_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

        assert_eq!(BlobDigest::of(&[]).as_bytes()[..], expected[..]);
    }

    #[test]
    fn only_thirty_two_bytes_make_a_digest() {
        assert!(BlobDigest::from_slice(&[0u8; 32]).is_ok());
        assert_eq!(
            BlobDigest::from_slice(&[0u8; 31]),
            Err(BlobError::InvalidParameters)
        );
        assert_eq!(
            BlobDigest::from_slice(&[0u8; 33]),
            Err(BlobError::InvalidParameters)
        );
        assert_eq!(
            BlobDigest::from_slice(&[]),
            Err(BlobError::InvalidParameters)
        );
    }

    #[test]
    fn digests_are_equal_only_when_every_byte_is() {
        let digest = BlobDigest::of(b"object");
        for index in 0..DIGEST_SIZE {
            let mut bytes = *digest.as_bytes();
            bytes[index] ^= 0x80;
            assert_ne!(BlobDigest::from_bytes(bytes), digest, "byte {index}");
        }
        assert_eq!(BlobDigest::from_bytes(*digest.as_bytes()), digest);
    }

    #[test]
    fn debug_does_not_print_digest_bytes() {
        let digest = BlobDigest::from_bytes([0xAB; DIGEST_SIZE]);

        let rendered = format!("{digest:?}");

        assert_eq!(rendered, "BlobDigest(<redacted>)");
    }
}
