//! The closing of one DID: its own statement that it is closed for ever.
//!
//! The DID's own Ed25519 key (`#key-1`) signs it, and the key is read from the DID itself, so
//! anybody can check a closing without a stored state. A closing names one DID and says nothing
//! else: it has no expiry and no counter, and it cannot be taken back. A mediator that is handed
//! one closes that DID (`docs/protocol.md`, 5.15).
//!
//! ```text
//! blob = "NYXC" || 0x01 || u16 len || DID || sig[64]
//! sig  = Ed25519(DID #key-1, "nyx-close/v1" || 0x00 || every byte before sig)
//! ```
//!
//! Integers are big-endian. The DID is a `did:peer:2` without a fragment. Everything here is pure:
//! keys come in as bytes and nothing is stored.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// The first four bytes of a blob.
pub const MAGIC: &[u8; 4] = b"NYXC";

/// The format byte after the magic.
pub const FORMAT: u8 = 1;

/// The label signed in front of the blob, followed by a zero byte.
pub const SIGN_LABEL: &[u8] = b"nyx-close/v1";

/// The length of the signature at the end of a blob.
pub const SIGNATURE_LEN: usize = 64;

/// The longest DID that can be closed, in bytes: the longest the DID resolver takes, so every
/// closing that is signed can also be verified.
pub const MAX_DID_LEN: usize = 1000;

/// The bytes of a blob in front of the DID: the magic, the format and the length.
const HEADER_LEN: usize = MAGIC.len() + 1 + 2;

/// Why a closing could not be made, parsed or checked. No variant carries a DID or a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClosingError {
    /// The blob is truncated, has bytes left over, or does not start with the magic and format.
    #[error("the closing is malformed")]
    Malformed,
    /// The DID is not a well-formed `did:peer:2` without a fragment.
    #[error("the DID of the closing is not well formed")]
    BadDid,
    /// The signature does not verify under the DID's key.
    #[error("the closing is not signed by its DID")]
    BadSignature,
    /// The key is not a point.
    #[error("the DID has no usable Ed25519 key")]
    BadKey,
}

/// A `did:peer:2` that fits the limit, is well formed and has no fragment.
pub(crate) fn check_did(did: &str) -> Result<(), ClosingError> {
    let named = did
        .strip_prefix("did:peer:2.")
        .is_some_and(|keys| !keys.is_empty());
    let fits = named && did.len() <= MAX_DID_LEN && !did.contains('#');
    if fits && crate::core::validation::validate_did(did).is_ok() {
        Ok(())
    } else {
        Err(ClosingError::BadDid)
    }
}

fn signed_message(unsigned: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGN_LABEL.len() + 1 + unsigned.len());
    message.extend_from_slice(SIGN_LABEL);
    message.push(0);
    message.extend_from_slice(unsigned);
    message
}

/// Signs the closing of `did` with `secret`, the 32-byte Ed25519 private key of that DID.
///
/// # Errors
///
/// [`ClosingError::BadDid`] for a DID a receiver would refuse.
pub fn sign(did: &str, secret: &[u8; 32]) -> Result<Vec<u8>, ClosingError> {
    check_did(did)?;
    let length = u16::try_from(did.len()).map_err(|_| ClosingError::BadDid)?;
    let mut blob = Vec::with_capacity(HEADER_LEN + did.len() + SIGNATURE_LEN);
    blob.extend_from_slice(MAGIC);
    blob.push(FORMAT);
    blob.extend_from_slice(&length.to_be_bytes());
    blob.extend_from_slice(did.as_bytes());
    let signature = SigningKey::from_bytes(secret).sign(&signed_message(&blob));
    blob.extend_from_slice(&signature.to_bytes());
    Ok(blob)
}

/// The DID of `blob`, the bytes its signature covers and the signature.
fn parse(blob: &[u8]) -> Result<(&str, &[u8], [u8; SIGNATURE_LEN]), ClosingError> {
    let unsigned_len = blob
        .len()
        .checked_sub(SIGNATURE_LEN)
        .ok_or(ClosingError::Malformed)?;
    let (unsigned, signature) = blob.split_at(unsigned_len);
    let (header, did) = unsigned
        .split_at_checked(HEADER_LEN)
        .ok_or(ClosingError::Malformed)?;
    let length = [header[MAGIC.len() + 1], header[MAGIC.len() + 2]];
    if !header.starts_with(MAGIC)
        || header[MAGIC.len()] != FORMAT
        || usize::from(u16::from_be_bytes(length)) != did.len()
    {
        return Err(ClosingError::Malformed);
    }
    let did = std::str::from_utf8(did).map_err(|_| ClosingError::BadDid)?;
    check_did(did)?;
    let signature = signature.try_into().map_err(|_| ClosingError::Malformed)?;
    Ok((did, unsigned, signature))
}

/// The DID named in `blob`, without checking the signature.
///
/// A caller needs it to find the key that [`verify`] wants. Do not act on it before [`verify`]
/// has passed.
///
/// # Errors
///
/// As for [`verify`], except the key and the signature.
pub fn did_of(blob: &[u8]) -> Result<String, ClosingError> {
    parse(blob).map(|(did, _, _)| did.to_string())
}

/// The DID that `blob` closes, when `public`, the key of that DID, verifies its signature.
///
/// # Errors
///
/// [`ClosingError::Malformed`] for a truncated blob, trailing bytes or a wrong magic or format;
/// [`ClosingError::BadDid`] for a DID that is not a well-formed `did:peer:2`;
/// [`ClosingError::BadKey`] when `public` is not a point; and [`ClosingError::BadSignature`] when
/// any byte of the blob changed or another key signed it.
pub fn verify(blob: &[u8], public: &[u8; 32]) -> Result<String, ClosingError> {
    let (did, unsigned, signature) = parse(blob)?;
    let key = VerifyingKey::from_bytes(public).map_err(|_| ClosingError::BadKey)?;
    key.verify_strict(
        &signed_message(unsigned),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| ClosingError::BadSignature)?;
    Ok(did.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:peer:2.Vz6MkClosed";
    const SECRET: [u8; 32] = [7; 32];

    fn public() -> [u8; 32] {
        SigningKey::from_bytes(&SECRET).verifying_key().to_bytes()
    }

    #[test]
    fn a_signed_closing_verifies_and_names_its_did() {
        let blob = sign(DID, &SECRET).expect("sign");
        assert_eq!(verify(&blob, &public()).as_deref(), Ok(DID));
        assert_eq!(did_of(&blob).as_deref(), Ok(DID));
        assert_eq!(blob.len(), HEADER_LEN + DID.len() + SIGNATURE_LEN);
    }

    #[test]
    fn every_changed_byte_a_cut_blob_and_a_longer_one_are_refused() {
        let blob = sign(DID, &SECRET).expect("sign");
        for index in 0..blob.len() {
            let mut changed = blob.clone();
            changed[index] ^= 1;
            assert!(verify(&changed, &public()).is_err(), "byte {index}");
        }
        for len in [
            0,
            HEADER_LEN,
            SIGNATURE_LEN,
            SIGNATURE_LEN + 3,
            blob.len() - 1,
        ] {
            assert!(verify(&blob[..len], &public()).is_err(), "length {len}");
        }
        let mut longer = blob.clone();
        longer.insert(blob.len() - SIGNATURE_LEN, b'x');
        assert_eq!(verify(&longer, &public()), Err(ClosingError::Malformed));
        longer = blob;
        longer.push(0);
        assert!(verify(&longer, &public()).is_err());
    }

    #[test]
    fn another_key_does_not_verify() {
        let blob = sign(DID, &SECRET).expect("sign");
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert_eq!(verify(&blob, &other), Err(ClosingError::BadSignature));
    }

    #[test]
    fn only_a_peer_2_did_without_a_fragment_is_closed() {
        let long = format!("did:peer:2.V{}", "z".repeat(MAX_DID_LEN));
        for did in [
            "",
            "did:peer:2.",
            "did:web:example.org",
            "did:key:z6MkClosed",
            "did:peer:0z6MkClosed",
            "did:peer:2.Vz6MkClosed#key-1",
            long.as_str(),
        ] {
            assert_eq!(sign(did, &SECRET), Err(ClosingError::BadDid), "{did}");
        }
    }

    /// A signature over a device list, or over the same bytes under another label, closes
    /// nothing.
    #[test]
    fn a_signature_under_another_label_closes_nothing() {
        let mut blob = sign(DID, &SECRET).expect("sign");
        let unsigned = blob.len() - SIGNATURE_LEN;
        blob.truncate(unsigned);
        let mut message = b"nyx-devices/v1\0".to_vec();
        message.extend_from_slice(&blob);
        blob.extend_from_slice(&SigningKey::from_bytes(&SECRET).sign(&message).to_bytes());
        assert_eq!(verify(&blob, &public()), Err(ClosingError::BadSignature));
    }
}
