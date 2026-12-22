//! The operator's KEK, taken from a passkey's PRF output.

use crate::error::{Error, Result};
use zeroize::Zeroizing;

use super::operator::OperatorKey;
use super::primitives::{
    hkdf32, open_with, seal_with, subkey, Key, INFO_PASSKEY_KEK, KEY_LEN, LABEL_OPERATOR_KEY,
};

/// The operator's key-encryption key. It seals the operator's long-term X25519 key and nothing
/// else. Each passkey of a seat has a KEK of its own and seals its own copy of the operator key.
pub struct Kek(Key);

impl Kek {
    /// The KEK of a passkey: `HKDF-SHA256(prf, info = "nyx-org-web/passkey-kek/v1")`, where `prf`
    /// is the 32-byte output of the WebAuthn PRF extension evaluated on that same label. The PRF
    /// output is the browser's to keep: it never goes to the gateway.
    ///
    /// # Errors
    ///
    /// Never in practice; the HKDF output length is fixed.
    pub fn from_prf(prf: &[u8; KEY_LEN]) -> Result<Self> {
        hkdf32(prf, &[INFO_PASSKEY_KEK]).map(Self)
    }

    /// Seals the operator key's secret for storage on the gateway.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn seal_operator_key(&self, operator: &OperatorKey, aad: &[u8]) -> Result<Vec<u8>> {
        let scalar = Zeroizing::new(operator.secret.to_bytes());
        seal_with(&subkey(&self.0, LABEL_OPERATOR_KEY)?, aad, &scalar[..])
    }

    /// Opens a sealed operator key.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong KEK, wrong `aad` or a tampered blob.
    pub fn open_operator_key(&self, aad: &[u8], sealed: &[u8]) -> Result<OperatorKey> {
        let bytes = open_with(&subkey(&self.0, LABEL_OPERATOR_KEY)?, aad, sealed)?;
        let secret: [u8; KEY_LEN] = bytes[..].try_into().map_err(|_| Error::Decrypt)?;
        OperatorKey::from_secret_bytes(Zeroizing::new(secret))
    }
}
