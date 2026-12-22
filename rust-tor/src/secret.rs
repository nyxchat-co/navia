//! The proxy secret: the password every SOCKS5 connection must present.
//!
//! One secret per session, from the operating system's CSPRNG (256 bits, shown as 64 lowercase hex
//! characters). It lives in memory only, is handed to the app by `TorManager::proxy_secret`, and is
//! wiped (zeroized and dropped) when the session stops, so the next `start` has a new one and a
//! connection that still holds the old one is refused. Other apps on the phone can reach the
//! loopback ports but cannot know it.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::TorError;

/// Random bytes in a secret (256 bits).
const SECRET_BYTES: usize = 32;
/// Length of the secret as the app sees it and as the SOCKS password carries it.
pub(crate) const SECRET_LEN: usize = SECRET_BYTES * 2;

/// The secret of one session. `None` once wiped: a wiped secret matches nothing.
///
/// Concurrency: `Send + Sync`; the listener tasks verify against it while `stop` wipes it.
pub(crate) struct ProxySecret {
    hex: Mutex<Option<Zeroizing<String>>>,
}

impl fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySecret").finish_non_exhaustive()
    }
}

impl ProxySecret {
    /// A fresh random secret.
    ///
    /// # Errors
    /// `TorError::Internal` when the operating system has no randomness to give.
    pub(crate) fn generate() -> Result<Self, TorError> {
        let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
        getrandom::getrandom(raw.as_mut_slice()).map_err(|_| TorError::Internal)?;
        let mut hex = Zeroizing::new(String::with_capacity(SECRET_LEN));
        for byte in raw.iter() {
            for nibble in [byte >> 4, byte & 0x0f] {
                hex.push(char::from(b"0123456789abcdef"[usize::from(nibble)]));
            }
        }
        Ok(Self::from_hex(hex))
    }

    fn from_hex(hex: Zeroizing<String>) -> Self {
        Self {
            hex: Mutex::new(Some(hex)),
        }
    }

    /// A secret with a chosen value (tests).
    #[cfg(test)]
    pub(crate) fn fixed(hex: &str) -> Self {
        Self::from_hex(Zeroizing::new(hex.to_string()))
    }

    fn lock(&self) -> MutexGuard<'_, Option<Zeroizing<String>>> {
        // The guarded value is replaced whole, so a poisoned lock holds nothing half-written.
        self.hex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The secret for the app, or `None` once wiped. The copy is the caller's to guard.
    pub(crate) fn reveal(&self) -> Option<String> {
        self.lock().as_ref().map(|s| s.as_str().to_string())
    }

    /// Whether `candidate` is the secret. The comparison takes the same time wherever the first
    /// difference is; only the length (a public constant) can end it early. A wiped secret never
    /// matches.
    pub(crate) fn verify(&self, candidate: &[u8]) -> bool {
        match self.lock().as_ref() {
            Some(secret) => bool::from(secret.as_bytes().ct_eq(candidate)),
            None => false,
        }
    }

    /// Zeroize and drop the secret. Idempotent.
    pub(crate) fn wipe(&self) {
        // Dropping the `Zeroizing` zeroizes the string's bytes.
        drop(self.lock().take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_64_hex_characters_and_never_repeats() {
        let a = ProxySecret::generate().unwrap();
        let b = ProxySecret::generate().unwrap();
        let (a, b) = (a.reveal().unwrap(), b.reveal().unwrap());
        for s in [&a, &b] {
            assert_eq!(s.len(), SECRET_LEN);
            assert!(s
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        }
        assert_ne!(a, b);
        // Not a degenerate value: 256 random bits are never all one digit.
        assert!(a.bytes().any(|c| c != a.as_bytes()[0]));
    }

    #[test]
    fn verify_matches_the_whole_secret_only() {
        let s = ProxySecret::generate().unwrap();
        let hex = s.reveal().unwrap();
        assert!(s.verify(hex.as_bytes()));
        assert!(!s.verify(b""));
        assert!(!s.verify(&hex.as_bytes()[..SECRET_LEN - 1]));
        assert!(!s.verify(format!("{hex}0").as_bytes()));
        let mut last_off = hex.clone().into_bytes();
        last_off[SECRET_LEN - 1] ^= 1;
        assert!(!s.verify(&last_off));
        let mut first_off = hex.into_bytes();
        first_off[0] ^= 1;
        assert!(!s.verify(&first_off));
    }

    #[test]
    fn a_wiped_secret_matches_nothing_and_is_gone() {
        let s = ProxySecret::generate().unwrap();
        let hex = s.reveal().unwrap();
        s.wipe();
        assert!(s.reveal().is_none());
        assert!(!s.verify(hex.as_bytes()));
        // Neither the empty password nor zero bytes match a wiped value.
        assert!(!s.verify(b""));
        assert!(!s.verify(&[0u8; SECRET_LEN]));
        s.wipe();
    }

    #[test]
    fn debug_shows_no_value() {
        let s = ProxySecret::fixed("abc");
        assert!(!format!("{s:?}").contains("abc"));
    }
}
