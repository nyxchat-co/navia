//! Pairwise Olm sessions in the operator's browser: `navia-ratchet` (the hybrid X25519 plus
//! ML-KEM-768 handshake over vodozemac 0.12, then the Double Ratchet) behind byte-slice calls, with the length checks of the boundary and the error
//! codes of the page.
//!
//! The crate behind it is pure and synchronous: every state, an account or a session, is an
//! opaque blob sealed under the engine's 32-byte pickle key, a call takes the blobs it needs and
//! returns the new ones, and the caller stores each returned blob before it uses it. [`wasm`]
//! exposes the same calls with `Uint8Array`s; this module is the plain-Rust half that the native
//! tests drive (a `Uint8Array` cannot exist outside the browser). See `navia-ratchet/README.md`
//! for the semantics of every call, the ciphertext envelope and the error table.
//!
//! In the browser the gateway keeps the sessions of a thread sealed under the content key, with a
//! compare-and-swap on a version, so the engine here holds no state of its own beyond the pickle
//! key.

pub mod wasm;

use navia_ratchet::{
    AccountBlob, Bundle, Decrypted, Encrypted, Inbound, PeerBundle, PublicKey, RatchetEngine,
    SessionBlob, KEM_KEY_LEN, KEY_LEN,
};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub use navia_ratchet::{
    is_pre_key, message_kind, pre_key_one_time_key, pre_key_session_id, MessageKind, RatchetError,
};

/// A 32-byte key from a slice of any length.
fn key32(bytes: &[u8], what: &str) -> Result<[u8; KEY_LEN]> {
    bytes
        .try_into()
        .map_err(|_| Error::invalid(format!("{what} must be 32 bytes")))
}

/// [`RatchetEngine`] with slices in: the engine holds only the pickle key, so it is `Send + Sync`
/// and immutable, and the caller serialises calls per account and per session.
pub struct Engine {
    inner: RatchetEngine,
}

impl Engine {
    /// An engine that seals and opens blobs under `pickle_key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the key is not 32 bytes.
    pub fn new(pickle_key: &[u8]) -> Result<Self> {
        let key = zeroize::Zeroizing::new(key32(pickle_key, "the pickle key")?);
        Ok(Self {
            inner: RatchetEngine::new(*key),
        })
    }

    /// A new account with fresh identity keys and no one-time keys.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`internal`: the system has no randomness).
    pub fn new_account(&self) -> Result<AccountBlob> {
        Ok(self.inner.new_account()?)
    }

    /// Mints one one-time key pair (X25519 and ML-KEM-768) and returns the public halves with the
    /// identity key and the account that holds the private halves. Call it again for every bundle
    /// that is needed: the account keeps at most 256 unused records.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`bad_pickle` for a blob that does not open, `internal`).
    pub fn bundle(&self, account: &[u8]) -> Result<Bundle> {
        Ok(self
            .inner
            .bundle(&AccountBlob::from_bytes(account.to_vec()))?)
    }

    /// The identity key of an account.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`bad_pickle`).
    pub fn identity_key(&self, account: &[u8]) -> Result<PublicKey> {
        Ok(self
            .inner
            .identity_key(&AccountBlob::from_bytes(account.to_vec()))?)
    }

    /// Starts a session towards a peer's bundle; the first `encrypt` makes the pre-key message.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for a key of the wrong length (32 bytes, and 1184 for the KEM
    /// key); [`Error::Ratchet`] (`bad_pickle`, `malformed` for a KEM key that fails validation,
    /// `non_contributory_key`).
    pub fn start_outbound(
        &self,
        account: &[u8],
        peer_ik: &[u8],
        peer_otk: &[u8],
        peer_kem: &[u8],
        peer_caps: u8,
    ) -> Result<SessionBlob> {
        let ik = key32(peer_ik, "the peer identity key")?;
        let otk = key32(peer_otk, "the peer one-time key")?;
        if peer_kem.len() != KEM_KEY_LEN {
            return Err(Error::invalid(format!(
                "the peer KEM key must be {KEM_KEY_LEN} bytes"
            )));
        }
        Ok(self.inner.start_outbound(
            &AccountBlob::from_bytes(account.to_vec()),
            &PeerBundle {
                ik,
                otk,
                kem: peer_kem,
                caps: peer_caps,
            },
        )?)
    }

    /// Builds the receiving session from a pre-key message and decrypts it; the one-time key it
    /// used is gone from the returned account. With `pinned_peer_ik`, the identity key in the
    /// message must be that key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for a pinned key that is not 32 bytes; [`Error::Ratchet`]
    /// (`malformed`, `bad_pickle`, `mismatched_identity_key`, `missing_one_time_key`,
    /// `non_contributory_key`, and `duplicate`, `gap`, `bad_mac` as for [`decrypt`](Self::decrypt)).
    pub fn accept_inbound(
        &self,
        account: &[u8],
        pinned_peer_ik: Option<&[u8]>,
        ct: &[u8],
    ) -> Result<Inbound> {
        let pinned = pinned_peer_ik
            .map(|key| key32(key, "the pinned identity key"))
            .transpose()?;
        Ok(self
            .inner
            .accept_inbound(&AccountBlob::from_bytes(account.to_vec()), pinned, ct)?)
    }

    /// Frames and encrypts `plaintext` (a 20-byte header, no rounding up: the frame is padded
    /// where it is packed); store the returned session before sending the ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`bad_pickle`, `malformed` for a plaintext the framing cannot describe,
    /// `non_contributory_key`, `internal`).
    pub fn encrypt(&self, session: &[u8], plaintext: &[u8]) -> Result<Encrypted> {
        Ok(self
            .inner
            .encrypt(&SessionBlob::from_bytes(session.to_vec()), plaintext)?)
    }

    /// Decrypts a message of an existing session. On an error the caller's session is unchanged.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`malformed`, `bad_pickle`, `duplicate`, `gap`, `bad_mac`,
    /// `non_contributory_key`).
    pub fn decrypt(&self, session: &[u8], ct: &[u8]) -> Result<Decrypted> {
        Ok(self
            .inner
            .decrypt(&SessionBlob::from_bytes(session.to_vec()), ct)?)
    }

    /// The id of a session, a string both sides compute alike.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`bad_pickle`).
    pub fn session_id(&self, session: &[u8]) -> Result<String> {
        Ok(self
            .inner
            .session_id(&SessionBlob::from_bytes(session.to_vec()))?)
    }

    /// The number of completed post-quantum epochs of a session. Both sides count alike, one
    /// apart at most, and the count rises while both keep sending.
    ///
    /// # Errors
    ///
    /// [`Error::Ratchet`] (`bad_pickle`).
    pub fn pq_epoch(&self, session: &[u8]) -> Result<u32> {
        Ok(self
            .inner
            .pq_epoch(&SessionBlob::from_bytes(session.to_vec()))?)
    }
}

/// `kh`, the SHA-256 of a bundle's ML-KEM key (32 bytes): what a QR code or invite link carries
/// so the scanner can check the key it fetched from the mediator.
#[must_use]
pub fn kem_hash(kem: &[u8]) -> [u8; 32] {
    Sha256::digest(kem).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"a plaintext";

    #[test]
    fn the_engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
    }

    #[test]
    fn keys_of_the_wrong_length_are_invalid_arguments() {
        for len in [0, 31, 33] {
            let error = Engine::new(&vec![1; len]).err().expect("refused");
            assert_eq!(error.kind(), "invalid_argument", "pickle key of {len}");
        }
        let e = Engine::new(&[1; 32]).unwrap();
        let account = e.new_account().unwrap();
        let bundle = e.bundle(account.as_bytes()).unwrap();
        let ok = &bundle.ik[..];
        for bad in [&[0u8; 31][..], &[0u8; 33][..], &[][..]] {
            let a = e
                .start_outbound(account.as_bytes(), bad, ok, &bundle.kem, 0)
                .err();
            let b = e
                .start_outbound(account.as_bytes(), ok, bad, &bundle.kem, 0)
                .err();
            let c = e.accept_inbound(account.as_bytes(), Some(bad), &[]).err();
            for error in [a, b, c] {
                assert_eq!(error.expect("refused").kind(), "invalid_argument");
            }
        }
    }

    #[test]
    fn a_kem_key_of_the_wrong_length_is_an_invalid_argument() {
        let e = Engine::new(&[1; 32]).unwrap();
        let account = e.new_account().unwrap();
        let bundle = e.bundle(account.as_bytes()).unwrap();
        for len in [0, 1183, 1185] {
            let error = e
                .start_outbound(
                    account.as_bytes(),
                    &bundle.ik,
                    &bundle.otk,
                    &vec![0; len],
                    0,
                )
                .unwrap_err();
            assert_eq!(error.kind(), "invalid_argument", "kem of {len}");
        }
        let error = e
            .start_outbound(
                account.as_bytes(),
                &bundle.ik,
                &bundle.otk,
                &[0xFF; KEM_KEY_LEN],
                0,
            )
            .unwrap_err();
        assert_eq!(error.kind(), "malformed");
    }

    #[test]
    fn a_crate_error_keeps_its_code_as_the_kind() {
        let e = Engine::new(&[1; 32]).unwrap();
        let other = Engine::new(&[2; 32]).unwrap();
        for core in RatchetError::ALL {
            assert_eq!(Error::Ratchet(core).kind(), core.code());
        }
        let foreign = other.new_account().unwrap();
        assert_eq!(
            e.bundle(foreign.as_bytes()).unwrap_err().kind(),
            "bad_pickle"
        );
        let account = e.new_account().unwrap();
        let bundle = e.bundle(account.as_bytes()).unwrap();
        let session = e
            .start_outbound(
                account.as_bytes(),
                &bundle.ik,
                &bundle.otk,
                &bundle.kem,
                bundle.caps,
            )
            .unwrap();
        let ct = e.encrypt(session.as_bytes(), b"x").unwrap().ct;
        // An account where a session belongs.
        assert_eq!(
            e.decrypt(account.as_bytes(), &ct).unwrap_err().kind(),
            "bad_pickle"
        );
        assert_eq!(
            e.accept_inbound(e.new_account().unwrap().as_bytes(), None, &[9, 0])
                .unwrap_err()
                .kind(),
            "malformed"
        );
        // No message names a key or a plaintext.
        assert_eq!(
            Error::Ratchet(RatchetError::BadMac).to_string(),
            "ratchet: message authentication failed"
        );
    }

    #[test]
    fn two_engines_talk() {
        let alice = Engine::new(&[1; 32]).unwrap();
        let bob = Engine::new(&[2; 32]).unwrap();
        let alice_account = alice.new_account().unwrap();
        let alice_ik = alice.identity_key(alice_account.as_bytes()).unwrap();
        let bundle = bob.bundle(bob.new_account().unwrap().as_bytes()).unwrap();
        let session = alice
            .start_outbound(
                alice_account.as_bytes(),
                &bundle.ik,
                &bundle.otk,
                &bundle.kem,
                bundle.caps,
            )
            .unwrap();
        let sent = alice.encrypt(session.as_bytes(), SECRET).unwrap();
        assert!(is_pre_key(&sent.ct));
        let got = bob
            .accept_inbound(bundle.account.as_bytes(), Some(&alice_ik), &sent.ct)
            .unwrap();
        assert_eq!(&got.plaintext[..], SECRET);
        assert_eq!(got.peer_ik, alice_ik);
        let reply = bob.encrypt(got.session.as_bytes(), b"reply").unwrap();
        let back = alice.decrypt(sent.session.as_bytes(), &reply.ct).unwrap();
        assert_eq!(&back.plaintext[..], b"reply");
        assert_eq!(
            alice.session_id(back.session.as_bytes()).unwrap(),
            bob.session_id(reply.session.as_bytes()).unwrap()
        );
    }
}
