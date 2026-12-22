//! UniFFI surface of `navia-ratchet`: pairwise Olm sessions (3DH and Double Ratchet) as blob-in,
//! blob-out calls for Kotlin and Swift.
//!
//! The crate behind it is pure and synchronous. Every state, an account or a session, is an opaque
//! byte array sealed under the 32-byte pickle key the engine was built with; a call takes the
//! blobs it needs and returns the new ones, and the caller stores each returned blob before it uses
//! it for anything else. A failing call returns an error and changes nothing, so the blob the
//! caller holds stays valid. See `navia-ratchet/README.md` for the semantics of every call and the
//! ciphertext envelope.
//!
//! # Concurrency
//!
//! [`RatchetEngine`] holds only the pickle key, so it is `Send + Sync` and immutable after
//! construction; any number of threads may share one. Two calls on the same blob both succeed and
//! the later store wins, which would reuse a message key, so the caller serialises calls per
//! account and per session.
//!
//! # Secrets
//!
//! Keys, blobs and plaintexts cross as byte arrays and are never logged: the records below print
//! lengths only, and the error messages are fixed codes. The Rust side wipes the copies it makes
//! of the pickle key and of an input plaintext. UniFFI's own buffers that carry the arguments and
//! the results across the boundary are not scrubbed by this module, and the returned `ByteArray`s
//! are the caller's to zero after use.
//!
//! A panic inside a call is caught by UniFFI and reaches the caller as its internal error; the
//! crate has no input that panics (arbitrary bytes as ciphertext or blob return an error).

use std::fmt;

use navia_ratchet::{
    is_pre_key, message_kind, pre_key_one_time_key, pre_key_session_id, AccountBlob, MessageKind,
    PeerBundle, RatchetEngine as Engine, RatchetError as CoreError, SessionBlob, KEM_KEY_LEN,
    KEY_LEN,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Why a ratchet call failed.
///
/// The message of every variant is its stable lower-case code, the same string as
/// `navia_ratchet::RatchetError::code()`: `duplicate`, `gap`, `bad_mac`, `missing_one_time_key`,
/// `mismatched_identity_key`, `non_contributory_key`, `malformed`, `bad_pickle`, `internal`, plus
/// `invalid_argument` for a key of the wrong length (checked at this boundary, before the crate
/// is called). Branch on the variant; the message is for logs. No message carries key material or
/// content.
///
/// What each failure means for the app (the full table is in `navia-ratchet/README.md`):
///
/// * `Duplicate`, `Gap`, `BadMac`: not proof against the session. They are decided before or
///   without authentication, so try the peer's other sessions first, and reset only when none of
///   them decrypts the frame.
/// * `MissingOneTimeKey`: also what a replayed pre-key message gives.
/// * `MismatchedIdentityKey`: refuse; a pinned identity key changes only through a proven `init`.
/// * `NonContributoryKey`, `Malformed`: deterministic, drop the input.
/// * `BadPickle`: a local fault (wrong pickle key, corrupt row), not the peer's.
/// * `InvalidArgument`: the caller passed a key of the wrong length.
/// * `Malformed` also covers a KEM key that has the right length but fails validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum RatchetError {
    /// The message key was already used, or was discarded after more than 40 later messages of
    /// its chain had arrived.
    #[error("duplicate")]
    Duplicate,
    /// The message is more than 2000 messages ahead of its chain.
    #[error("gap")]
    Gap,
    /// The MAC of the message does not verify.
    #[error("bad_mac")]
    BadMac,
    /// A pre-key message names a one-time key the account does not have (used up, never issued,
    /// or already consumed by an earlier pre-key message).
    #[error("missing_one_time_key")]
    MissingOneTimeKey,
    /// The identity key of a pre-key message differs from the pinned identity key of the peer.
    #[error("mismatched_identity_key")]
    MismatchedIdentityKey,
    /// A Diffie-Hellman input was a low-order point.
    #[error("non_contributory_key")]
    NonContributoryKey,
    /// The input is not what its type says: a bad envelope, an undecodable message or a plaintext whose framing is not exact.
    #[error("malformed")]
    Malformed,
    /// The blob does not open under this pickle key.
    #[error("bad_pickle")]
    BadPickle,
    /// Something that should not happen: allocation failure, or vodozemac returning less than it
    /// promises.
    #[error("internal")]
    Internal,
    /// A key argument has the wrong length: not 32 bytes, or a KEM key that is not 1184.
    #[error("invalid_argument")]
    InvalidArgument,
}

impl RatchetError {
    /// The stable lower-case code, equal to the message.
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
            RatchetError::InvalidArgument => "invalid_argument",
        }
    }
}

// No wildcard arm: a variant added to the crate's error breaks the build here.
impl From<CoreError> for RatchetError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Duplicate => RatchetError::Duplicate,
            CoreError::Gap => RatchetError::Gap,
            CoreError::BadMac => RatchetError::BadMac,
            CoreError::MissingOneTimeKey => RatchetError::MissingOneTimeKey,
            CoreError::MismatchedIdentityKey => RatchetError::MismatchedIdentityKey,
            CoreError::NonContributoryKey => RatchetError::NonContributoryKey,
            CoreError::Malformed => RatchetError::Malformed,
            CoreError::BadPickle => RatchetError::BadPickle,
            CoreError::Internal => RatchetError::Internal,
        }
    }
}

/// Whether a ciphertext starts a session or belongs to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RatchetMessageKind {
    /// Carries the keys to build the receiver's session; sent until the sender has received
    /// something back. Open it with `accept_inbound`, or with `decrypt` when the session exists.
    PreKey,
    /// An ordinary message of an established session. Open it with `decrypt`.
    Normal,
}

impl From<MessageKind> for RatchetMessageKind {
    fn from(kind: MessageKind) -> Self {
        match kind {
            MessageKind::PreKey => RatchetMessageKind::PreKey,
            MessageKind::Normal => RatchetMessageKind::Normal,
        }
    }
}

/// An account after `bundle`: the one-time keys it just published.
///
/// Not `Debug` with content: the account is a sealed secret, so only its length prints.
#[derive(uniffi::Record)]
pub struct RatchetBundle {
    /// The new account blob. It holds the private half of `otk` and must replace the stored one.
    pub account: Vec<u8>,
    /// The account's identity key, 32 bytes.
    pub ik: Vec<u8>,
    /// The fresh one-time key, 32 bytes, for the peer's `start_outbound`.
    pub otk: Vec<u8>,
    /// The paired ML-KEM-768 encapsulation key, 1184 bytes, for the peer's `start_outbound`.
    pub kem: Vec<u8>,
    /// The capability byte published with this bundle; the peer passes it back unchanged.
    pub caps: u8,
}

/// The result of `accept_inbound`: the receiving session built from a pre-key message, and what
/// the message said. `account` and `session` change together: store both in one transaction.
#[derive(uniffi::Record)]
pub struct RatchetInbound {
    /// The account blob without the one-time key the message used. It must replace the stored one.
    pub account: Vec<u8>,
    /// The new session blob.
    pub session: Vec<u8>,
    /// The sender's identity key, 32 bytes: the pinned one, or the one in the message when none
    /// was pinned. Pin it only once the envelope around the frame has proven who sent it.
    pub peer_ik: Vec<u8>,
    /// The decrypted content, framing removed.
    pub plaintext: Vec<u8>,
}

/// The result of `encrypt`.
#[derive(uniffi::Record)]
pub struct RatchetEncrypted {
    /// The new session blob. Store it before sending `ct`.
    pub session: Vec<u8>,
    /// The ciphertext envelope to carry in the DIDComm body.
    pub ct: Vec<u8>,
}

/// The result of `decrypt`.
#[derive(uniffi::Record)]
pub struct RatchetDecrypted {
    /// The new session blob. Store it before acting on `plaintext`.
    pub session: Vec<u8>,
    /// The decrypted content, framing removed.
    pub plaintext: Vec<u8>,
}

// Lengths only: a derived Debug would print blobs, keys and the plaintext.
impl fmt::Debug for RatchetBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetBundle")
            .field("account", &format_args!("{} bytes", self.account.len()))
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RatchetInbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetInbound")
            .field("account", &format_args!("{} bytes", self.account.len()))
            .field("session", &format_args!("{} bytes", self.session.len()))
            .field("plaintext", &format_args!("{} bytes", self.plaintext.len()))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RatchetEncrypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetEncrypted")
            .field("session", &format_args!("{} bytes", self.session.len()))
            .field("ct", &format_args!("{} bytes", self.ct.len()))
            .finish()
    }
}

impl fmt::Debug for RatchetDecrypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetDecrypted")
            .field("session", &format_args!("{} bytes", self.session.len()))
            .field("plaintext", &format_args!("{} bytes", self.plaintext.len()))
            .finish()
    }
}

/// A 32-byte key from a byte array of any length.
fn key32(bytes: &[u8]) -> Result<[u8; KEY_LEN], RatchetError> {
    bytes.try_into().map_err(|_| RatchetError::InvalidArgument)
}

/// Pairwise Olm (hybrid handshake plus Double Ratchet) sessions, every state a blob in and a new blob out.
///
/// Holds only the pickle key (32 random bytes, device-bound, kept out of every backup), so it is
/// `Send + Sync` and immutable; see the module docs for what the caller must serialise.
///
/// # Example
///
/// ```kotlin
/// val engine = RatchetEngine(pickleKey)
/// val bob = engine.bundle(engine.newAccount())              // store bob.account, publish ik + otk
/// val session = engine.startOutbound(aliceAccount, bob.ik, bob.otk, bob.kem, bob.caps)
/// val sent = engine.encrypt(session, "hello".toByteArray()) // store sent.session, send sent.ct
/// val got = engine.acceptInbound(bob.account, aliceIk, sent.ct)
/// ```
#[derive(uniffi::Object)]
pub struct RatchetEngine {
    engine: Engine,
}

#[uniffi::export]
impl RatchetEngine {
    /// Creates an engine that seals and opens blobs under `pickle_key`. The engine keeps its own
    /// copy, wiped when the object is freed; the caller zeroes the array it passed.
    ///
    /// # Arguments
    ///
    /// * `pickle_key` - 32 random bytes, bound to the device and kept out of backups
    ///
    /// # Errors
    ///
    /// - `InvalidArgument`: `pickle_key` is not 32 bytes
    #[uniffi::constructor]
    pub fn new(pickle_key: Vec<u8>) -> Result<Self, RatchetError> {
        let pickle_key = Zeroizing::new(pickle_key);
        let key = Zeroizing::new(key32(&pickle_key)?);
        Ok(Self {
            engine: Engine::new(*key),
        })
    }

    /// A new account with fresh identity keys and no one-time keys.
    ///
    /// # Errors
    ///
    /// - `Internal`: the system has no randomness
    pub fn new_account(&self) -> Result<Vec<u8>, RatchetError> {
        Ok(self.engine.new_account()?.into_bytes())
    }

    /// Mints one one-time key pair (X25519 and ML-KEM-768), stores both private halves and returns
    /// the public halves with the identity key. The returned account must replace the stored one.
    /// This is also the replenishment: call it again for every bundle that is needed. The account
    /// keeps at most 256 unused records, and a bundle stops working after 256 newer ones.
    ///
    /// # Errors
    ///
    /// - `BadPickle`: `account` does not open under the pickle key
    /// - `Internal`: vodozemac created no key
    pub fn bundle(&self, account: Vec<u8>) -> Result<RatchetBundle, RatchetError> {
        let bundle = self.engine.bundle(&AccountBlob::from_bytes(account))?;
        Ok(RatchetBundle {
            account: bundle.account.into_bytes(),
            ik: bundle.ik.to_vec(),
            otk: bundle.otk.to_vec(),
            kem: bundle.kem,
            caps: bundle.caps,
        })
    }

    /// The identity key of an account, 32 bytes.
    ///
    /// # Errors
    ///
    /// - `BadPickle`: `account` does not open under the pickle key
    pub fn identity_key(&self, account: Vec<u8>) -> Result<Vec<u8>, RatchetError> {
        let key = self
            .engine
            .identity_key(&AccountBlob::from_bytes(account))?;
        Ok(key.to_vec())
    }

    /// Starts a session towards a peer's bundle. Nothing is sent yet: the first `encrypt` on the
    /// returned session produces the pre-key message. The account does not change.
    ///
    /// # Arguments
    ///
    /// * `account` - Your account blob
    /// * `peer_ik`, `peer_otk` - The peer's identity key and one-time key from its bundle, 32 bytes each
    /// * `peer_kem` - The peer's ML-KEM-768 encapsulation key from the same bundle, 1184 bytes
    /// * `peer_caps` - The capability byte of the bundle, passed back unchanged
    ///
    /// # Returns
    ///
    /// The new session blob. Store it before the first `encrypt`.
    ///
    /// # Errors
    ///
    /// - `InvalidArgument`: `peer_ik` or `peer_otk` is not 32 bytes, or `peer_kem` not 1184
    /// - `BadPickle`: `account` does not open under the pickle key
    /// - `Malformed`: `peer_kem` fails the ML-KEM key validity check
    /// - `NonContributoryKey`: `peer_ik` or `peer_otk` is a low-order point
    pub fn start_outbound(
        &self,
        account: Vec<u8>,
        peer_ik: Vec<u8>,
        peer_otk: Vec<u8>,
        peer_kem: Vec<u8>,
        peer_caps: u8,
    ) -> Result<Vec<u8>, RatchetError> {
        if peer_kem.len() != KEM_KEY_LEN {
            return Err(RatchetError::InvalidArgument);
        }
        let session = self.engine.start_outbound(
            &AccountBlob::from_bytes(account),
            &PeerBundle {
                ik: key32(&peer_ik)?,
                otk: key32(&peer_otk)?,
                kem: &peer_kem,
                caps: peer_caps,
            },
        )?;
        Ok(session.into_bytes())
    }

    /// Builds the receiving session from a pre-key message and decrypts it. The one-time key the
    /// message used is removed from the returned account, so a replay fails with
    /// `MissingOneTimeKey`; the returned account must replace the stored one.
    ///
    /// With `pinned_peer_ik`, the identity key inside the message must equal it. Without one, the
    /// key in the message is taken as is and returned as `peer_ik`.
    ///
    /// # Arguments
    ///
    /// * `account` - Your account blob, which holds the one-time key the message names
    /// * `pinned_peer_ik` - The sender's identity key as you pinned it, 32 bytes, or unset on first contact
    /// * `ct` - The pre-key ciphertext envelope
    ///
    /// # Errors
    ///
    /// - `InvalidArgument`: `pinned_peer_ik` is set and not 32 bytes
    /// - `Malformed`: a bad envelope, a normal message, or a v1 session config
    /// - `BadPickle`: `account` does not open under the pickle key
    /// - `MismatchedIdentityKey`, `MissingOneTimeKey`, `NonContributoryKey`
    /// - `Duplicate`, `Gap`, `BadMac`: as for `decrypt`
    pub fn accept_inbound(
        &self,
        account: Vec<u8>,
        pinned_peer_ik: Option<Vec<u8>>,
        ct: Vec<u8>,
    ) -> Result<RatchetInbound, RatchetError> {
        let pinned = pinned_peer_ik.as_deref().map(key32).transpose()?;
        let inbound = self
            .engine
            .accept_inbound(&AccountBlob::from_bytes(account), pinned, &ct)?;
        Ok(RatchetInbound {
            account: inbound.account.into_bytes(),
            session: inbound.session.into_bytes(),
            peer_ik: inbound.peer_ik.to_vec(),
            plaintext: inbound.plaintext.to_vec(),
        })
    }

    /// Frames and encrypts `plaintext`: a 16-byte random prefix and a u32 length in front of
    /// the data, and no rounding up to a size class, so the ciphertext is a few dozen bytes
    /// longer than the plaintext in 16-byte steps. The frame that carries it is padded to a
    /// size class where it is packed (`pack_direct`, `pack_routed`). The message is a pre-key
    /// message until the session has decrypted one message from the peer, a normal one after
    /// that. Store the returned session before sending the ciphertext.
    ///
    /// # Arguments
    ///
    /// * `session` - The session blob
    /// * `plaintext` - The content to encrypt; the engine wipes its copy
    ///
    /// # Errors
    ///
    /// - `BadPickle`: `session` does not open under the pickle key
    /// - `Malformed`: `plaintext` is longer than a u32 can describe
    /// - `NonContributoryKey`, `Internal`
    pub fn encrypt(
        &self,
        session: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<RatchetEncrypted, RatchetError> {
        let plaintext = Zeroizing::new(plaintext);
        let encrypted = self
            .engine
            .encrypt(&SessionBlob::from_bytes(session), &plaintext)?;
        Ok(RatchetEncrypted {
            session: encrypted.session.into_bytes(),
            ct: encrypted.ct,
        })
    }

    /// Decrypts a message of an existing session (pre-key or normal) and strips the framing. On
    /// any error the session blob the caller holds is unchanged.
    ///
    /// # Arguments
    ///
    /// * `session` - The session blob
    /// * `ct` - The ciphertext envelope the peer sent
    ///
    /// # Errors
    ///
    /// - `Malformed`: a bad envelope or a plaintext whose framing is not exact
    /// - `BadPickle`: `session` does not open under the pickle key
    /// - `Duplicate`, `Gap`, `BadMac`: see `RatchetError`; with several sessions per peer, read
    ///   them as "not this session" until every session has failed
    /// - `NonContributoryKey`
    pub fn decrypt(&self, session: Vec<u8>, ct: Vec<u8>) -> Result<RatchetDecrypted, RatchetError> {
        let decrypted = self
            .engine
            .decrypt(&SessionBlob::from_bytes(session), &ct)?;
        Ok(RatchetDecrypted {
            session: decrypted.session.into_bytes(),
            plaintext: decrypted.plaintext.to_vec(),
        })
    }

    /// The id of a session, a string both sides compute alike.
    ///
    /// # Errors
    ///
    /// - `BadPickle`: `session` does not open under the pickle key
    pub fn session_id(&self, session: Vec<u8>) -> Result<String, RatchetError> {
        Ok(self.engine.session_id(&SessionBlob::from_bytes(session))?)
    }

    /// The number of completed post-quantum epochs of a session. Both sides count alike, one
    /// apart at most, and the count rises while both keep sending.
    ///
    /// # Errors
    ///
    /// - `BadPickle`: `session` does not open under the pickle key
    pub fn session_pq_epoch(&self, session: Vec<u8>) -> Result<u32, RatchetError> {
        Ok(self.engine.pq_epoch(&SessionBlob::from_bytes(session))?)
    }
}

/// `kh`, the SHA-256 of a bundle's ML-KEM key: the 32 bytes a QR code or invite link carries
/// (base64url without padding) so the scanner can check the key it fetched from the mediator.
///
/// Never fails: any byte array has a hash.
#[uniffi::export]
pub fn ratchet_kem_hash(kem: Vec<u8>) -> Vec<u8> {
    Sha256::digest(&kem).to_vec()
}

/// The kind of a ciphertext, from its envelope header alone.
///
/// # Errors
///
/// - `Malformed`: the version or the type byte is unknown
#[uniffi::export]
pub fn ratchet_message_kind(ct: Vec<u8>) -> Result<RatchetMessageKind, RatchetError> {
    Ok(message_kind(&ct)?.into())
}

/// Whether the ciphertext is a pre-key message. `false` for a normal message and for anything that
/// is not a valid envelope; use `ratchet_message_kind` to tell those apart.
#[uniffi::export]
pub fn ratchet_is_pre_key(ct: Vec<u8>) -> bool {
    is_pre_key(&ct)
}

/// The id of the session a pre-key message builds (the string `session_id` gives for either side's
/// session), so the app can look the session up before it chooses between `decrypt` and
/// `accept_inbound`.
///
/// # Errors
///
/// - `Malformed`: the ciphertext is not a decodable pre-key message
#[uniffi::export]
pub fn ratchet_pre_key_session_id(ct: Vec<u8>) -> Result<String, RatchetError> {
    Ok(pre_key_session_id(&ct)?)
}

/// The one-time key (32 bytes) a pre-key message names, read from the header without decrypting.
///
/// # Errors
///
/// - `Malformed`: the ciphertext is a normal message, truncated, or not a decodable pre-key message
#[uniffi::export]
pub fn ratchet_pre_key_one_time_key(ct: Vec<u8>) -> Result<Vec<u8>, RatchetError> {
    Ok(pre_key_one_time_key(&ct)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    const SECRET: &[u8] = b"the plaintext that must never be printed";

    fn engine() -> RatchetEngine {
        RatchetEngine::new(KEY.to_vec()).unwrap()
    }

    #[test]
    fn the_engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RatchetEngine>();
    }

    #[test]
    fn a_pickle_key_of_the_wrong_length_is_refused() {
        for len in [0, 1, 31, 33, 64] {
            let error = RatchetEngine::new(vec![1; len]).err().expect("refused");
            assert_eq!(error, RatchetError::InvalidArgument, "length {len}");
        }
        assert!(RatchetEngine::new(vec![1; 32]).is_ok());
    }

    #[test]
    fn peer_keys_of_the_wrong_length_are_refused_before_the_crate_is_called() {
        let e = engine();
        let account = e.new_account().unwrap();
        let bundle = e.bundle(account.clone()).unwrap();
        for bad in [vec![], vec![0; 31], vec![0; 33]] {
            let outbound = e.start_outbound(
                account.clone(),
                bad.clone(),
                bundle.otk.clone(),
                bundle.kem.clone(),
                bundle.caps,
            );
            assert_eq!(outbound.err(), Some(RatchetError::InvalidArgument));
            let outbound = e.start_outbound(
                account.clone(),
                bundle.ik.clone(),
                bad.clone(),
                bundle.kem.clone(),
                bundle.caps,
            );
            assert_eq!(outbound.err(), Some(RatchetError::InvalidArgument));
            let ct = e
                .encrypt(
                    e.start_outbound(
                        account.clone(),
                        bundle.ik.clone(),
                        bundle.otk.clone(),
                        bundle.kem.clone(),
                        bundle.caps,
                    )
                    .unwrap(),
                    b"x".to_vec(),
                )
                .unwrap()
                .ct;
            let inbound = e.accept_inbound(bundle.account.clone(), Some(bad), ct);
            assert_eq!(inbound.err(), Some(RatchetError::InvalidArgument));
        }
    }

    #[test]
    fn a_kem_key_of_the_wrong_length_is_refused_and_a_bad_one_is_malformed() {
        let e = engine();
        let account = e.new_account().unwrap();
        let bundle = e.bundle(account.clone()).unwrap();
        for len in [0, 1183, 1185] {
            let outbound = e.start_outbound(
                account.clone(),
                bundle.ik.clone(),
                bundle.otk.clone(),
                vec![0; len],
                0,
            );
            assert_eq!(outbound.err(), Some(RatchetError::InvalidArgument));
        }
        // 1184 bytes, but 0xFF coefficients are not reduced mod q: fails the FIPS 203 check.
        let outbound = e.start_outbound(account, bundle.ik, bundle.otk, vec![0xFF; KEM_KEY_LEN], 0);
        assert_eq!(outbound.err(), Some(RatchetError::Malformed));
    }

    #[test]
    fn kem_hash_is_sha256() {
        assert_eq!(
            ratchet_kem_hash(b"abc".to_vec()),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    #[test]
    fn two_engines_talk_through_the_ffi_calls() {
        let alice = engine();
        let bob = engine();
        let alice_account = alice.new_account().unwrap();
        let alice_ik = alice.identity_key(alice_account.clone()).unwrap();
        let bundle = bob.bundle(bob.new_account().unwrap()).unwrap();
        assert_eq!(bundle.ik.len(), 32);
        assert_eq!(bundle.otk.len(), 32);
        assert_eq!(bundle.kem.len(), 1184);
        assert_eq!(bundle.caps, 0);

        let session = alice
            .start_outbound(
                alice_account,
                bundle.ik.clone(),
                bundle.otk.clone(),
                bundle.kem.clone(),
                bundle.caps,
            )
            .unwrap();
        let sent = alice.encrypt(session, SECRET.to_vec()).unwrap();
        assert!(ratchet_is_pre_key(sent.ct.clone()));
        assert_eq!(
            ratchet_message_kind(sent.ct.clone()),
            Ok(RatchetMessageKind::PreKey)
        );
        let session_id = ratchet_pre_key_session_id(sent.ct.clone()).unwrap();

        let inbound = bob
            .accept_inbound(
                bundle.account.clone(),
                Some(alice_ik.clone()),
                sent.ct.clone(),
            )
            .unwrap();
        assert_eq!(inbound.plaintext, SECRET);
        assert_eq!(inbound.peer_ik, alice_ik);
        assert_eq!(bob.session_id(inbound.session.clone()).unwrap(), session_id);

        let reply = bob.encrypt(inbound.session, b"reply".to_vec()).unwrap();
        assert!(!ratchet_is_pre_key(reply.ct.clone()));
        let got = alice.decrypt(sent.session, reply.ct).unwrap();
        assert_eq!(got.plaintext, b"reply");
        assert_eq!(alice.session_id(got.session).unwrap(), session_id);

        // The account that accepted the pre-key message no longer holds its one-time key.
        let replay = bob.accept_inbound(inbound.account, Some(alice_ik), sent.ct);
        assert_eq!(replay.err(), Some(RatchetError::MissingOneTimeKey));
    }

    #[test]
    fn a_failed_call_returns_the_crates_error_and_nothing_else() {
        let e = engine();
        let other = RatchetEngine::new(vec![9; 32]).unwrap();
        let foreign = other.new_account().unwrap();
        assert_eq!(
            e.bundle(foreign.clone()).err(),
            Some(RatchetError::BadPickle)
        );
        assert_eq!(e.identity_key(foreign).err(), Some(RatchetError::BadPickle));
        let account = e.new_account().unwrap();
        let bundle = e.bundle(account.clone()).unwrap();
        let session = e
            .start_outbound(
                account.clone(),
                bundle.ik,
                bundle.otk,
                bundle.kem,
                bundle.caps,
            )
            .unwrap();
        let ct = e.encrypt(session, b"x".to_vec()).unwrap().ct;
        assert_eq!(
            e.decrypt(account, ct).err(),
            Some(RatchetError::BadPickle),
            "an account passed as a session"
        );
        assert_eq!(ratchet_message_kind(vec![]), Err(RatchetError::Malformed));
        assert_eq!(
            ratchet_message_kind(vec![9, 0]),
            Err(RatchetError::Malformed)
        );
        assert_eq!(
            ratchet_pre_key_session_id(vec![1, 1, 0]),
            Err(RatchetError::Malformed)
        );
        assert!(!ratchet_is_pre_key(vec![]));
    }

    #[test]
    fn every_core_error_maps_to_a_variant_with_its_code() {
        let mut seen = Vec::new();
        for core in CoreError::ALL {
            let mapped = RatchetError::from(core);
            assert_eq!(mapped.code(), core.code());
            assert_eq!(mapped.to_string(), core.code());
            assert!(!seen.contains(&mapped), "{core:?} shares a variant");
            seen.push(mapped);
        }
        // Everything the crate can say, plus the one code of this boundary.
        assert_eq!(seen.len(), CoreError::ALL.len());
        assert_eq!(RatchetError::InvalidArgument.code(), "invalid_argument");
        assert_eq!(
            RatchetError::InvalidArgument.to_string(),
            "invalid_argument"
        );
        assert!(CoreError::ALL
            .iter()
            .all(|c| c.code() != "invalid_argument"));
    }

    #[test]
    fn debug_output_holds_no_secrets() {
        let alice = engine();
        let bob = engine();
        let alice_account = alice.new_account().unwrap();
        let bundle = bob.bundle(bob.new_account().unwrap()).unwrap();
        let session = alice
            .start_outbound(
                alice_account,
                bundle.ik.clone(),
                bundle.otk.clone(),
                bundle.kem.clone(),
                bundle.caps,
            )
            .unwrap();
        let encrypted = alice.encrypt(session, SECRET.to_vec()).unwrap();
        let inbound = bob
            .accept_inbound(bundle.account.clone(), None, encrypted.ct.clone())
            .unwrap();
        let reply = bob
            .encrypt(inbound.session.clone(), SECRET.to_vec())
            .unwrap();
        let decrypted = alice.decrypt(encrypted.session.clone(), reply.ct).unwrap();
        // The records really hold the data the output must not show.
        assert_eq!(inbound.plaintext, SECRET);
        assert_eq!(decrypted.plaintext, SECRET);

        let printed = format!(
            "{bundle:?} {inbound:?} {encrypted:?} {decrypted:?} {:?}",
            RatchetError::BadPickle
        );
        assert!(printed.contains("bytes"));
        assert!(!printed.contains("plaintext that must"));
        assert!(!printed.contains(&format!("{:?}", SECRET)));
        for blob in [&bundle.account, &bundle.ik, &bundle.otk, &inbound.peer_ik] {
            assert!(!printed.contains(&format!("{:?}", &blob[..8])));
        }
        for blob in [
            &encrypted.session,
            &encrypted.ct,
            &inbound.session,
            &inbound.account,
        ] {
            assert!(!printed.contains(&format!("{:?}", &blob[..8])));
        }
    }
}
