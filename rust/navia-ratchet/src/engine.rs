//! `RatchetEngine`: pairwise Olm sessions as pure functions from blobs to blobs.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use vodozemac::olm::{OlmMessage, Session, SessionConfig, SessionKeys};
use vodozemac::{Curve25519PublicKey, Curve25519SecretKey};
use zeroize::Zeroizing;

use crate::envelope::{self, Body};
use crate::error::RatchetError;
use crate::handshake::{self, InitiatorRandomness, PeerKeys, ResponderKeys, KEM_SEED_LEN};
use crate::pq::{Header, MessageKeys, Pq, Role};
use crate::state::{self, random, AccountState, Kind, Pending, Prekey, SessionState, MAX_RECORDS};

/// Decrypted message content. Zeroized when dropped; its `Debug` prints the length only.
pub type Plaintext = Zeroizing<Vec<u8>>;

macro_rules! blob {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(Vec<u8>);

        impl $name {
            /// Wraps bytes that an earlier call returned (or that a store read back).
            #[must_use]
            pub fn from_bytes(bytes: Vec<u8>) -> Self {
                Self(bytes)
            }

            /// The bytes to store.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// The bytes to store, by value.
            #[must_use]
            pub fn into_bytes(self) -> Vec<u8> {
                self.0
            }
        }

        // The content is encrypted, but a blob in a log is still a key-recovery target.
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), self.0.len())
            }
        }
    };
}

blob! {
    /// The account state (identity key and unused prekeys) sealed under the engine's pickle key. Opaque.
    AccountBlob
}
blob! {
    /// A session state sealed under the engine's pickle key. Opaque.
    SessionBlob
}

/// Length of the pickle key and of every public key, in bytes.
pub const KEY_LEN: usize = 32;

/// A public identity or one-time key (Curve25519).
pub type PublicKey = [u8; KEY_LEN];

/// Result of [`RatchetEngine::bundle`].
pub struct Bundle {
    /// The account, now holding the private half of `otk`.
    pub account: AccountBlob,
    /// The account's identity key.
    pub ik: PublicKey,
    /// A fresh X25519 one-time key.
    pub otk: PublicKey,
    /// The paired ML-KEM-768 encapsulation key, 1184 bytes.
    pub kem: Vec<u8>,
    /// The capability byte published with this bundle.
    pub caps: u8,
}

// Lengths only, like the blobs: the public keys are not secret, but a bundle in a log pairs an
// account blob with them.
impl fmt::Debug for Bundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bundle")
            .field("account", &self.account)
            .field("kem", &format_args!("{} bytes", self.kem.len()))
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

/// A peer's bundle, as the initiator holds it.
#[derive(Debug, Clone, Copy)]
pub struct PeerBundle<'a> {
    /// The peer's identity key.
    pub ik: PublicKey,
    /// The peer's one-time key.
    pub otk: PublicKey,
    /// The peer's ML-KEM-768 encapsulation key; must be [`KEM_KEY_LEN`](crate::KEM_KEY_LEN) bytes.
    pub kem: &'a [u8],
    /// The peer's capability byte, bound into the key derivation as received.
    pub caps: u8,
}

/// Result of [`RatchetEngine::accept_inbound`].
pub struct Inbound {
    /// The account without the prekey record the message used.
    pub account: AccountBlob,
    /// The new session; its next outgoing message is a normal one.
    pub session: SessionBlob,
    /// The sender's identity key, as the pre-key message carries it (equal to the pinned key
    /// when one was given).
    pub peer_ik: PublicKey,
    /// The content of the pre-key message.
    pub plaintext: Plaintext,
}

/// Result of [`RatchetEngine::encrypt`].
#[derive(Debug)]
pub struct Encrypted {
    /// The session after the message key was consumed. It must be stored before `ct` is sent.
    pub session: SessionBlob,
    /// The envelope to send.
    pub ct: Vec<u8>,
}

/// Result of [`RatchetEngine::decrypt`].
pub struct Decrypted {
    /// The session after the message was accepted.
    pub session: SessionBlob,
    /// The content.
    pub plaintext: Plaintext,
}

// `plaintext` would print the message.
impl fmt::Debug for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inbound")
            .field("account", &self.account)
            .field("session", &self.session)
            .field("plaintext", &format_args!("{} bytes", self.plaintext.len()))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Decrypted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decrypted")
            .field("session", &self.session)
            .field("plaintext", &format_args!("{} bytes", self.plaintext.len()))
            .finish()
    }
}

/// Pairwise Olm (hybrid X25519 plus ML-KEM-768 handshake, then the Double Ratchet) over
/// vodozemac, wrapped in a post-quantum ratchet, with every state passed in and out as an
/// encrypted blob.
///
/// The engine holds only the pickle key, so it is `Send + Sync` and immutable after `new`; any
/// number of threads may call it. Serialising calls per account and per session, and storing
/// each returned blob before it is used for anything else, is the caller's job: two calls on
/// the same blob both succeed and the later store wins, which would reuse a message key.
///
/// The engine owns the account state itself: an identity key and a list of prekey records, each
/// an X25519 one-time key paired with an ML-KEM-768 seed that live and die together. Sessions
/// use the vodozemac v2 session config: messages carry the full 32-byte HMAC-SHA256. A v1
/// message is refused with `Malformed` or `BadMac`.
pub struct RatchetEngine {
    pickle_key: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for RatchetEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetEngine").finish_non_exhaustive()
    }
}

/// The capability byte this build publishes and sends. No bit is assigned: the post-quantum
/// ratchet is part of every session, so there is nothing to negotiate.
const LOCAL_CAPS: u8 = 0;

/// The public key of a stored X25519 secret.
fn public_key(secret: &[u8; KEY_LEN]) -> Curve25519PublicKey {
    Curve25519PublicKey::from(&Curve25519SecretKey::from_slice(secret))
}

/// The `version()` of a vodozemac message in the v2 session config (full 32-byte MAC).
const V2_MESSAGE_VERSION: u8 = 4;

/// Random bytes in front of every Olm plaintext. They make the first CBC block of a rolled-back
/// state differ, and are the nonce of the inner AEAD.
const NONCE_LEN: usize = 24;

impl RatchetEngine {
    /// The session config of every session this engine creates.
    const CONFIG: SessionConfig = SessionConfig::version_2();

    /// Creates an engine that seals and opens blobs under `pickle_key` (32 random bytes). The
    /// engine keeps its own copy, zeroized on drop; the caller zeroizes the array it passed.
    #[must_use]
    pub fn new(pickle_key: [u8; KEY_LEN]) -> Self {
        Self {
            pickle_key: Zeroizing::new(pickle_key),
        }
    }

    /// A new account with a fresh identity key and no prekeys.
    ///
    /// # Errors
    /// `Internal` without system randomness.
    pub fn new_account(&self) -> Result<AccountBlob, RatchetError> {
        let state = AccountState {
            ik: random()?,
            prekeys: Vec::new(),
        };
        self.seal_account(&state)
    }

    /// Mints one X25519 one-time key and one ML-KEM-768 key together, stores both secrets in the
    /// returned account and returns the public halves with the identity key. The returned
    /// account must replace the stored one.
    ///
    /// The account keeps at most 256 unused records and drops the oldest beyond that, so an old
    /// bundle stops working after 256 newer ones.
    ///
    /// # Errors
    /// `BadPickle` for a blob that does not open, `Internal` without system randomness.
    pub fn bundle(&self, account: &AccountBlob) -> Result<Bundle, RatchetError> {
        let mut state = self.open_account(account)?;
        let otk = random::<KEY_LEN>()?;
        let kem_seed = random::<KEM_SEED_LEN>()?;
        let kem = handshake::kem_public_key(&kem_seed).as_slice().to_vec();
        let otk_pub = public_key(&otk).to_bytes();
        let ik = public_key(&state.ik).to_bytes();
        state.prekeys.push(Prekey {
            otk,
            kem_seed,
            caps: LOCAL_CAPS,
        });
        if state.prekeys.len() > MAX_RECORDS {
            state.prekeys.remove(0);
        }
        Ok(Bundle {
            account: self.seal_account(&state)?,
            ik,
            otk: otk_pub,
            kem,
            caps: LOCAL_CAPS,
        })
    }

    /// The identity key of an account.
    ///
    /// # Errors
    /// `BadPickle` for a blob that does not open.
    pub fn identity_key(&self, account: &AccountBlob) -> Result<PublicKey, RatchetError> {
        let state = self.open_account(account)?;
        Ok(public_key(&state.ik).to_bytes())
    }

    /// Starts a session towards a peer's bundle: the hybrid handshake runs here. Nothing is sent
    /// yet: the first `encrypt` on the returned session produces the pre-key message. The
    /// account is not changed.
    ///
    /// # Errors
    /// `BadPickle`; `Malformed` if the peer's KEM key has the wrong length or fails the FIPS 203
    /// validity check; `NonContributoryKey` if `ik` or `otk` is a low-order point; `Internal`.
    pub fn start_outbound(
        &self,
        account: &AccountBlob,
        peer: &PeerBundle<'_>,
    ) -> Result<SessionBlob, RatchetError> {
        let state = self.open_account(account)?;
        let kem = handshake::parse_kem_key(peer.kem)?;
        let ik = Curve25519SecretKey::from_slice(&state.ik);
        let initiated = handshake::initiate(
            &ik,
            &PeerKeys {
                ik: Curve25519PublicKey::from_bytes(peer.ik),
                otk: Curve25519PublicKey::from_bytes(peer.otk),
                kem: &kem,
                caps: peer.caps,
            },
            LOCAL_CAPS,
            &InitiatorRandomness {
                ek: random()?,
                kem: random()?,
            },
        )?;
        let session = Session::from_root_key_material(
            Self::CONFIG,
            SessionKeys {
                identity_key: Curve25519PublicKey::from(&ik),
                base_key: initiated.ek_pub,
                one_time_key: Curve25519PublicKey::from_bytes(peer.otk),
            },
            &initiated.secrets.root_key,
            &initiated.secrets.chain_key,
            &*random::<32>()?,
        );
        self.seal_session(&SessionState {
            session,
            pending: Some(Pending {
                caps_a: LOCAL_CAPS,
                kem_ct: initiated.kem_ct,
            }),
            pq: Pq::new(Role::Initiator, &initiated.secrets.auth_key)?,
        })
    }

    /// Builds the receiving session from a pre-key message and decrypts it. The prekey record
    /// the message used is removed from the returned account, so a replay of the same pre-key
    /// message fails with `MissingOneTimeKey`. The returned account must replace the stored one;
    /// a failing call changes nothing, so a forged message cannot burn a prekey.
    ///
    /// With `pinned_peer_ik`, the identity key inside the message must equal it. Without one, the
    /// key in the message is taken as is and returned as `peer_ik`: the caller pins it once the
    /// envelope around the frame has proven who sent it.
    ///
    /// # Errors
    /// `Malformed` for a bad envelope, a normal message or a v1 inner message; `BadPickle`;
    /// `MismatchedIdentityKey`; `MissingOneTimeKey`; `NonContributoryKey`; and what
    /// [`decrypt`](Self::decrypt) reports for the message itself (a wrong or altered KEM
    /// ciphertext, `caps` byte or key surfaces as `BadMac`).
    pub fn accept_inbound(
        &self,
        account: &AccountBlob,
        pinned_peer_ik: Option<PublicKey>,
        ct: &[u8],
    ) -> Result<Inbound, RatchetError> {
        let decoded = envelope::decode(ct)?;
        let Body::PreKey {
            caps_a,
            kem_ct,
            message: pre_key,
        } = decoded.body
        else {
            return Err(RatchetError::Malformed);
        };
        if pre_key.message().version() != V2_MESSAGE_VERSION {
            return Err(RatchetError::Malformed);
        }
        let mut state = self.open_account(account)?;
        let peer_ik = pre_key.identity_key();
        if pinned_peer_ik.is_some_and(|pinned| pinned != peer_ik.to_bytes()) {
            return Err(RatchetError::MismatchedIdentityKey);
        }
        let otk_pub = pre_key.one_time_key();
        let at = state
            .prekeys
            .iter()
            .position(|record| public_key(&record.otk) == otk_pub)
            .ok_or(RatchetError::MissingOneTimeKey)?;

        let ik = Curve25519SecretKey::from_slice(&state.ik);
        let record = &state.prekeys[at];
        let otk = Curve25519SecretKey::from_slice(&record.otk);
        let secrets = handshake::respond(
            &ResponderKeys {
                ik: &ik,
                otk: &otk,
                kem_seed: &record.kem_seed,
                caps: record.caps,
            },
            &peer_ik,
            &pre_key.base_key(),
            caps_a,
            &kem_ct,
        )?;
        let session = Session::from_root_key_material_inbound(
            Self::CONFIG,
            pre_key.session_keys(),
            &secrets.root_key,
            &secrets.chain_key,
            pre_key.message().ratchet_key(),
        );
        let mut session_state = SessionState {
            session,
            pending: None,
            pq: Pq::new(Role::Responder, &secrets.auth_key)?,
        };
        let plaintext = receive(
            &mut session_state,
            &OlmMessage::PreKey(pre_key),
            decoded.signed,
            decoded.tag,
        )?;

        state.prekeys.remove(at);
        Ok(Inbound {
            account: self.seal_account(&state)?,
            session: self.seal_session(&session_state)?,
            peer_ik: peer_ik.to_bytes(),
            plaintext,
        })
    }

    /// Encrypts `plaintext` under the post-quantum chain, then under Olm, and tags the envelope.
    /// The message is a pre-key message until the session has decrypted one message from the
    /// peer, a normal one after that. A pre-key message carries `caps_A` and the ML-KEM
    /// ciphertext in front of the vodozemac message.
    ///
    /// # Errors
    /// `BadPickle`; `NonContributoryKey`; `Internal`.
    pub fn encrypt(
        &self,
        session: &SessionBlob,
        plaintext: &[u8],
    ) -> Result<Encrypted, RatchetError> {
        let mut state = self.open_session(session)?;
        let (header, keys) = state.pq.send(plaintext.len(), &mut |buf: &mut [u8]| {
            getrandom::fill(buf).map_err(|_| RatchetError::Internal)
        })?;
        let header = header.encode();
        let nonce = random::<NONCE_LEN>()?;
        let sealed = inner_cipher(&keys)?
            .encrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| RatchetError::Internal)?;
        let mut inner = Zeroizing::new(Vec::with_capacity(NONCE_LEN + header.len() + sealed.len()));
        inner.extend_from_slice(&*nonce);
        inner.extend_from_slice(&header);
        inner.extend_from_slice(&sealed);
        let message = state.session.encrypt(&inner[..])?;
        let mut ct = envelope::encode(&message, state.pending.as_ref())?;
        ct.extend_from_slice(&keys.tag_of(&ct)?);
        Ok(Encrypted {
            ct,
            session: self.seal_session(&state)?,
        })
    }

    /// Decrypts a message of an existing session (pre-key or normal). The first success drops
    /// the pending KEM ciphertext: the peer has answered.
    ///
    /// # Errors
    /// `Malformed` for a bad envelope or a bad inner header; `BadPickle`; `Duplicate`; `Gap`;
    /// `BadMac`; `NonContributoryKey`. On any error the session the caller holds is unchanged.
    pub fn decrypt(&self, session: &SessionBlob, ct: &[u8]) -> Result<Decrypted, RatchetError> {
        let decoded = envelope::decode(ct)?;
        let mut state = self.open_session(session)?;
        let (signed, tag) = (decoded.signed, decoded.tag);
        let plaintext = receive(&mut state, &decoded.body.into_olm(), signed, tag)?;
        state.pending = None;
        Ok(Decrypted {
            session: self.seal_session(&state)?,
            plaintext,
        })
    }

    /// The id of a session, a base64 string both sides compute alike (it derives from the
    /// pre-key message's keys).
    ///
    /// # Errors
    /// `BadPickle` for a blob that does not open.
    pub fn session_id(&self, session: &SessionBlob) -> Result<String, RatchetError> {
        Ok(self.open_session(session)?.session.session_id())
    }

    /// The number of completed post-quantum epochs of a session; both sides count alike, one
    /// apart at most. It rises while both sides keep sending.
    ///
    /// # Errors
    /// `BadPickle` for a blob that does not open.
    pub fn pq_epoch(&self, session: &SessionBlob) -> Result<u32, RatchetError> {
        Ok(self.open_session(session)?.pq.completed_epochs())
    }

    fn seal(&self, kind: Kind, state: &[u8]) -> Result<Vec<u8>, RatchetError> {
        state::seal(&self.pickle_key, kind, state)
    }

    fn seal_account(&self, state: &AccountState) -> Result<AccountBlob, RatchetError> {
        self.seal(Kind::Account, &state.encode()).map(AccountBlob)
    }

    fn seal_session(&self, state: &SessionState) -> Result<SessionBlob, RatchetError> {
        self.seal(Kind::Session, &state.encode()?).map(SessionBlob)
    }

    fn open_account(&self, blob: &AccountBlob) -> Result<AccountState, RatchetError> {
        AccountState::decode(&state::open(&self.pickle_key, Kind::Account, &blob.0)?)
    }

    fn open_session(&self, blob: &SessionBlob) -> Result<SessionState, RatchetError> {
        SessionState::decode(&state::open(&self.pickle_key, Kind::Session, &blob.0)?)
    }
}

fn inner_cipher(keys: &MessageKeys) -> Result<XChaCha20Poly1305, RatchetError> {
    XChaCha20Poly1305::new_from_slice(&keys.aead[..]).map_err(|_| RatchetError::Internal)
}

/// The receive path of `decrypt` and `accept_inbound`: the Olm layer first (its MAC gates
/// everything below), then the post-quantum chain, the envelope tag, the inner AEAD, and last the
/// part that the peer attached. Any error leaves `state` half-updated, so the caller drops it.
fn receive(
    state: &mut SessionState,
    message: &OlmMessage,
    signed: &[u8],
    tag: &[u8; envelope::TAG_LEN],
) -> Result<Plaintext, RatchetError> {
    let inner = Zeroizing::new(state.session.decrypt(message)?);
    let (nonce, rest) = inner
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(RatchetError::Malformed)?;
    let (header, sealed) = Header::parse(rest)?;
    let header_bytes = &rest[..rest.len() - sealed.len()];
    let keys = state.pq.open(header.epoch, header.n)?;
    if !keys.verify_tag(signed, tag)? {
        return Err(RatchetError::BadMac);
    }
    let plaintext = inner_cipher(&keys)?
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: sealed,
                aad: header_bytes,
            },
        )
        .map_err(|_| RatchetError::BadMac)?;
    state.pq.absorb(header.epoch, &header.part)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The session `start_outbound` stores is the one the responder derives from the pending
    /// ciphertext and the base key, at chain index 0.
    #[test]
    fn the_outbound_session_holds_the_keys_the_responder_derives() {
        let e = RatchetEngine::new([7; KEY_LEN]);
        let alice = e.new_account().unwrap();
        let bob = e.bundle(&e.new_account().unwrap()).unwrap();
        let session = e
            .start_outbound(
                &alice,
                &PeerBundle {
                    ik: bob.ik,
                    otk: bob.otk,
                    kem: &bob.kem,
                    caps: bob.caps,
                },
            )
            .unwrap();
        let state = e.open_session(&session).unwrap();
        let sending = state.session.active_sending_state().unwrap();
        assert_eq!(sending.chain_index, 0);
        let pending = state.pending.as_ref().unwrap();

        let ct = e.encrypt(&session, b"x").unwrap().ct;
        let Body::PreKey { message, .. } = envelope::decode(&ct).unwrap().body else {
            panic!("a pre-key message");
        };

        let alice_state = e.open_account(&alice).unwrap();
        let bob_state = e.open_account(&bob.account).unwrap();
        let record = &bob_state.prekeys[0];
        let secrets = handshake::respond(
            &ResponderKeys {
                ik: &Curve25519SecretKey::from_slice(&bob_state.ik),
                otk: &Curve25519SecretKey::from_slice(&record.otk),
                kem_seed: &record.kem_seed,
                caps: record.caps,
            },
            &public_key(&alice_state.ik),
            &message.base_key(),
            pending.caps_a,
            &pending.kem_ct,
        )
        .unwrap();
        assert_eq!(sending.root_key[..], secrets.root_key[..]);
        assert_eq!(sending.chain_key[..], secrets.chain_key[..]);
    }

    fn peer_bundle(bundle: &Bundle) -> PeerBundle<'_> {
        PeerBundle {
            ik: bundle.ik,
            otk: bundle.otk,
            kem: &bundle.kem,
            caps: bundle.caps,
        }
    }

    /// The Olm layer of a frame as `session` opens it, on a copy of the session.
    fn inner_of(e: &RatchetEngine, session: &SessionBlob, ct: &[u8]) -> Vec<u8> {
        let mut state = e.open_session(session).unwrap();
        let message = envelope::decode(ct).unwrap().body.into_olm();
        state.session.decrypt(&message).unwrap()
    }

    /// Kind byte and chunk count of an inner message: after the 24-byte nonce come `e_key`,
    /// `n`, the kind, and for a part the start index and the count.
    fn part_of(inner: &[u8]) -> (u8, u8) {
        match inner[32] {
            0 => (0, 0),
            kind => (kind, inner[34]),
        }
    }

    /// Alice's session after Bob's first reply, her next message a normal one, and Bob's
    /// session as it stands after sending that reply.
    fn replied(e: &RatchetEngine) -> (SessionBlob, SessionBlob) {
        let bob = e.bundle(&e.new_account().unwrap()).unwrap();
        let alice = e
            .start_outbound(&e.new_account().unwrap(), &peer_bundle(&bob))
            .unwrap();
        let first = e.encrypt(&alice, b"hello").unwrap();
        let inbound = e.accept_inbound(&bob.account, None, &first.ct).unwrap();
        let reply = e.encrypt(&inbound.session, b"hi").unwrap();
        let alice = e.decrypt(&first.session, &reply.ct).unwrap().session;
        (alice, reply.session)
    }

    /// The same inner bytes under another Olm message, with the original tag, are refused:
    /// the Olm layer opens, and only the tag, which covers the Olm header, notices.
    #[test]
    fn a_rewrapped_inner_message_fails_the_envelope_tag() {
        let e = RatchetEngine::new([7; KEY_LEN]);
        let (alice, bob) = replied(&e);
        let sent = e.encrypt(&alice, b"payload").unwrap();
        let inner = inner_of(&e, &bob, &sent.ct);

        let mut ahead = e.open_session(&alice).unwrap();
        ahead.session.encrypt(b"one step").unwrap();
        let rewrapped = ahead.session.encrypt(&inner[..]).unwrap();
        let mut forged = envelope::encode(&rewrapped, None).unwrap();
        forged.extend_from_slice(&sent.ct[sent.ct.len() - envelope::TAG_LEN..]);

        let before = bob.clone();
        assert_eq!(e.decrypt(&bob, &forged).unwrap_err(), RatchetError::BadMac);
        assert_eq!(bob, before);
        assert!(e.decrypt(&bob, &sent.ct).is_ok());
    }

    #[test]
    fn pre_key_frames_carry_no_chunk_and_the_first_reply_carries_the_key() {
        let e = RatchetEngine::new([7; KEY_LEN]);
        let bob = e.bundle(&e.new_account().unwrap()).unwrap();
        let alice = e
            .start_outbound(&e.new_account().unwrap(), &peer_bundle(&bob))
            .unwrap();
        let first = e.encrypt(&alice, b"hello").unwrap();
        let second = e.encrypt(&first.session, b"again").unwrap();
        assert_eq!(first.ct.len(), second.ct.len());
        let inbound = e.accept_inbound(&bob.account, None, &first.ct).unwrap();
        assert_eq!(part_of(&inner_of(&e, &inbound.session, &second.ct)), (0, 0));

        let reply = e.encrypt(&inbound.session, b"hi").unwrap();
        assert_eq!(part_of(&inner_of(&e, &second.session, &reply.ct)), (1, 38));
    }
}
