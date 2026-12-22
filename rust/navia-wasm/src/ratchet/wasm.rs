//! The wasm-bindgen surface of the ratchet (`--target web`). See `API.md`.
//!
//! One class, [`RatchetEngine`], holds the pickle key and nothing else; every state is a
//! `Uint8Array` blob in and a new one out. The pickle key and an input plaintext come in as
//! `Uint8Array`s and are copied into wiped-on-drop buffers; a result class keeps its plaintext in
//! a wiped buffer too and hands JS a copy per getter, so the plaintext in wasm memory is gone
//! when the result is freed. The copy in JS cannot be wiped; the caller `fill(0)`s what it can.
//!
//! A failed call throws an `Error` named `RatchetError` whose `code` property is the stable code
//! string (`duplicate`, `gap`, `bad_mac`, `missing_one_time_key`, `mismatched_identity_key`,
//! `non_contributory_key`, `malformed`, `bad_pickle`, `internal`, or `invalid_argument` for a key
//! of the wrong length) and whose message is `[code] text`. Neither carries key material or
//! content.

use js_sys::Uint8Array;
use navia_ratchet::{Bundle, Decrypted, Encrypted, Inbound};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::{Engine, KEY_LEN};
use crate::error::Error;

/// The `Error` a ratchet call throws: `[code] text`, named `RatchetError`, with the stable code
/// in its `code` property.
fn ratchet_err(err: Error) -> JsValue {
    let code = err.kind();
    let error = js_sys::Error::new(&format!("[{code}] {err}"));
    error.set_name("RatchetError");
    // Setting a property on a fresh Error cannot fail.
    let _ = js_sys::Reflect::set(&error, &JsValue::from_str("code"), &JsValue::from_str(code));
    error.into()
}

/// A copy of `input` in a buffer that wipes itself on drop.
fn copy_in(input: &Uint8Array) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(vec![0u8; input.length() as usize]);
    input.copy_to(&mut buf[..]);
    buf
}

fn out(bytes: &[u8]) -> Uint8Array {
    Uint8Array::from(bytes)
}

/// A new account's one-time key bundle: what a peer needs for `start_outbound`.
#[wasm_bindgen]
pub struct RatchetBundle(Bundle);

#[wasm_bindgen]
impl RatchetBundle {
    /// The new account blob. It holds the private half of `otk` and must replace the stored one.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn account(&self) -> Uint8Array {
        out(self.0.account.as_bytes())
    }

    /// The account's identity key, 32 bytes.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn ik(&self) -> Uint8Array {
        out(&self.0.ik)
    }

    /// The fresh one-time key, 32 bytes.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn otk(&self) -> Uint8Array {
        out(&self.0.otk)
    }

    /// The paired ML-KEM-768 encapsulation key, 1184 bytes.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn kem(&self) -> Uint8Array {
        out(&self.0.kem)
    }

    /// The capability byte published with this bundle.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn caps(&self) -> u8 {
        self.0.caps
    }
}

/// The result of `accept_inbound`.
#[wasm_bindgen]
pub struct RatchetInbound(Inbound);

#[wasm_bindgen]
impl RatchetInbound {
    /// The account blob without the one-time key the message used. It must replace the stored one.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn account(&self) -> Uint8Array {
        out(self.0.account.as_bytes())
    }

    /// The new session blob.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn session(&self) -> Uint8Array {
        out(self.0.session.as_bytes())
    }

    /// The sender's identity key, 32 bytes: the pinned one, or the one in the message when none
    /// was pinned.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn peer_ik(&self) -> Uint8Array {
        out(&self.0.peer_ik)
    }

    /// The decrypted content, framing removed.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn plaintext(&self) -> Uint8Array {
        out(&self.0.plaintext)
    }
}

/// The result of `encrypt`.
#[wasm_bindgen]
pub struct RatchetEncrypted(Encrypted);

#[wasm_bindgen]
impl RatchetEncrypted {
    /// The new session blob. Store it before sending `ct`.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn session(&self) -> Uint8Array {
        out(self.0.session.as_bytes())
    }

    /// The ciphertext envelope to carry in the DIDComm body.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn ct(&self) -> Uint8Array {
        out(&self.0.ct)
    }
}

/// The result of `decrypt`.
#[wasm_bindgen]
pub struct RatchetDecrypted(Decrypted);

#[wasm_bindgen]
impl RatchetDecrypted {
    /// The new session blob. Store it before acting on `plaintext`.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn session(&self) -> Uint8Array {
        out(self.0.session.as_bytes())
    }

    /// The decrypted content, framing removed.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn plaintext(&self) -> Uint8Array {
        out(&self.0.plaintext)
    }
}

/// Pairwise Olm sessions, every state a blob in and a new blob out. Holds the pickle key only;
/// the caller serialises calls per account and per session and stores each returned blob before
/// it uses it. `free()` it when done: the key is wiped then.
#[wasm_bindgen]
pub struct RatchetEngine(Engine);

#[wasm_bindgen]
impl RatchetEngine {
    /// An engine that seals and opens blobs under `pickle_key` (32 bytes). The caller `fill(0)`s
    /// its own copy.
    ///
    /// Throws `invalid_argument` for a key of another length.
    #[wasm_bindgen(constructor)]
    pub fn new(pickle_key: &Uint8Array) -> Result<RatchetEngine, JsValue> {
        if pickle_key.length() as usize != KEY_LEN {
            return Err(ratchet_err(Error::invalid(
                "the pickle key must be 32 bytes",
            )));
        }
        let key = copy_in(pickle_key);
        Engine::new(&key).map(RatchetEngine).map_err(ratchet_err)
    }

    /// A new account with fresh identity keys and no one-time keys.
    pub fn new_account(&self) -> Result<Uint8Array, JsValue> {
        self.0
            .new_account()
            .map(|account| out(account.as_bytes()))
            .map_err(ratchet_err)
    }

    /// Mints one one-time key pair (X25519 and ML-KEM-768) and returns the public halves with the
    /// identity key. The returned account holds the private halves and must replace the stored
    /// one. Call it again for every bundle that is needed: at most 256 stay unused.
    pub fn bundle(&self, account: &[u8]) -> Result<RatchetBundle, JsValue> {
        self.0
            .bundle(account)
            .map(RatchetBundle)
            .map_err(ratchet_err)
    }

    /// The identity key of an account, 32 bytes.
    pub fn identity_key(&self, account: &[u8]) -> Result<Uint8Array, JsValue> {
        self.0
            .identity_key(account)
            .map(|key| out(&key))
            .map_err(ratchet_err)
    }

    /// Starts a session towards a peer's bundle; the first `encrypt` makes the pre-key message.
    pub fn start_outbound(
        &self,
        account: &[u8],
        peer_ik: &[u8],
        peer_otk: &[u8],
        peer_kem: &[u8],
        peer_caps: u8,
    ) -> Result<Uint8Array, JsValue> {
        self.0
            .start_outbound(account, peer_ik, peer_otk, peer_kem, peer_caps)
            .map(|session| out(session.as_bytes()))
            .map_err(ratchet_err)
    }

    /// Builds the receiving session from a pre-key message and decrypts it. With
    /// `pinned_peer_ik`, the identity key in the message must be that key; pass `undefined` when
    /// none is pinned yet.
    pub fn accept_inbound(
        &self,
        account: &[u8],
        pinned_peer_ik: Option<Uint8Array>,
        ct: &[u8],
    ) -> Result<RatchetInbound, JsValue> {
        let pinned = pinned_peer_ik.map(|key| key.to_vec());
        self.0
            .accept_inbound(account, pinned.as_deref(), ct)
            .map(RatchetInbound)
            .map_err(ratchet_err)
    }

    /// Pads and encrypts `plaintext`. Store the returned session before sending the ciphertext.
    pub fn encrypt(
        &self,
        session: &[u8],
        plaintext: &Uint8Array,
    ) -> Result<RatchetEncrypted, JsValue> {
        let plaintext = copy_in(plaintext);
        self.0
            .encrypt(session, &plaintext)
            .map(RatchetEncrypted)
            .map_err(ratchet_err)
    }

    /// Decrypts a message of an existing session (pre-key or normal). On an error the caller's
    /// session blob is unchanged.
    pub fn decrypt(&self, session: &[u8], ct: &[u8]) -> Result<RatchetDecrypted, JsValue> {
        self.0
            .decrypt(session, ct)
            .map(RatchetDecrypted)
            .map_err(ratchet_err)
    }

    /// The id of a session, a string both sides compute alike.
    pub fn session_id(&self, session: &[u8]) -> Result<String, JsValue> {
        self.0.session_id(session).map_err(ratchet_err)
    }

    /// The number of completed post-quantum epochs of a session.
    pub fn pq_epoch(&self, session: &[u8]) -> Result<u32, JsValue> {
        self.0.pq_epoch(session).map_err(ratchet_err)
    }
}

/// `kh`: the SHA-256 of a bundle's ML-KEM key, 32 bytes.
#[wasm_bindgen]
#[must_use]
pub fn ratchet_kem_hash(kem: &[u8]) -> Uint8Array {
    out(&super::kem_hash(kem))
}

/// `"pre_key"` or `"normal"`, from the envelope header alone. Throws `malformed` for an unknown
/// version or type byte.
#[wasm_bindgen]
pub fn ratchet_message_kind(ct: &[u8]) -> Result<String, JsValue> {
    match super::message_kind(ct).map_err(|e| ratchet_err(e.into()))? {
        super::MessageKind::PreKey => Ok("pre_key".to_owned()),
        super::MessageKind::Normal => Ok("normal".to_owned()),
    }
}

/// Whether the ciphertext is a pre-key message; `false` for a normal one and for anything that is
/// not a valid envelope.
#[wasm_bindgen]
#[must_use]
pub fn ratchet_is_pre_key(ct: &[u8]) -> bool {
    super::is_pre_key(ct)
}

/// The id of the session a pre-key message builds, to look the session up before choosing between
/// `decrypt` and `accept_inbound`. Throws `malformed` for anything but a decodable pre-key message.
#[wasm_bindgen]
pub fn ratchet_pre_key_session_id(ct: &[u8]) -> Result<String, JsValue> {
    super::pre_key_session_id(ct).map_err(|e| ratchet_err(e.into()))
}

/// The 32-byte one-time key a pre-key message names. Throws `malformed` for a normal message or a
/// truncated one.
#[wasm_bindgen]
pub fn ratchet_pre_key_one_time_key(ct: &[u8]) -> Result<Vec<u8>, JsValue> {
    super::pre_key_one_time_key(ct)
        .map(|k| k.to_vec())
        .map_err(|e| ratchet_err(e.into()))
}
