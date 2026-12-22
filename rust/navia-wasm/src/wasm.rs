//! The wasm-bindgen surface (`--target web`). See `API.md` for the contract.
//!
//! # Handles, not bytes
//!
//! The keys of the vault are classes whose bytes stay in wasm memory: [`Kek`],
//! [`OperatorKey`], [`Vault`] (the OVK) and [`ContentKey`]. Each wipes its bytes when it is freed or
//! garbage-collected and has no getter for them. [`VerifiedOperatorKey`] holds only public values,
//! and is what `Vault.wrap_to` and `OperatorKey.wrap_rotation` take, and what `OperatorKey.open_rotation`
//! checks a rotation against: it has no constructor from bytes, only the five that check
//! something (see `API.md`, "Operator key authentication"). [`KeyGiver`] is what `OperatorKey.open_wrap`
//! takes as the sender, and only `OperatorKey.verify_key_giver` builds one. Every derive and unwrap returns a handle; what
//! leaves wasm is sealed or wrapped output, the invite secret (meant for the
//! fragment of a link), an invite's auth token and inviter tag and, for attachments, an attachment key `K` inside the descriptor members
//! of the item it encrypts (`BlobEncryptor.descriptor_members`, the one place `K` is in the clear). DID secrets are only ever sealed under the vault, and pack and unpack
//! open them inside the call.
//!
//! # Conventions
//!
//! Inputs are strings and byte slices; a key-like input (a PRF output, an invite secret) is a
//! `Uint8Array` that is copied into a wiped-on-drop buffer, so the glue makes no unwiped copy of it
//! in wasm memory. A failed call throws an `Error` whose message starts with `[kind] ` (see
//! [`crate::Error::kind`]). `pack_*`, `unpack` and the DID calls are synchronous: nothing here
//! awaits anything, and `await` on a plain value works for a caller written for promises.

use std::future::Future;
use std::task::{Context, Poll, Waker};

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::export::AgeStream;
use crate::messaging;
use crate::resolver;
use crate::secrets::SecretStore;
use crate::vault as core_vault;

pub use crate::blob::wasm::*;
pub use crate::ratchet::wasm::*;

pub(crate) fn js_err(err: Error) -> JsError {
    JsError::new(&format!("[{}] {}", err.kind(), err))
}

/// What the seals and `wrap_rotation` say of an epoch they do not take.
const EPOCH_RANGE: &str = "epoch must be a whole number from 1 to 4294967295";

/// The epoch a JS value names: a number that is a whole `u32` of at least 1, else `None`. A
/// wasm-bindgen `u32` argument is reduced modulo 2^32 by the WebAssembly call (4294967298 reads as
/// 2, 2.9 as 2, "2" as 2), so the epoch arrives as a value and is checked here. Not a string, not a
/// `BigInt`, not `NaN` or infinite.
fn epoch_of(value: &JsValue) -> Option<u32> {
    value.as_f64().and_then(epoch_from_f64)
}

/// A whole `u32` of at least 1 out of a number, else `None`.
fn epoch_from_f64(number: f64) -> Option<u32> {
    let whole = number.fract() == 0.0 && (1.0..=f64::from(u32::MAX)).contains(&number);
    // The range and the fraction are checked, so the cast is exact (and `NaN` fails every test).
    whole.then_some(number as u32)
}

/// The most bytes a `Uint8Array` key-like input may have: a PRF output, an invite secret.
const MAX_SECRET_INPUT: u32 = 4096;

/// A copy of `input` in a buffer that wipes itself on drop.
fn copy_in(input: &Uint8Array) -> Result<Zeroizing<Vec<u8>>, JsError> {
    if input.length() > MAX_SECRET_INPUT {
        return Err(js_err(Error::invalid("input is too long")));
    }
    let mut buf = Zeroizing::new(vec![0u8; input.length() as usize]);
    input.copy_to(&mut buf[..]);
    Ok(buf)
}

fn parse_dids(json: &str) -> Result<Vec<String>, JsError> {
    serde_json::from_str(json).map_err(|_| js_err(Error::malformed("not a JSON array of DIDs")))
}

/// Runs a future that never waits to its end. Every future in this crate is that: the resolvers
/// are local and the secrets are in memory.
fn run<F: Future>(future: F) -> Result<F::Output, JsError> {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(js_err(Error::malformed("internal: a call waited"))),
    }
}

/// The version of this module.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

// Identity

/// A freshly minted `did:peer:2` and its secrets, sealed.
#[wasm_bindgen(getter_with_clone)]
pub struct GeneratedDid {
    /// The DID.
    pub did: String,
    /// JSON array of `{"id": kid, "sealed": base64url}`: the DID's two secrets, each sealed under
    /// the vault key. The form [`pack_routed`], [`pack_direct`] and [`unpack`] take, and the
    /// form the gateway stores.
    pub sealed_secrets: String,
}

/// Mints a `did:peer:2` (Ed25519 authentication key, X25519 key agreement key, one `didcomm/v2`
/// service at `service_uri` with `routing_keys_json`, a JSON array of DIDs). The private keys are
/// sealed under the vault and never returned in the clear.
#[wasm_bindgen]
pub fn generate_did(
    service_uri: &str,
    routing_keys_json: &str,
    vault: &Vault,
) -> Result<GeneratedDid, JsError> {
    let routing_keys = parse_dids(routing_keys_json)?;
    let minted = messaging::generate_did(service_uri, &routing_keys, &vault.0).map_err(js_err)?;
    let sealed_secrets = serde_json::to_string(&minted.sealed_secrets)
        .map_err(|_| js_err(Error::malformed("sealed secrets do not serialise")))?;
    Ok(GeneratedDid {
        did: minted.did,
        sealed_secrets,
    })
}

/// Whether `did` is a did:peer (numalgo 0 or 2) or did:key this module will resolve: the check
/// that runs before anything is handed to did-peer.
#[wasm_bindgen]
#[must_use]
pub fn did_is_valid(did: &str) -> bool {
    resolver::validate_did(did).is_ok()
}

// Pack

/// Seconds since the Unix epoch, from the browser's clock: wasm32 has no system clock for
/// navia-didcomm to read, so every call that checks or stamps a time passes this in.
fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0).max(0.0) as u64
}

/// Packs `msg_json` from `from` to the single DID `to`, authcrypted and unsigned, with no forward:
/// the AUTH and advertise frames, addressed to the mediator itself. `created_time` is set to now
/// and `expires_time` to 30 days after when the message has none; the receiver refuses a frame
/// without both. Throws `[invalid_argument]` for a frame over 4 MiB, the largest the mediator takes.
/// `sealed_secrets_json` holds the secrets of `from`, one DID's.
#[wasm_bindgen]
pub fn pack_direct(
    msg_json: &str,
    from: &str,
    to: &str,
    sealed_secrets_json: &str,
    vault: &Vault,
) -> Result<String, JsError> {
    let secrets = SecretStore::sealed_from_json(&vault.0, sealed_secrets_json).map_err(js_err)?;
    run(messaging::pack_direct(
        msg_json,
        from,
        to,
        &secrets,
        now_secs(),
    ))?
    .map_err(js_err)
}

/// A frame [`pack_routed`] sealed, with what the sender needs to deliver it.
#[wasm_bindgen(getter_with_clone)]
pub struct PackedFrame {
    /// The frame, a `routing/2.0/forward` for the recipient's mediator.
    pub frame: String,
    /// The id of the forward: the id of the ACK or NACK the mediator answers with.
    pub ack_id: String,
    /// The service endpoint of the recipient's DID document: the mediator to send `frame` to.
    pub service_endpoint: String,
}

/// Packs `msg_json` from `from` to the single DID `to` as a sealed-sender frame for the
/// recipient's mediator: the message is authcrypted from `from` to `to`, that frame is anoncrypted
/// to `to` again, and the result travels as the attachment of a `routing/2.0/forward` anoncrypted to
/// the one routing key in `to`'s DID document. The mediator that opens the forward finds no sender
/// in it, and nothing is signed. No mediator DID is passed: the recipient's DID document names it.
/// Times are stamped as in [`pack_direct`]. Throws `[not_routable]` when the recipient's DID
/// document names no routing key or no service, and `[unsupported]` when it names more than one.
/// `sealed_secrets_json` holds the secrets of `from`, one DID's.
#[wasm_bindgen]
pub fn pack_routed(
    msg_json: &str,
    from: &str,
    to: &str,
    sealed_secrets_json: &str,
    vault: &Vault,
) -> Result<PackedFrame, JsError> {
    let secrets = SecretStore::sealed_from_json(&vault.0, sealed_secrets_json).map_err(js_err)?;
    let packed = run(messaging::pack_routed(
        msg_json,
        from,
        to,
        &secrets,
        now_secs(),
    ))?
    .map_err(js_err)?;
    Ok(PackedFrame {
        frame: packed.frame,
        ack_id: packed.ack_id,
        service_endpoint: packed.service_endpoint,
    })
}

// Unpack

/// How an unpacked message reached the app: `Bare` from [`unpack`]; `Ratchet` is for a message
/// that came out of a `navia-ratchet` session.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// The frame was a sealed-sender DIDComm message with no ratchet layer.
    Bare = 0,
    /// The message came out of a ratchet session.
    Ratchet = 1,
}

impl From<messaging::Channel> for Channel {
    fn from(channel: messaging::Channel) -> Self {
        match channel {
            messaging::Channel::Bare => Channel::Bare,
            messaging::Channel::Ratchet => Channel::Ratchet,
        }
    }
}

/// A message [`unpack`] returned: its sender is proven and its time fields are set and current.
#[wasm_bindgen(getter_with_clone)]
pub struct UnpackedMessage {
    /// The message id.
    pub id: String,
    /// The message type URI.
    pub msg_type: String,
    /// The body as text: a JSON string body verbatim, any other value as compact JSON text.
    pub body: String,
    /// The proven sender DID: the DID of the key that authcrypted the frame. Never empty.
    pub from: String,
    /// The recipient DIDs.
    pub to: Vec<String>,
    /// Seconds since the Unix epoch.
    pub created_time: f64,
    /// Seconds since the Unix epoch.
    pub expires_time: f64,
    /// Always `Bare` from [`unpack`].
    pub channel: Channel,
}

/// Unpacks a DIDComm frame with the sealed secrets of its recipient, **one DID's** (navia-didcomm
/// refuses a frame whose recipient keys in the store belong to more than one DID), and returns its
/// message only when the sender is proven: the frame is authcrypted and the message's `from` is
/// the DID of the key that authcrypted it. A frame sealed by [`pack_routed`] is proven once the
/// forward is opened and its attachment is passed here. The clock is the browser's. Throws
/// `[sender_not_proven]` for a plaintext, signed-only or anoncrypt frame, or a `from` the key does
/// not prove (permanent: drop the frame), `[expired]` for a frame past its `expires_time` (dropped
/// by design, but the verdict is the browser clock's: a clock set ahead expires every frame, so log
/// the drop) and `[not_yet_valid]` for a frame created more than 24 hours ahead of the browser
/// clock (clock-dependent: the sender's clock may be ahead or this one behind, and the frame
/// unpacks once the time catches up, so leave it for redelivery with a cap instead of
/// acknowledging it).
#[wasm_bindgen]
pub fn unpack(
    packed: &str,
    sealed_secrets_json: &str,
    vault: &Vault,
) -> Result<UnpackedMessage, JsError> {
    let secrets = SecretStore::sealed_from_json(&vault.0, sealed_secrets_json).map_err(js_err)?;
    let unpacked = run(messaging::unpack(packed, &secrets, now_secs()))?.map_err(js_err)?;
    Ok(UnpackedMessage {
        id: unpacked.id,
        msg_type: unpacked.msg_type,
        body: unpacked.body,
        from: unpacked.from,
        to: unpacked.to,
        created_time: unpacked.created_time as f64,
        expires_time: unpacked.expires_time as f64,
        channel: unpacked.channel.into(),
    })
}

// Key custody

/// The operator's key-encryption key. It seals the operator's long-term key and nothing else.
#[wasm_bindgen]
pub struct Kek(core_vault::Kek);

#[wasm_bindgen]
impl Kek {
    /// The KEK of a passkey, from the 32-byte output of its WebAuthn PRF evaluation:
    /// `HKDF-SHA256(prf, info = "nyx-org-web/passkey-kek/v1")`. `[invalid_argument]` unless the
    /// output is 32 bytes. The input is copied into a wiped buffer.
    pub fn from_prf(prf: &Uint8Array) -> Result<Kek, JsError> {
        let prf = copy_in(prf)?;
        let prf: &[u8; 32] = prf[..]
            .try_into()
            .map_err(|_| js_err(Error::invalid("prf output must be 32 bytes")))?;
        core_vault::Kek::from_prf(prf).map(Kek).map_err(js_err)
    }

    /// Seals the operator key for storage on the gateway.
    pub fn seal_operator_key(
        &self,
        operator: &OperatorKey,
        aad: &[u8],
    ) -> Result<Uint8Array, JsError> {
        let sealed = self.0.seal_operator_key(&operator.0, aad).map_err(js_err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// Opens a sealed operator key into a handle.
    pub fn open_operator_key(&self, aad: &[u8], sealed: &[u8]) -> Result<OperatorKey, JsError> {
        self.0
            .open_operator_key(aad, sealed)
            .map(OperatorKey)
            .map_err(js_err)
    }
}

/// An operator's long-term key: X25519 for the OVK wrap, and the Ed25519 key derived from it that
/// signs grants, claims and endorsements.
#[wasm_bindgen]
pub struct OperatorKey(core_vault::OperatorKey);

#[wasm_bindgen]
impl OperatorKey {
    /// A new key pair.
    pub fn generate() -> Result<OperatorKey, JsError> {
        core_vault::OperatorKey::generate()
            .map(OperatorKey)
            .map_err(js_err)
    }

    /// The identity, 64 bytes: `X25519 public key || Ed25519 verifying key`. It is public.
    pub fn identity(&self) -> Uint8Array {
        Uint8Array::from(&self.0.identity()[..])
    }

    /// This key's own code under the org and operator id, 24 characters in six groups of four
    /// (`K4KE-1Z8W-2BEF-P0D9-XWGE-45JH`), for the operator to read out to another. There is no
    /// call that gives the code of another key.
    pub fn fingerprint(&self, org_id: &str, operator_id: &str) -> Result<String, JsError> {
        self.0.fingerprint(org_id, operator_id).map_err(js_err)
    }

    /// A handle for this key itself, the one `Vault.wrap_to` takes for the first admin.
    pub fn verified(
        &self,
        org_id: &str,
        operator_id: &str,
    ) -> Result<VerifiedOperatorKey, JsError> {
        self.0
            .verified(org_id, operator_id)
            .map(VerifiedOperatorKey)
            .map_err(js_err)
    }

    /// Grants an invite to `invitee_id`: `invite verifying key (32) || signature (64)`. The invite
    /// key is derived from the secret inside the call.
    pub fn grant_invite(
        &self,
        org_id: &str,
        invitee_id: &str,
        invite_secret: &Uint8Array,
    ) -> Result<Uint8Array, JsError> {
        let secret = copy_in(invite_secret)?;
        let grant = self
            .0
            .grant_invite(org_id, invitee_id, &secret)
            .map_err(js_err)?;
        Ok(Uint8Array::from(&grant[..]))
    }

    /// The invitee's claim on its seat, 64 bytes: the invite key's signature over this key's
    /// identity.
    pub fn claim_invite(
        &self,
        org_id: &str,
        operator_id: &str,
        invite_secret: &Uint8Array,
    ) -> Result<Uint8Array, JsError> {
        let secret = copy_in(invite_secret)?;
        let claim = self
            .0
            .claim_invite(org_id, operator_id, &secret)
            .map_err(js_err)?;
        Ok(Uint8Array::from(&claim[..]))
    }

    /// A handle for a seat this key invited, from its identity, the grant and the claim.
    /// `[operator_unverified]` if either signature fails.
    pub fn verify_invited(
        &self,
        org_id: &str,
        invitee_id: &str,
        identity: &[u8],
        grant: &[u8],
        claim: &[u8],
    ) -> Result<VerifiedOperatorKey, JsError> {
        self.0
            .verify_invited(org_id, invitee_id, identity, grant, claim)
            .map(VerifiedOperatorKey)
            .map_err(js_err)
    }

    /// This key's endorsement of a verified key, 64 bytes, to keep on the gateway. It vouches for
    /// whose key it is and never lets the seat's vault keys open here: that is `trust_key_giver`.
    pub fn endorse(&self, key: &VerifiedOperatorKey) -> Uint8Array {
        Uint8Array::from(&self.0.endorse(&key.0)[..])
    }

    /// A handle for a key this key endorsed. Another operator's endorsement does not verify here.
    /// `[operator_unverified]` if the signature fails.
    pub fn verify_endorsed(
        &self,
        org_id: &str,
        operator_id: &str,
        identity: &[u8],
        endorsement: &[u8],
    ) -> Result<VerifiedOperatorKey, JsError> {
        self.0
            .verify_endorsed(org_id, operator_id, identity, endorsement)
            .map(VerifiedOperatorKey)
            .map_err(js_err)
    }

    /// This key's trust in a verified key as a giver of vault keys, 64 bytes, to keep on the
    /// gateway. A separate act from `endorse`: make it only when a person decided that this seat
    /// may give this key vault keys.
    pub fn trust_key_giver(&self, key: &VerifiedOperatorKey) -> Uint8Array {
        Uint8Array::from(&self.0.trust_key_giver(&key.0)[..])
    }

    /// A key giver this key trusted with `trust_key_giver`: the only sender `open_wrap` takes.
    /// Only this key's own signature counts: another operator's, and an endorsement, do not verify
    /// here. `[operator_unverified]` if the signature fails; `[invalid_argument]` for an identity
    /// that is not 64 bytes of a usable key, a signature that is not 64 bytes or a bad id.
    pub fn verify_key_giver(
        &self,
        org_id: &str,
        operator_id: &str,
        identity: &[u8],
        signature: &[u8],
    ) -> Result<KeyGiver, JsError> {
        self.0
            .verify_key_giver(org_id, operator_id, identity, signature)
            .map(KeyGiver)
            .map_err(js_err)
    }

    /// This seat's own sealed copy of `vault` for the vault epoch `epoch` (a whole number from 1 to
    /// 4294967295, `[invalid_argument]` for any other value or type), 64 bytes, to keep on the
    /// gateway. It opens only under this key, for this organisation, seat and epoch (`open_vault`).
    pub fn seal_vault(
        &self,
        vault: &Vault,
        org_id: &str,
        operator_id: &str,
        epoch: JsValue,
    ) -> Result<Uint8Array, JsError> {
        let epoch = epoch_of(&epoch).ok_or_else(|| js_err(Error::invalid(EPOCH_RANGE)))?;
        let sealed = self
            .0
            .seal_vault(&vault.0, org_id, operator_id, epoch)
            .map_err(js_err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// Opens the sealed copy `seal_vault` made, for the epoch the web app expects (a whole number
    /// from 1 to 4294967295; any other value or type is `[vault_unauthenticated]`, never reduced to
    /// another epoch). `[vault_unauthenticated]` unless this very key sealed it for this
    /// organisation and seat: a blob from anyone else, in any form, does not open. `[vault_epoch]`
    /// for a genuine copy sealed for another epoch, a hard stop: retrying at another epoch only
    /// finds the epoch the copy carries.
    pub fn open_vault(
        &self,
        org_id: &str,
        operator_id: &str,
        epoch: JsValue,
        sealed: &[u8],
    ) -> Result<Vault, JsError> {
        let epoch = epoch_of(&epoch).ok_or_else(|| js_err(Error::VaultUnauthenticated))?;
        self.0
            .open_vault(org_id, operator_id, epoch, sealed)
            .map(Vault)
            .map_err(js_err)
    }

    /// Wraps the new vault key `new_vault` to a verified seat for rotation `epoch` (a whole number
    /// from 1 to 4294967295, `[invalid_argument]` for any other value or type) and signs the wrap
    /// with this key: 156 bytes, a wrapped OVK and an Ed25519 signature over the statement of kind
    /// `0x08` (recipient, this key's identity, epoch, the rotation link of `current_vault`) and the
    /// wrap. `current_vault` is the vault key this rotation replaces, which this seat holds. The
    /// wrap opens only for that seat, from this key, at that epoch, for a seat that holds
    /// `current_vault` too (`open_rotation`).
    pub fn wrap_rotation(
        &self,
        current_vault: &Vault,
        new_vault: &Vault,
        recipient: &VerifiedOperatorKey,
        epoch: JsValue,
    ) -> Result<Uint8Array, JsError> {
        let epoch = epoch_of(&epoch).ok_or_else(|| js_err(Error::invalid(EPOCH_RANGE)))?;
        let wrapped = self
            .0
            .wrap_rotation(&current_vault.0, &new_vault.0, &recipient.0, epoch)
            .map_err(js_err)?;
        Ok(Uint8Array::from(&wrapped[..]))
    }

    /// Opens the vault key a rotation wrapped to this seat. `current_vault` is the vault key this
    /// seat holds now, the one the rotation replaces; `rotator` is a handle this browser holds for
    /// the seat that is expected to have rotated. `epoch` is the epoch the SPA expects, a whole
    /// number from 1 to 4294967295: any other value or type is `[vault_unauthenticated]`, never
    /// reduced to another epoch. `[vault_unauthenticated]` for every failure, with no detail:
    /// another rotator (one that holds only an older vault key included), epoch, recipient, seat
    /// or organisation, a tampered or truncated wrap or signature. There is no open that skips the
    /// signature.
    pub fn open_rotation(
        &self,
        current_vault: &Vault,
        org_id: &str,
        operator_id: &str,
        rotator: &VerifiedOperatorKey,
        epoch: JsValue,
        wrapped: &[u8],
    ) -> Result<Vault, JsError> {
        let epoch = epoch_of(&epoch).ok_or_else(|| js_err(Error::VaultUnauthenticated))?;
        self.0
            .open_rotation(
                &current_vault.0,
                org_id,
                operator_id,
                &rotator.0,
                epoch,
                wrapped,
            )
            .map(Vault)
            .map_err(js_err)
    }

    /// Wraps `vault` (the OVK for a Lead's grant, a thread's key for a Handler) to a verified
    /// operator key and signs the wrap: 156 bytes, `wrapped key (92) || signature (64)`. `aad`
    /// (at most 1024 bytes) is the caller's binding of purpose (`lead-grant` or `thread`), the
    /// recipient's seat, the thread, the key id and the epoch.
    pub fn wrap_vault(
        &self,
        vault: &Vault,
        recipient: &VerifiedOperatorKey,
        aad: &[u8],
    ) -> Result<Uint8Array, JsError> {
        let wrapped = self
            .0
            .wrap_vault(&vault.0, &recipient.0, aad)
            .map_err(js_err)?;
        Ok(Uint8Array::from(&wrapped[..]))
    }

    /// Opens a vault key `sender` wrapped to this key with `wrap_vault` under the same `aad`.
    /// `sender` is a `KeyGiver` from `verify_key_giver`: a seat that is only vouched for
    /// (`verified`, `verify_invited`, `verify_endorsed`, `from_fingerprint`, `from_invite_tag`)
    /// has no way in here. `[vault_unauthenticated]` for every failure, with no detail: a sender
    /// this browser has not trusted as a key giver (the wrap is signed by another key), another recipient, organisation or
    /// `aad`, a tampered or truncated wrap or signature. There is no open that skips the signature.
    pub fn open_wrap(
        &self,
        sender: &KeyGiver,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vault, JsError> {
        self.0
            .open_wrap(&sender.0, aad, wrapped)
            .map(Vault)
            .map_err(js_err)
    }
}

/// A seat this browser trusted as a giver of vault keys: the only sender `OperatorKey.open_wrap`
/// takes. It is built by `OperatorKey.verify_key_giver` alone, never from a `VerifiedOperatorKey`
/// or from bytes. It holds public values only.
#[wasm_bindgen]
pub struct KeyGiver(core_vault::KeyGiver);

#[wasm_bindgen]
impl KeyGiver {
    /// The operator id this key giver was verified for.
    pub fn operator_id(&self) -> String {
        self.0.operator_id().to_owned()
    }

    /// The verified identity, 64 bytes.
    pub fn identity(&self) -> Uint8Array {
        Uint8Array::from(&self.0.identity()[..])
    }
}

/// An operator key the acting browser has verified for one seat: the only thing
/// `Vault.wrap_to` takes. It is built by `OperatorKey.verified / verify_invited / verify_endorsed`
/// and by the two statics here, never from bytes alone. It holds public values only.
#[wasm_bindgen]
pub struct VerifiedOperatorKey(core_vault::VerifiedOperatorKey);

#[wasm_bindgen]
impl VerifiedOperatorKey {
    /// A handle for `identity` if `entered`, the code a person typed in, is its code. Case, hyphens
    /// and spaces do not matter, `O` reads as `0` and `I` or `L` as `1`. The code has to come from
    /// the other operator outside the gateway. `[operator_unverified]` on a mismatch.
    pub fn from_fingerprint(
        org_id: &str,
        operator_id: &str,
        identity: &[u8],
        entered: &str,
    ) -> Result<VerifiedOperatorKey, JsError> {
        core_vault::VerifiedOperatorKey::from_fingerprint(org_id, operator_id, identity, entered)
            .map(VerifiedOperatorKey)
            .map_err(js_err)
    }

    /// The inviter's handle from an invite link: `tag` is the inviter tag the invite stores
    /// (`invite_inviter_tag`), and it checks only under the secret from the link and these very
    /// fields. `[operator_unverified]` if it does not; `[invalid_argument]` for a secret that is not
    /// 32 bytes, an identity that is not 64 bytes of a usable key or a bad id.
    pub fn from_invite_tag(
        invite_secret: &Uint8Array,
        org_id: &str,
        invitee_id: &str,
        inviter_id: &str,
        inviter_identity: &[u8],
        tag: &[u8],
    ) -> Result<VerifiedOperatorKey, JsError> {
        let secret = copy_in(invite_secret)?;
        core_vault::VerifiedOperatorKey::from_invite_tag(
            &secret,
            org_id,
            invitee_id,
            inviter_id,
            inviter_identity,
            tag,
        )
        .map(VerifiedOperatorKey)
        .map_err(js_err)
    }

    /// The operator id this key was verified for.
    pub fn operator_id(&self) -> String {
        self.0.operator_id().to_owned()
    }

    /// The verified identity, 64 bytes.
    pub fn identity(&self) -> Uint8Array {
        Uint8Array::from(&self.0.identity()[..])
    }
}

/// A vault key, the organisation's (OVK) or a thread's: seals DID secrets, a content key and child
/// vault keys.
#[wasm_bindgen]
pub struct Vault(core_vault::Vault);

#[wasm_bindgen]
impl Vault {
    /// A new OVK, for the first admin of an org.
    pub fn generate() -> Result<Vault, JsError> {
        core_vault::Vault::generate().map(Vault).map_err(js_err)
    }

    /// Wraps the OVK to a verified operator key: ephemeral X25519, HKDF-SHA256 and AES-256-GCM.
    /// Output: `ephemeral public key (32) || nonce (12) || ciphertext || tag (16)`.
    pub fn wrap_to(
        &self,
        recipient: &VerifiedOperatorKey,
        aad: &[u8],
    ) -> Result<Uint8Array, JsError> {
        let wrapped = self.0.wrap_to(&recipient.0, aad).map_err(js_err)?;
        Ok(Uint8Array::from(&wrapped[..]))
    }

    /// Seals `child`, another vault key, under this one (a thread's key under the org vault key).
    pub fn seal_child(&self, child: &Vault, aad: &[u8]) -> Result<Uint8Array, JsError> {
        let sealed = self.0.seal_child(&child.0, aad).map_err(js_err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// Opens a vault key `seal_child` sealed under this one. `[decrypt]` for another parent,
    /// another `aad` or a tampered blob.
    pub fn open_child(&self, aad: &[u8], sealed: &[u8]) -> Result<Vault, JsError> {
        self.0.open_child(aad, sealed).map(Vault).map_err(js_err)
    }

    /// Seals the content key for storage on the gateway.
    pub fn seal_content_key(
        &self,
        content_key: &ContentKey,
        aad: &[u8],
    ) -> Result<Uint8Array, JsError> {
        let sealed = self
            .0
            .seal_content_key(&content_key.0, aad)
            .map_err(js_err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// Opens a sealed content key into a handle.
    pub fn open_content_key(&self, aad: &[u8], sealed: &[u8]) -> Result<ContentKey, JsError> {
        self.0
            .open_content_key(aad, sealed)
            .map(ContentKey)
            .map_err(js_err)
    }

    /// Moves the sealed secrets of `did` (`sealed_secrets_json`, the array the gateway stores) from
    /// this vault key to `to`: each `{id, sealed}` is opened here and sealed under `to` with the
    /// same associated data, `did || 0x00 || id`. Returns the same array with the new `sealed`
    /// values; no secret is returned in the clear. `[decrypt]` if any entry does not open here.
    pub fn reseal_secrets(
        &self,
        did: &str,
        sealed_secrets_json: &str,
        to: &Vault,
    ) -> Result<String, JsError> {
        self.0
            .reseal_secrets(did, sealed_secrets_json, &to.0)
            .map_err(js_err)
    }
}

/// The content key (CK): seals message and note text at rest.
#[wasm_bindgen]
pub struct ContentKey(core_vault::ContentKey);

#[wasm_bindgen]
impl ContentKey {
    /// A new content key.
    pub fn generate() -> Result<ContentKey, JsError> {
        core_vault::ContentKey::generate()
            .map(ContentKey)
            .map_err(js_err)
    }

    /// AES-256-GCM: `nonce (12) || ciphertext || tag (16)`, `aad` authenticated. The one `seal`
    /// that takes caller data, and it is for text, under a key that cannot open a key.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Uint8Array, JsError> {
        let sealed = self.0.seal(aad, plaintext).map_err(js_err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// Opens text [`ContentKey::seal`] made. Throws `[decrypt]` for a wrong `aad`, another role's
    /// blob or a tampered one.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Uint8Array, JsError> {
        let plaintext = self.0.open(aad, sealed).map_err(js_err)?;
        Ok(Uint8Array::from(&plaintext[..]))
    }

    /// Seals an attachment's key for the gateway, under a subkey of
    /// its own role, with an AAD that binds the thread, the message and the attachment, so the row
    /// opens nowhere else.
    pub fn seal_attachment_key(
        &self,
        key: &AttachmentKey,
        thread_id: &str,
        message_id: &str,
        attachment_id: &str,
    ) -> Result<Uint8Array, JsError> {
        let aad =
            core_vault::attachment_key_aad(thread_id, message_id, attachment_id).map_err(js_err)?;
        let sealed = self.0.seal_attachment_key(&key.0, &aad).map_err(js_err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// Opens a sealed attachment key into a handle. Throws `[decrypt]` for another thread,
    /// message or attachment id, another role's blob (text does not open here) or a tampered one.
    pub fn open_attachment_key(
        &self,
        thread_id: &str,
        message_id: &str,
        attachment_id: &str,
        sealed: &[u8],
    ) -> Result<AttachmentKey, JsError> {
        let aad =
            core_vault::attachment_key_aad(thread_id, message_id, attachment_id).map_err(js_err)?;
        self.0
            .open_attachment_key(&aad, sealed)
            .map(AttachmentKey)
            .map_err(js_err)
    }
}

// Export

/// One age v1 file being written in the page (the `.zip.age` export): the header first, then the
/// payload in sealed 64 KiB chunks. The zip is built in JS and streamed through [`push`].
///
/// [`push`]: AgeEncryptor::push
#[wasm_bindgen]
pub struct AgeEncryptor(AgeStream);

#[wasm_bindgen]
impl AgeEncryptor {
    /// Takes the next payload bytes and returns the file bytes they completed: the header with the
    /// first call, then whole sealed chunks (possibly none).
    pub fn push(&mut self, payload: &[u8]) -> Result<Uint8Array, JsError> {
        let out = self.0.push(payload).map_err(js_err)?;
        Ok(Uint8Array::from(&out[..]))
    }

    /// Seals the last chunk and returns the rest of the file. Without it the file is truncated and
    /// does not open.
    pub fn finish(&mut self) -> Result<Uint8Array, JsError> {
        let out = self.0.finish().map_err(js_err)?;
        Ok(Uint8Array::from(&out[..]))
    }
}

/// Starts an age v1 file for the holder of an age X25519 identity: `recipient` is its public key
/// (`age1...`). The file is what `age -d -i identity` opens.
#[wasm_bindgen]
pub fn age_encrypt_stream(recipient: &str) -> Result<AgeEncryptor, JsError> {
    AgeStream::to_recipient(recipient)
        .map(AgeEncryptor)
        .map_err(js_err)
}

/// Starts an age v1 file anyone with the passphrase opens (`age -d`): one scrypt stanza at
/// `N = 2^log_n`, `log_n` a whole number from 15 (32 MiB) to 20 (here, on wasm32; the gateway's
/// range goes to 22, which cannot be allocated in 32-bit memory); the web app passes 18. The
/// passphrase is UTF-8 in a `Uint8Array` (copied into a wiped buffer, so `fill(0)` yours), 12 to
/// 1024 bytes. `log_n` is a JS number checked whole before use: 277 is refused, not read as 21.
#[wasm_bindgen]
pub fn age_encrypt_stream_passphrase(
    passphrase: &Uint8Array,
    log_n: f64,
) -> Result<AgeEncryptor, JsError> {
    let log_n = crate::export::log_n_from(log_n).map_err(js_err)?;
    let passphrase = copy_in(passphrase)?;
    let passphrase = std::str::from_utf8(&passphrase)
        .map_err(|_| js_err(Error::invalid("the passphrase is not UTF-8")))?;
    AgeStream::to_passphrase(passphrase, log_n)
        .map(AgeEncryptor)
        .map_err(js_err)
}

/// A fresh 32-byte invite secret. It leaves wasm as bytes, because the inviter's browser puts it in
/// the fragment of the invite link (it never reaches the server). The only other key that is in
/// the clear in a return value is an attachment's `K`, in `BlobEncryptor.descriptor_members`.
#[wasm_bindgen]
pub fn generate_invite_secret() -> Result<Uint8Array, JsError> {
    let secret = core_vault::generate_invite_secret().map_err(js_err)?;
    Ok(Uint8Array::from(&secret[..]))
}

/// The auth token of an invite, 32 bytes: `HKDF-SHA256(secret, info =
/// "nyx-org-web/invite-auth/v1")`. The browser posts it, and the gateway stores its SHA-256.
/// `[invalid_argument]` unless the secret is 32 bytes.
#[wasm_bindgen]
pub fn invite_auth(invite_secret: &Uint8Array) -> Result<Uint8Array, JsError> {
    let secret = copy_in(invite_secret)?;
    let token = core_vault::invite_auth(&secret).map_err(js_err)?;
    Ok(Uint8Array::from(&token[..]))
}

/// The inviter tag of an invite, 32 bytes: an HMAC-SHA256 over the organisation, the invitee's
/// seat, the inviter's seat and identity, under a key only the invite secret derives. The
/// inviter's browser stores it with the invite; the invitee's checks it with
/// `VerifiedOperatorKey.from_invite_tag`. `[invalid_argument]` for a secret that is not 32 bytes,
/// an identity that is not 64 bytes of a usable key or a bad id.
#[wasm_bindgen]
pub fn invite_inviter_tag(
    invite_secret: &Uint8Array,
    org_id: &str,
    invitee_id: &str,
    inviter_id: &str,
    inviter_identity: &[u8],
) -> Result<Uint8Array, JsError> {
    let secret = copy_in(invite_secret)?;
    let tag =
        core_vault::invite_inviter_tag(&secret, org_id, invitee_id, inviter_id, inviter_identity)
            .map_err(js_err)?;
    Ok(Uint8Array::from(&tag[..]))
}

#[cfg(test)]
mod tests {
    use super::epoch_from_f64;

    #[test]
    fn an_epoch_is_a_whole_u32_of_at_least_one_and_nothing_wraps_around() {
        for ok in [1u32, 2, 3, 65_536, u32::MAX - 1, u32::MAX] {
            assert_eq!(epoch_from_f64(f64::from(ok)), Some(ok));
        }
        // 2 ** 32 + 2 and 2 ** 33 + 2 are what a `u32` argument reads as 2, -4294967294 too.
        for bad in [
            0.0,
            -0.0,
            -1.0,
            2.5,
            1.0 + f64::EPSILON * 4.0,
            4_294_967_296.0,
            4_294_967_298.0,
            8_589_934_594.0,
            -4_294_967_294.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e300,
        ] {
            assert_eq!(epoch_from_f64(bad), None, "{bad}");
        }
    }
}
