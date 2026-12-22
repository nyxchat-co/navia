//! The key custody of the operator's browser, as handles.
//!
//! Every key of the vault is a type here that holds its bytes in a
//! [`Zeroizing`](zeroize::Zeroizing) buffer and has no getter for them: [`Kek`], [`OperatorKey`] (the long-term X25519 key and the Ed25519 key derived from
//! it), [`Vault`] (the org vault key, OVK, or a thread's) and [`ContentKey`] (CK). The wasm layer
//! wraps each in a wasm-bindgen class, so JS holds a handle into wasm memory and never the bytes.
//! What leaves is sealed or wrapped output, the invite secret (which is meant to be put in a link),
//! the invite's auth token and inviter tag, and public values: an identity, a fingerprint, a grant,
//! a claim, an endorsement.
//!
//! # Whose key an OVK is wrapped to
//!
//! [`Vault::wrap_to`], [`OperatorKey::wrap_rotation`] and [`OperatorKey::wrap_vault`] take a
//! [`VerifiedOperatorKey`] and nothing else, and [`OperatorKey::open_rotation`] names the
//! rotator by one; no function builds one from bytes alone. [`OperatorKey::open_wrap`] asks for
//! more: its sender is a [`KeyGiver`], a seat this key signed as one of whom it takes vault keys. A seat's identity is 64 bytes, `X25519 public
//! key || Ed25519 verifying key`, and a handle exists only through
//!
//! 1. [`OperatorKey::verified`]: the acting browser's own key;
//! 2. [`OperatorKey::verify_invited`]: a seat this key invited, by a grant this key signed over a
//!    key derived from the invite secret, and the invitee's claim under that key;
//! 3. [`VerifiedOperatorKey::from_invite_tag`]: the inviter, whose seat and identity the invite's
//!    inviter tag binds under a key only the link's secret derives;
//! 4. [`VerifiedOperatorKey::from_fingerprint`]: an identity whose code a human typed in;
//! 5. [`OperatorKey::verify_endorsed`]: this key's own earlier [`OperatorKey::endorse`] of a key it
//!    verified by 2 to 4.
//!
//! # Who may give vault keys
//!
//! A handle says whose key a seat holds. It does not say that the seat may give this one vault
//! keys: a seat that was only vouched for (an invited seat, one a code was typed for) could
//! otherwise plant a vault key. So [`OperatorKey::open_wrap`] takes a [`KeyGiver`], which only
//! [`OperatorKey::verify_key_giver`] builds, from this key's own [`OperatorKey::trust_key_giver`]
//! over the seat (statement kind `0x0A`). That is a separate signature from the endorsement
//! (`0x03`), and the kind is inside it: one never verifies as the other, and a flag outside the
//! signature upgrades nothing. Making it is a deliberate act of the caller. Rotation keeps to the
//! identity handle: [`OperatorKey::open_rotation`] also needs the OVK this seat holds now.
//!
//! Every signature taken as proof is checked under the calling key's own verifying key, or under an
//! invite key that this key granted. Another operator's signature is never a trust root, so there
//! are no chains. The handle stops a gateway that is hostile at the API or database level; it does
//! not stop one that serves different JavaScript.
//!
//! # Roles
//!
//! A key is never used directly. Each use takes a subkey, `HKDF-SHA256(key, info = <label>)`, with a
//! label of its own, so a blob sealed for one role does not open in another even under the same
//! key and the same associated data:
//!
//! | use | key | label |
//! |---|---|---|
//! | the KEK | passkey PRF output | `nyx-org-web/passkey-kek/v1` |
//! | the operator's X25519 secret, sealed | KEK | `nyx-org-web/sk-op/v1` |
//! | a DID secret, sealed | OVK | `nyx-org-web/did-secret/v1` |
//! | the content key, sealed | OVK | `nyx-org-web/ck/v1` |
//! | message and note text, sealed | CK | `nyx-org-web/content/v1` |
//! | an attachment's key `K`, sealed | CK | `nyx-org-web/attachment-key/v1` |
//! | a vault key, wrapped to an operator (also a rotation's and a vault wrap's) | X25519 | `nyx-org-web/wrap-ovk/v1` (in the wrap's HKDF info) |
//! | the OVK, sealed to the seat itself | X25519 secret | `nyx-org-web/own-ovk/v1` |
//! | a child vault key, sealed | parent vault key | `nyx-org-web/child-vault/v1` |
//! | an invite's auth token | invite secret | `nyx-org-web/invite-auth/v1` |
//! | an invite's inviter tag (HMAC key) | invite secret | `nyx-org-web/invite-tag/v1` |
//! | the operator's Ed25519 seed | X25519 secret | `nyx-org-web/op-sign/v1` |
//! | an invite's Ed25519 seed | invite secret | `nyx-org-web/invite-sign/v1` |
//! | every signed statement and fingerprint | none | `nyx-org-web/op-auth/v1` (the statement's prefix) |
//!
//! The KEK is the HKDF of a passkey's PRF output with its own label; each passkey of a seat has a
//! KEK and its own sealed copy of the operator key. The same label is the PRF evaluation input.
//!
//! # Which OVK a seat opens
//!
//! A seat keeps its own copy of the OVK on the gateway, sealed by [`OperatorKey::seal_vault`] under
//! a key that only its X25519 secret derives, with the seat's organisation, id, identity and the
//! OVK's epoch as associated data. [`OperatorKey::open_vault`] is the one call that takes an OVK out
//! of the gateway's store, so an OVK that opens is one this very key sealed, not one a gateway
//! chose. It takes the epoch the caller expects and compares it with the one the blob carries only
//! after the blob authenticated: an older seal of the seat is genuine, but it does not open as a
//! later epoch's ([`Error::VaultEpoch`](crate::Error::VaultEpoch)). The module keeps no epoch of its own: which one is expected is the caller's. A
//! wrap made by [`Vault::wrap_to`] names no sender and has no opener. The other ways a seat
//! takes a vault key are two signed wraps. A rotation: [`OperatorKey::wrap_rotation`] wraps the new
//! OVK to a verified seat and signs the wrap, and [`OperatorKey::open_rotation`] opens it only when
//! the signature checks under a [`VerifiedOperatorKey`] for the rotator that the opening browser
//! holds itself and the rotator shows that it holds the OVK the seat holds now (a removed seat
//! holds only an older one, so it cannot rotate the seats that remain). A grant:
//! [`OperatorKey::wrap_vault`] wraps any vault key (the OVK for a Lead, a thread's for a Handler)
//! to a verified seat under an associated data the caller makes bind its purpose, and
//! [`OperatorKey::open_wrap`] opens it only when the signature checks under the [`KeyGiver`] the
//! opening browser trusts as the sender. A vault key can also sit under another:
//! [`Vault::seal_child`] and [`Vault::open_child`] seal a thread's key under the OVK. A content key needs no mechanism of its own: it is
//! sealed under the OVK, so a substituted one does not open under the real OVK.
//!
//! # Layouts, frozen
//!
//! - sealed: `nonce (12) || ciphertext || tag (16)`, AES-256-GCM under a fresh random nonce.
//! - wrapped: `ephemeral X25519 public key (32) || sealed`, where the AEAD key is
//!   `HKDF-SHA256(ikm = X25519(ephemeral, recipient), salt = none,
//!   info = label || ephemeral public key || recipient public key)`. HPKE-shaped, not HPKE.
//!   [`WRAP_LEN`] bytes for an OVK.
//! - identity: `X25519 public key (32) || Ed25519 verifying key (32)`.
//! - statement, what is signed and what a fingerprint hashes: `"nyx-org-web/op-auth/v1" || 0x00 ||
//!   kind (1) || u16be(len(org_id)) || org_id || u16be(len(operator_id)) || operator_id || body`.
//!   Kinds: `0x01` grant (body: the invite verifying key), `0x02` claim (the invitee's identity),
//!   `0x03` endorse (the endorsed identity), `0x0A` key giver (the trusted identity, as for `0x03`), `0x04` fingerprint (the identity), `0x05` inviter (an
//!   invite's inviter tag: the invitee's seat as the operator id, and as the body
//!   `u16be(len(inviter_id)) || inviter_id || inviter identity`), `0x07` own vault (the seat's own
//!   identity and the epoch as `u32be`; associated data only, never signed), `0x08` rotation (the
//!   recipient's identity, the rotator's identity, the epoch as `u32be` and the 32-byte rotation
//!   link of the outgoing OVK), `0x09` vault wrap (see below; it has no operator id). `0x06` is
//!   reserved and not used.
//! - grant: `invite verifying key (32) || Ed25519 signature (64)`; claim, endorsement and key-giver trust:
//!   a bare 64-byte signature.
//! - fingerprint: the first 15 bytes of `SHA-256(statement(0x04, ..))`, base32 with the Crockford
//!   alphabet, most significant bit first, 24 characters in six groups of four joined by `-`.
//! - a seat's own vault key: [`OWN_VAULT_LEN`] bytes, `u32be(epoch) (4) || nonce (12) || ciphertext
//!   (32) || tag (16)`, the sealed part under
//!   `HKDF-SHA256(ikm = the 32-byte X25519 secret, salt = none, info = "nyx-org-web/own-ovk/v1")`,
//!   with `statement(0x07, org_id, operator_id, own identity || u32be(epoch))` as associated data.
//! - an invite's auth token: `HKDF-SHA256(ikm = the invite secret, salt = none, info =
//!   "nyx-org-web/invite-auth/v1")`, 32 bytes. The gateway stores its SHA-256.
//! - an invite's inviter tag: `HMAC-SHA256(key = HKDF-SHA256(ikm = the invite secret, salt = none,
//!   info = "nyx-org-web/invite-tag/v1"), message = statement(0x05, org_id, invitee_id,
//!   u16be(len(inviter_id)) || inviter_id || inviter identity))`, 32 bytes.
//! - a child vault key: the plain sealed layout under the parent's subkey, 60 bytes.
//! - a vault wrap: [`VAULT_WRAP_LEN`] bytes, `wrapped vault key (92) || Ed25519 signature (64)`. The
//!   key is wrapped to the recipient with `S = "nyx-org-web/op-auth/v1" || 0x00 || 0x09 ||
//!   u16be(len(org_id)) || org_id || recipient identity || sender identity || u32be(len(aad)) ||
//!   aad` as associated data (`aad` at most [`MAX_WRAP_AAD_LEN`] bytes, the caller's: purpose, seat,
//!   thread, key id, epoch), and the signature is the sender's over `S || wrapped key`.
//! - a rotation wrap: [`ROTATION_WRAP_LEN`] bytes, `wrapped OVK (92) || Ed25519 signature (64)`. The
//!   OVK is wrapped to the recipient with `S = statement(0x08, recipient org_id, recipient
//!   operator_id, recipient identity || rotator identity || u32be(epoch) || link)` as associated
//!   data, and the signature is the rotator's over `S || wrapped OVK`. The link is
//!   `HKDF-SHA256(ikm = the outgoing OVK, salt = none, info = "nyx-org-web/rotate/v1")`, 32 bytes
//!   that only a holder of the outgoing OVK computes; it is never sent.
//!
//! Everything is sans-I/O and runs the same natively and in wasm.

mod keys;
mod login;
mod operator;
mod primitives;
mod statement;

pub use keys::*;
pub use login::*;
pub use operator::*;
pub use primitives::*;

#[cfg(test)]
mod tests;
