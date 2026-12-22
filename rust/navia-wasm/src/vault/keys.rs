//! The vault key (OVK) and the content key (CK).

use crate::blob::format::AttachmentKey;
use crate::error::{Error, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::operator::VerifiedOperatorKey;
use super::primitives::{
    hkdf32, key_from, open_with, random_key, seal_with, subkey, Key, IDENTITY_LEN,
    INFO_INVITE_AUTH, INFO_INVITE_TAG, INFO_ROTATE, KEY_LEN, LABEL_ATTACHMENT_KEY,
    LABEL_CHILD_VAULT, LABEL_CONTENT, LABEL_CONTENT_KEY, LABEL_DID_SECRET, LABEL_WRAP_VAULT,
};
use super::statement::{build_inviter_tag_statement, check_id, parse_identity};

/// A vault key: the organisation's (OVK) or a thread's. It seals DID secrets, a content key and
/// child vault keys, and is wrapped to operators' public keys.
#[derive(Clone)]
pub struct Vault(pub(super) Key);

impl Vault {
    /// The rotation link of this OVK: `HKDF-SHA256(ikm = OVK, info = "nyx-org-web/rotate/v1")`.
    /// A rotation away from this OVK carries it in its statement, so only a holder of this OVK
    /// makes or opens one; it is derived per call, never sent, and wiped when it drops.
    pub(super) fn rotation_link(&self) -> Result<Key> {
        hkdf32(&self.0[..], &[INFO_ROTATE])
    }

    /// A new OVK, minted in the first admin's browser.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn generate() -> Result<Self> {
        random_key().map(Self)
    }

    /// Wraps this OVK to a verified operator key: only the holder of the matching X25519 secret
    /// opens it, and `aad` binds it to its context. The wrap names no sender, so nothing opens it
    /// on its own: a rotation is [`OperatorKey::wrap_rotation`], which signs the wrap and
    /// is opened by [`OperatorKey::open_rotation`].
    ///
    /// Output: `ephemeral public key (32) || nonce (12) || ciphertext (32) || tag (16)`,
    /// [`WRAP_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the recipient's X25519 key is a low-order point.
    pub fn wrap_to(&self, recipient: &VerifiedOperatorKey, aad: &[u8]) -> Result<Vec<u8>> {
        let recipient_pk: [u8; KEY_LEN] = recipient.identity[..KEY_LEN]
            .try_into()
            .map_err(|_| Error::invalid("identity must be 64 bytes"))?;
        let ephemeral = StaticSecret::from(*random_key()?);
        let ephemeral_pk = PublicKey::from(&ephemeral).to_bytes();
        let shared = ephemeral.diffie_hellman(&PublicKey::from(recipient_pk));
        // A low-order recipient point makes the shared secret a constant: refuse it.
        if !shared.was_contributory() {
            return Err(Error::invalid("public key is a low-order point"));
        }
        let key = hkdf32(
            shared.as_bytes(),
            &[LABEL_WRAP_VAULT, &ephemeral_pk, &recipient_pk],
        )?;
        let sealed = seal_with(&key, aad, &self.0[..])?;
        let mut out = Vec::with_capacity(KEY_LEN + sealed.len());
        out.extend_from_slice(&ephemeral_pk);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Seals `child`, another vault key, under this one: AES-256-GCM under the subkey of
    /// `nyx-org-web/child-vault/v1`, with `aad` as associated data. A thread's vault key sealed
    /// under the org vault key serves the Leads this way.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn seal_child(&self, child: &Vault, aad: &[u8]) -> Result<Vec<u8>> {
        seal_with(&subkey(&self.0, LABEL_CHILD_VAULT)?, aad, &child.0[..])
    }

    /// Opens a vault key [`Vault::seal_child`] sealed under this one.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for another parent, another `aad`, another role's blob or a tampered one.
    pub fn open_child(&self, aad: &[u8], sealed: &[u8]) -> Result<Vault> {
        let bytes = open_with(&subkey(&self.0, LABEL_CHILD_VAULT)?, aad, sealed)?;
        let child: [u8; KEY_LEN] = bytes[..].try_into().map_err(|_| Error::Decrypt)?;
        Ok(Vault(Zeroizing::new(child)))
    }

    /// The key a DID secret is sealed under; the secrets resolver derives it once per call.
    pub(crate) fn did_secret_key(&self) -> Result<Key> {
        subkey(&self.0, LABEL_DID_SECRET)
    }

    /// Seals a DID secret (the JSON of a `Secret`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub(crate) fn seal_did_secret(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        seal_with(&self.did_secret_key()?, aad, plaintext)
    }

    /// Seals the content key for storage on the gateway.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn seal_content_key(&self, content_key: &ContentKey, aad: &[u8]) -> Result<Vec<u8>> {
        seal_with(
            &subkey(&self.0, LABEL_CONTENT_KEY)?,
            aad,
            &content_key.0[..],
        )
    }

    /// Opens a sealed content key.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong OVK, wrong `aad`, another role's blob, or a tampered one.
    pub fn open_content_key(&self, aad: &[u8], sealed: &[u8]) -> Result<ContentKey> {
        let bytes = open_with(&subkey(&self.0, LABEL_CONTENT_KEY)?, aad, sealed)?;
        let key: [u8; KEY_LEN] = bytes[..].try_into().map_err(|_| Error::Decrypt)?;
        Ok(ContentKey(Zeroizing::new(key)))
    }
}

/// The content key (CK): seals message and note text at rest. It is sealed under the OVK, so
/// rotating the OVK does not re-encrypt history.
pub struct ContentKey(Key);

impl ContentKey {
    /// A new content key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn generate() -> Result<Self> {
        random_key().map(Self)
    }

    /// Seals text under the CK with `aad` (the row it belongs to).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        seal_with(&subkey(&self.0, LABEL_CONTENT)?, aad, plaintext)
    }

    /// Opens text [`ContentKey::seal`] made.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong key, wrong `aad`, another role's blob, or a tampered one.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        open_with(&subkey(&self.0, LABEL_CONTENT)?, aad, sealed)
    }
}

impl ContentKey {
    /// Seals an attachment's key `K` for storage on the gateway.
    /// `aad` is [`attachment_key_aad`]: it binds the sealed key to its thread, message and
    /// attachment, so a row moved to another attachment does not open.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn seal_attachment_key(&self, key: &AttachmentKey, aad: &[u8]) -> Result<Vec<u8>> {
        seal_with(&subkey(&self.0, LABEL_ATTACHMENT_KEY)?, aad, key.as_bytes())
    }

    /// Opens a sealed attachment key into a handle.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for a wrong CK, wrong `aad`, another role's blob (text sealed under the
    /// same CK does not open here), or a tampered one.
    pub fn open_attachment_key(&self, aad: &[u8], sealed: &[u8]) -> Result<AttachmentKey> {
        let bytes = open_with(&subkey(&self.0, LABEL_ATTACHMENT_KEY)?, aad, sealed)?;
        AttachmentKey::from_slice(&bytes).map_err(|_| Error::Decrypt)
    }
}

/// The associated data an attachment's key is sealed under:
/// `thread_id || 0x00 || message_id || 0x00 || attachment_id`.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for an empty id or one holding a NUL byte, which would make two
/// different triples give one AAD.
pub fn attachment_key_aad(
    thread_id: &str,
    message_id: &str,
    attachment_id: &str,
) -> Result<Vec<u8>> {
    for (name, id) in [
        ("thread id", thread_id),
        ("message id", message_id),
        ("attachment id", attachment_id),
    ] {
        if id.is_empty() || id.contains('\0') {
            return Err(Error::invalid(format!("{name} is empty or holds a NUL")));
        }
    }
    let mut aad = Vec::with_capacity(thread_id.len() + message_id.len() + attachment_id.len() + 2);
    aad.extend_from_slice(thread_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(message_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(attachment_id.as_bytes());
    Ok(aad)
}

/// A fresh 32-byte invite secret. It leaves the module as bytes: the inviter's browser puts it in the
/// fragment of the invite link, where it never reaches the server. (The only other key that is in
/// the clear in a return value is an attachment's `K`, in the descriptor members of its item.)
///
/// # Errors
///
/// [`Error::InvalidArgument`] if the platform has no entropy source.
pub fn generate_invite_secret() -> Result<Key> {
    random_key()
}

/// The auth token of an invite: `HKDF-SHA256(invite secret, info = "nyx-org-web/invite-auth/v1")`.
/// The gateway stores its SHA-256 and takes the token as the proof of holding the link. It
/// derives nothing else: the token is independent of the invite's signing and tag keys.
///
/// # Errors
///
/// [`Error::InvalidArgument`] if `invite_secret` is not 32 bytes.
pub fn invite_auth(invite_secret: &[u8]) -> Result<Key> {
    hkdf32(
        &key_from(invite_secret, "invite secret")?[..],
        &[INFO_INVITE_AUTH],
    )
}

/// The inviter tag: `HMAC-SHA256(HKDF-SHA256(invite secret, info = "nyx-org-web/invite-tag/v1"),
/// statement)`, where the statement is kind `0x05` over `org_id` and `invitee_id` with the body
/// `u16be(len(inviter_id)) || inviter_id || inviter identity (64)`. The inviter's browser makes it
/// and the gateway stores it; only a holder of the link recomputes it, so the gateway cannot name
/// another inviter, identity or seat for an invite.
///
/// # Errors
///
/// [`Error::InvalidArgument`] if `invite_secret` is not 32 bytes, an id is empty or over 128 bytes,
/// or `inviter_identity` is not 64 bytes of a usable key.
pub fn invite_inviter_tag(
    invite_secret: &[u8],
    org_id: &str,
    invitee_id: &str,
    inviter_id: &str,
    inviter_identity: &[u8],
) -> Result<Key> {
    let mac = inviter_tag_mac(
        invite_secret,
        org_id,
        invitee_id,
        inviter_id,
        inviter_identity,
    )?;
    let mut tag = Zeroizing::new([0u8; KEY_LEN]);
    tag.copy_from_slice(&mac.finalize().into_bytes());
    Ok(tag)
}

/// The inviter tag's MAC, fed with its statement and not yet finished.
fn inviter_tag_mac(
    invite_secret: &[u8],
    org_id: &str,
    invitee_id: &str,
    inviter_id: &str,
    inviter_identity: &[u8],
) -> Result<Hmac<Sha256>> {
    let key = hkdf32(
        &key_from(invite_secret, "invite secret")?[..],
        &[INFO_INVITE_TAG],
    )?;
    check_id("organisation id", org_id)?;
    check_id("invitee id", invitee_id)?;
    check_id("inviter id", inviter_id)?;
    let identity: [u8; IDENTITY_LEN] = parse_identity(inviter_identity)?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[..])
        .map_err(|_| Error::invalid("bad invite key"))?;
    mac.update(&build_inviter_tag_statement(
        org_id, invitee_id, inviter_id, &identity,
    ));
    Ok(mac)
}

/// Checks `tag` against the inviter tag of the same fields, in constant time.
pub(super) fn check_inviter_tag(
    invite_secret: &[u8],
    org_id: &str,
    invitee_id: &str,
    inviter_id: &str,
    inviter_identity: &[u8],
    tag: &[u8],
) -> Result<()> {
    inviter_tag_mac(
        invite_secret,
        org_id,
        invitee_id,
        inviter_id,
        inviter_identity,
    )?
    .verify_slice(tag)
    .map_err(|_| Error::OperatorUnverified)
}

/// The associated data a DID secret is sealed under: `did || 0x00 || kid`.
#[must_use]
pub fn secret_aad(did: &str, kid: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(did.len() + 1 + kid.len());
    aad.extend_from_slice(did.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kid.as_bytes());
    aad
}
