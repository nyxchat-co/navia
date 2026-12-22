//! Key sizes, domain labels, randomness, HKDF and AES-256-GCM.

use crate::error::{Error, Result};
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Length of every symmetric key and X25519 key in this module, in bytes.
pub const KEY_LEN: usize = 32;
/// AES-GCM nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Length of an operator's identity, `X25519 public key || Ed25519 verifying key`, in bytes.
pub const IDENTITY_LEN: usize = 64;
/// Length of an Ed25519 signature (a claim or an endorsement) in bytes.
pub const SIGNATURE_LEN: usize = 64;
/// Length of an invite grant, `invite verifying key || signature`, in bytes.
pub const GRANT_LEN: usize = 96;
/// Length of the vault epoch that prefixes a seat's own sealed OVK, a `u32be`.
pub(super) const EPOCH_LEN: usize = 4;
/// Length of a sealed OVK, `nonce || ciphertext || tag`, in bytes.
const SEALED_KEY_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// Length of a seat's own sealed copy of the OVK, `u32be(epoch) || nonce || ciphertext || tag`, in
/// bytes.
pub const OWN_VAULT_LEN: usize = EPOCH_LEN + SEALED_KEY_LEN;
/// Length of an OVK wrapped to an operator, `ephemeral public key || nonce || ciphertext || tag`,
/// in bytes.
pub const WRAP_LEN: usize = KEY_LEN + SEALED_KEY_LEN;
/// Length of a rotation wrap, a wrapped OVK and the rotator's signature over it, in bytes.
pub const ROTATION_WRAP_LEN: usize = WRAP_LEN + SIGNATURE_LEN;
/// Length of a signed vault wrap ([`OperatorKey::wrap_vault`]), a wrapped vault key and the sender's
/// signature over it, in bytes.
pub const VAULT_WRAP_LEN: usize = WRAP_LEN + SIGNATURE_LEN;
/// The most bytes of caller associated data a signed vault wrap takes.
pub const MAX_WRAP_AAD_LEN: usize = 1024;
/// The most bytes an organisation id or an operator id may have.
pub const MAX_ID_LEN: usize = 128;

/// HKDF `info` of the operator KEK, taken from a passkey's PRF output. The web app also passes
/// these bytes as the PRF evaluation input.
pub const INFO_PASSKEY_KEK: &[u8] = b"nyx-org-web/passkey-kek/v1";
/// HKDF `info` of an invite's auth token, taken from the invite secret.
pub const INFO_INVITE_AUTH: &[u8] = b"nyx-org-web/invite-auth/v1";
/// HKDF `info` of the key that tags an invite's inviter, taken from the invite secret.
pub const INFO_INVITE_TAG: &[u8] = b"nyx-org-web/invite-tag/v1";
/// Role label: the operator's X25519 secret sealed under the KEK.
pub const LABEL_OPERATOR_KEY: &[u8] = b"nyx-org-web/sk-op/v1";
/// Role label: a DID secret sealed under the OVK.
pub const LABEL_DID_SECRET: &[u8] = b"nyx-org-web/did-secret/v1";
/// Role label: the content key sealed under the OVK.
pub const LABEL_CONTENT_KEY: &[u8] = b"nyx-org-web/ck/v1";
/// Role label: an attachment's key `K` sealed under the content key.
pub const LABEL_ATTACHMENT_KEY: &[u8] = b"nyx-org-web/attachment-key/v1";
/// Role label: message and note text sealed under the content key.
pub const LABEL_CONTENT: &[u8] = b"nyx-org-web/content/v1";
/// Role label: a vault key sealed under its parent vault key.
pub const LABEL_CHILD_VAULT: &[u8] = b"nyx-org-web/child-vault/v1";
/// Role label of an OVK wrapped to an operator, part of the wrap's HKDF info.
pub const LABEL_WRAP_VAULT: &[u8] = b"nyx-org-web/wrap-ovk/v1";
/// HKDF `info` of the key a seat's own copy of the OVK is sealed under, taken from its X25519
/// secret.
pub const INFO_OWN_VAULT: &[u8] = b"nyx-org-web/own-ovk/v1";
/// HKDF `info` of the operator's Ed25519 seed, taken from its X25519 secret.
pub const INFO_OPERATOR_SIGN: &[u8] = b"nyx-org-web/op-sign/v1";
/// HKDF `info` of the rotation link, taken from the OVK that a rotation replaces.
pub const INFO_ROTATE: &[u8] = b"nyx-org-web/rotate/v1";
/// HKDF `info` of an invite's Ed25519 seed, taken from the invite secret.
pub const INFO_INVITE_SIGN: &[u8] = b"nyx-org-web/invite-sign/v1";
/// The prefix of every signed statement, and so of every fingerprint's input.
pub const LABEL_OPERATOR_AUTH: &[u8] = b"nyx-org-web/op-auth/v1";

/// A 32-byte key that wipes itself on drop.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|_| Error::invalid("no entropy source"))
}

/// 32 random bytes from the browser's CSPRNG.
pub(super) fn random_key() -> Result<Key> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(&mut key[..])?;
    Ok(key)
}

/// `bytes` as a key, exactly 32 bytes long.
pub(crate) fn key_from(bytes: &[u8], what: &str) -> Result<Key> {
    let array: [u8; KEY_LEN] = bytes
        .try_into()
        .map_err(|_| Error::invalid(format!("{what} must be {KEY_LEN} bytes")))?;
    Ok(Zeroizing::new(array))
}

/// `HKDF-SHA256(ikm, salt = none, info)`, 32 bytes out.
pub(super) fn hkdf32(ikm: &[u8], info: &[&[u8]]) -> Result<Key> {
    let hkdf = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand_multi_info(info, &mut out[..])
        .map_err(|_| Error::invalid("hkdf failed"))?;
    Ok(out)
}

/// The key of one role: `HKDF(key, info = label)`.
pub(super) fn subkey(key: &Key, label: &[u8]) -> Result<Key> {
    hkdf32(&key[..], &[label])
}

/// Seals `plaintext` under `key` with `aad`: `nonce || ciphertext || tag`.
///
/// The output is allocated at its final size and encrypted in place, so no second copy of the
/// plaintext is left behind in memory this crate cannot wipe.
pub(crate) fn seal_with(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_nonce(key, aad, plaintext, nonce)
}

pub(super) fn seal_with_nonce(
    key: &Key,
    aad: &[u8],
    plaintext: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::invalid("bad key"))?;
    let mut sealed = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(
            GenericArray::from_slice(&nonce),
            aad,
            &mut sealed[NONCE_LEN..],
        )
        .map_err(|_| Error::invalid("plaintext too long"))?;
    sealed.extend_from_slice(&tag);
    Ok(sealed)
}

/// Splits a sealed OVK that carries its epoch, as a seat's own copy does, into the epoch
/// in its prefix and the rest, which is a [`seal_with`] blob. `None` unless it is
/// [`OWN_VAULT_LEN`] bytes. The epoch is not authenticated yet: it is the caller's to compare once
/// [`open_with`] has opened the rest under associated data built from it.
pub(super) fn split_epoch(sealed: &[u8]) -> Option<(u32, &[u8])> {
    if sealed.len() != OWN_VAULT_LEN {
        return None;
    }
    let (epoch, rest) = sealed.split_at(EPOCH_LEN);
    Some((u32::from_be_bytes(epoch.try_into().ok()?), rest))
}

/// Opens a blob [`seal_with`] made. The plaintext is decrypted in a [`Zeroizing`] buffer.
///
/// # Errors
///
/// [`Error::Decrypt`] for a wrong key, wrong `aad`, a tampered blob, or one too short to hold a
/// nonce and a tag.
pub(crate) fn open_with(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let (nonce, rest) = sealed.split_at(NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::Decrypt)?;
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place_detached(
            GenericArray::from_slice(nonce),
            aad,
            &mut plaintext[..],
            GenericArray::from_slice(tag),
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(plaintext)
}
