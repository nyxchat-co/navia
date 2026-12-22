//! The signed statements, identities, signatures and fingerprints.

use crate::error::{Error, Result};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use super::primitives::{
    hkdf32, key_from, EPOCH_LEN, IDENTITY_LEN, INFO_INVITE_SIGN, KEY_LEN, LABEL_OPERATOR_AUTH,
    MAX_ID_LEN, SIGNATURE_LEN,
};

/// Statement kind: an operator's grant of an invite key.
pub(super) const KIND_GRANT: u8 = 0x01;
/// Statement kind: an invitee's claim of its identity under the invite key.
pub(super) const KIND_CLAIM: u8 = 0x02;
/// Statement kind: an operator's endorsement of a key it verified.
pub(super) const KIND_ENDORSE: u8 = 0x03;
/// Statement kind: what a fingerprint hashes.
pub(super) const KIND_FINGERPRINT: u8 = 0x04;
/// Statement kind: the inviter's seat and identity, bound into an invite's inviter tag.
pub(super) const KIND_INVITER: u8 = 0x05;
// 0x06 is reserved: no statement uses it.
/// Statement kind: a seat's own copy of the OVK. The body is the seat's own identity and the vault
/// epoch as `u32be`, and the statement is associated data only: it is never signed.
pub(super) const KIND_OWN_VAULT: u8 = 0x07;
/// Statement kind: a rotation wrap. The body is the recipient's identity, the rotator's identity
/// and the epoch. It is the wrap's associated data, and the rotator signs it with the wrap.
pub(super) const KIND_ROTATION: u8 = 0x08;
/// Statement kind: a signed vault wrap. The body is the recipient's identity, the sender's identity
/// and the caller's associated data. It is the wrap's associated data, and the sender signs it with
/// the wrap.
pub(super) const KIND_VAULT_WRAP: u8 = 0x09;
/// Statement kind: an operator's trust in a seat as the giver of vault keys to it. The body is the
/// seat's identity, as for [`KIND_ENDORSE`], and only the trusting key signs it.
pub(super) const KIND_KEY_GIVER: u8 = 0x0A;

/// The fingerprint's alphabet: Crockford base32, without I, L, O and U.
const FINGERPRINT_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// How many bytes of the statement's hash a fingerprint shows: 120 bits, 24 base32 characters.
const FINGERPRINT_BYTES: usize = 15;

/// An organisation id or an operator id: not empty, at most [`MAX_ID_LEN`] bytes.
pub(super) fn check_id(what: &str, id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err(Error::invalid(format!(
            "{what} must be 1 to {MAX_ID_LEN} bytes"
        )));
    }
    Ok(())
}

/// The statement of `kind` over two ids that [`check_id`] passed. The lengths are `u16be`, so two
/// different (org, operator) pairs never give the same bytes.
pub(super) fn build_statement(kind: u8, org_id: &str, operator_id: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        LABEL_OPERATOR_AUTH.len() + 6 + org_id.len() + operator_id.len() + body.len() + 1,
    );
    out.extend_from_slice(LABEL_OPERATOR_AUTH);
    out.push(0);
    out.push(kind);
    for id in [org_id, operator_id] {
        // check_id caps an id at MAX_ID_LEN, well under u16::MAX.
        out.extend_from_slice(&(id.len() as u16).to_be_bytes());
        out.extend_from_slice(id.as_bytes());
    }
    out.extend_from_slice(body);
    out
}

/// The statement of a rotation wrap over two ids that [`check_id`] passed: kind `0x08`, the
/// recipient's seat, and as the body the recipient's identity, the rotator's identity, the epoch as
/// `u32be` and the `link` of the outgoing OVK ([`Vault::rotation_link`]). It is the wrap's
/// associated data and the start of what the rotator signs.
pub(super) fn build_rotation_statement(
    org_id: &str,
    operator_id: &str,
    recipient: &[u8; IDENTITY_LEN],
    rotator: &[u8; IDENTITY_LEN],
    epoch: u32,
    link: &[u8; KEY_LEN],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 * IDENTITY_LEN + 4 + KEY_LEN);
    body.extend_from_slice(recipient);
    body.extend_from_slice(rotator);
    body.extend_from_slice(&epoch.to_be_bytes());
    body.extend_from_slice(link);
    build_statement(KIND_ROTATION, org_id, operator_id, &body)
}

/// The statement of an invite's inviter tag over ids that [`check_id`] passed: kind `0x05`, the
/// invitee's seat, and as the body `u16be(len(inviter_id)) || inviter_id || inviter identity`.
pub(super) fn build_inviter_tag_statement(
    org_id: &str,
    invitee_id: &str,
    inviter_id: &str,
    inviter: &[u8; IDENTITY_LEN],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + inviter_id.len() + IDENTITY_LEN);
    // check_id caps an id at MAX_ID_LEN, well under u16::MAX.
    body.extend_from_slice(&(inviter_id.len() as u16).to_be_bytes());
    body.extend_from_slice(inviter_id.as_bytes());
    body.extend_from_slice(inviter);
    build_statement(KIND_INVITER, org_id, invitee_id, &body)
}

/// The statement of a signed vault wrap: kind `0x09` over the organisation, with the recipient's
/// identity, the sender's identity and `u32be(len(aad)) || aad` as the body. The two seats' ids are
/// the caller's `aad` to bind: this key holds one of them, the other handle the other.
pub(super) fn build_vault_wrap_statement(
    org_id: &str,
    recipient: &[u8; IDENTITY_LEN],
    sender: &[u8; IDENTITY_LEN],
    aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        LABEL_OPERATOR_AUTH.len() + 4 + org_id.len() + 2 * IDENTITY_LEN + 4 + aad.len(),
    );
    out.extend_from_slice(LABEL_OPERATOR_AUTH);
    out.push(0);
    out.push(KIND_VAULT_WRAP);
    // The caller checked the org id's length against MAX_ID_LEN and the aad's against
    // MAX_WRAP_AAD_LEN, both well under the width of their prefixes.
    out.extend_from_slice(&(org_id.len() as u16).to_be_bytes());
    out.extend_from_slice(org_id.as_bytes());
    out.extend_from_slice(recipient);
    out.extend_from_slice(sender);
    out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    out.extend_from_slice(aad);
    out
}

/// The statement of `kind` over two ids that [`check_id`] passed, with an identity and a vault
/// epoch as `u32be` as the body: the own-vault kind.
pub(super) fn build_epoch_statement(
    kind: u8,
    org_id: &str,
    operator_id: &str,
    identity: &[u8; IDENTITY_LEN],
    epoch: u32,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(IDENTITY_LEN + EPOCH_LEN);
    body.extend_from_slice(identity);
    body.extend_from_slice(&epoch.to_be_bytes());
    build_statement(kind, org_id, operator_id, &body)
}

/// The statement of `kind`: see the layout in the module doc.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for an empty id or one over [`MAX_ID_LEN`] bytes.
pub(super) fn statement(kind: u8, org_id: &str, operator_id: &str, body: &[u8]) -> Result<Vec<u8>> {
    check_id("organisation id", org_id)?;
    check_id("operator id", operator_id)?;
    Ok(build_statement(kind, org_id, operator_id, body))
}

/// An identity as bytes: exactly [`IDENTITY_LEN`] of them, the Ed25519 half a point that decodes
/// and is not of small order.
///
/// # Errors
///
/// [`Error::InvalidArgument`] otherwise.
pub(super) fn parse_identity(bytes: &[u8]) -> Result<[u8; IDENTITY_LEN]> {
    let identity: [u8; IDENTITY_LEN] = bytes
        .try_into()
        .map_err(|_| Error::invalid(format!("identity must be {IDENTITY_LEN} bytes")))?;
    match verifying_half(&identity) {
        Some(verifying) if !verifying.is_weak() => Ok(identity),
        _ => Err(Error::invalid(
            "identity does not hold a usable signing key",
        )),
    }
}

/// The Ed25519 verifying key in an identity's second half, if it decodes.
pub(super) fn verifying_half(identity: &[u8; IDENTITY_LEN]) -> Option<VerifyingKey> {
    let half: [u8; KEY_LEN] = identity[KEY_LEN..].try_into().ok()?;
    VerifyingKey::from_bytes(&half).ok()
}

/// The Ed25519 key of an invite: `HKDF-SHA256(invite secret, info = "nyx-org-web/invite-sign/v1")`
/// as its seed. It lives for one call.
pub(super) fn invite_signing_key(invite_secret: &[u8]) -> Result<SigningKey> {
    let secret = key_from(invite_secret, "invite secret")?;
    let seed = hkdf32(&secret[..], &[INFO_INVITE_SIGN])?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Checks a signature of `message` under `key`, strictly (no small-order key, no malleable
/// encoding).
pub(super) fn check_signature(
    key: &VerifyingKey,
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<()> {
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| Error::OperatorUnverified)
}

/// The code of an identity: 15 bytes of `SHA-256(statement(0x04, ..))` as 24 Crockford base32
/// characters, most significant bit first, in six groups of four joined by `-`.
pub(super) fn fingerprint_of(
    org_id: &str,
    operator_id: &str,
    identity: &[u8; IDENTITY_LEN],
) -> Result<String> {
    let digest = Sha256::digest(statement(KIND_FINGERPRINT, org_id, operator_id, identity)?);
    let mut out = String::with_capacity(FINGERPRINT_BYTES * 8 / 5 + 5);
    let (mut acc, mut bits, mut shown) = (0u32, 0u32, 0usize);
    for byte in &digest[..FINGERPRINT_BYTES] {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if shown > 0 && shown % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(
                FINGERPRINT_ALPHABET[((acc >> bits) & 31) as usize],
            ));
            shown += 1;
        }
        acc &= (1 << bits) - 1;
    }
    Ok(out)
}

/// A code as a person types it, folded to the alphabet: no `-` or white space, upper case, `O` as
/// `0`, `I` and `L` as `1`.
pub(super) fn normalise_fingerprint(entered: &str) -> String {
    entered
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}
