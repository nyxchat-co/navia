//! The operator's own key, and the handle that names another seat's key.

use crate::error::{Error, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::keys::{check_inviter_tag, Vault};
use super::primitives::{
    hkdf32, open_with, random_key, seal_with, split_epoch, Key, GRANT_LEN, IDENTITY_LEN,
    INFO_OPERATOR_SIGN, INFO_OWN_VAULT, KEY_LEN, LABEL_WRAP_VAULT, MAX_WRAP_AAD_LEN, OWN_VAULT_LEN,
    ROTATION_WRAP_LEN, SIGNATURE_LEN, VAULT_WRAP_LEN, WRAP_LEN,
};
use super::statement::{
    build_epoch_statement, build_rotation_statement, build_statement, build_vault_wrap_statement,
    check_id, check_signature, fingerprint_of, invite_signing_key, normalise_fingerprint,
    parse_identity, statement, verifying_half, KIND_CLAIM, KIND_ENDORSE, KIND_GRANT,
    KIND_KEY_GIVER, KIND_OWN_VAULT,
};

/// An operator's long-term key pair: an X25519 key that an OVK is wrapped to, and the Ed25519 key
/// that signs for it. Only the X25519 secret is stored; the signing seed is
/// `HKDF-SHA256(secret, info = "nyx-org-web/op-sign/v1")`, so a key sealed and opened again has the
/// same identity and the same signatures. Both secrets wipe themselves on drop.
///
/// Not `Debug`, `Clone` or serialisable, and no method returns key bytes.
pub struct OperatorKey {
    pub(super) secret: StaticSecret,
    public: [u8; KEY_LEN],
    pub(super) signing: SigningKey,
}

impl OperatorKey {
    /// A new key pair from the browser's CSPRNG.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if the platform has no entropy source.
    pub fn generate() -> Result<Self> {
        Self::from_secret_bytes(random_key()?)
    }

    pub(super) fn from_secret_bytes(bytes: Key) -> Result<Self> {
        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from(&secret).to_bytes();
        // `to_bytes` of x25519-dalek 2 returns the stored bytes unclamped, the same ones that
        // were sealed, so the seed (and the identity) is the same after a seal and an open.
        let scalar = Zeroizing::new(secret.to_bytes());
        let seed = hkdf32(&scalar[..], &[INFO_OPERATOR_SIGN])?;
        let signing = SigningKey::from_bytes(&seed);
        Ok(Self {
            secret,
            public,
            signing,
        })
    }

    /// This key's identity: `X25519 public key (32) || Ed25519 verifying key (32)`. It is public.
    #[must_use]
    pub fn identity(&self) -> [u8; IDENTITY_LEN] {
        let mut identity = [0u8; IDENTITY_LEN];
        identity[..KEY_LEN].copy_from_slice(&self.public);
        identity[KEY_LEN..].copy_from_slice(self.signing.verifying_key().as_bytes());
        identity
    }

    /// The code of this key's own identity under `org_id` and `operator_id`, for the operator to
    /// read out to another. There is no call that computes it for another key: the other seat's
    /// code has to come from a person.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an empty id or one over 128 bytes.
    pub fn fingerprint(&self, org_id: &str, operator_id: &str) -> Result<String> {
        fingerprint_of(org_id, operator_id, &self.identity())
    }

    /// A handle for this key itself, the root of trust of the acting browser.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an empty id or one over 128 bytes.
    pub fn verified(&self, org_id: &str, operator_id: &str) -> Result<VerifiedOperatorKey> {
        VerifiedOperatorKey::new(org_id, operator_id, &self.identity())
    }

    /// Grants an invite: `invite verifying key (32) || signature (64)`, this key's signature over
    /// the statement `(grant, org_id, invitee_id, invite verifying key)`. The invite key is derived
    /// here from `invite_secret`, so this key never signs a key a caller chose.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if `invite_secret` is not 32 bytes or an id is empty or over 128
    /// bytes.
    pub fn grant_invite(
        &self,
        org_id: &str,
        invitee_id: &str,
        invite_secret: &[u8],
    ) -> Result<[u8; GRANT_LEN]> {
        let invite = invite_signing_key(invite_secret)?;
        let invite_vk = invite.verifying_key().to_bytes();
        let message = statement(KIND_GRANT, org_id, invitee_id, &invite_vk)?;
        let mut grant = [0u8; GRANT_LEN];
        grant[..KEY_LEN].copy_from_slice(&invite_vk);
        grant[KEY_LEN..].copy_from_slice(&self.signing.sign(&message).to_bytes());
        Ok(grant)
    }

    /// The invitee's claim: the invite key's signature over the statement
    /// `(claim, org_id, operator_id, this key's identity)`. It binds this identity to the seat the
    /// grant named.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if `invite_secret` is not 32 bytes or an id is empty or over 128
    /// bytes.
    pub fn claim_invite(
        &self,
        org_id: &str,
        operator_id: &str,
        invite_secret: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN]> {
        let invite = invite_signing_key(invite_secret)?;
        let message = statement(KIND_CLAIM, org_id, operator_id, &self.identity())?;
        Ok(invite.sign(&message).to_bytes())
    }

    /// A handle for a seat this key invited: `grant` verifies under this key's verifying key and
    /// `claim` under the invite key the grant carries, both over `invitee_id` in `org_id`, the
    /// claim over `identity`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an `identity` that is not 64 bytes of a usable key, a `grant`
    /// that is not 96 bytes, a `claim` that is not 64, or a bad id; [`Error::OperatorUnverified`]
    /// if either signature fails.
    pub fn verify_invited(
        &self,
        org_id: &str,
        invitee_id: &str,
        identity: &[u8],
        grant: &[u8],
        claim: &[u8],
    ) -> Result<VerifiedOperatorKey> {
        let candidate = VerifiedOperatorKey::new(org_id, invitee_id, identity)?;
        let grant: [u8; GRANT_LEN] = grant
            .try_into()
            .map_err(|_| Error::invalid(format!("grant must be {GRANT_LEN} bytes")))?;
        let claim: [u8; SIGNATURE_LEN] = claim
            .try_into()
            .map_err(|_| Error::invalid(format!("claim must be {SIGNATURE_LEN} bytes")))?;
        let (invite_vk, grant_signature) = grant.split_at(KEY_LEN);
        let grant_signature: [u8; SIGNATURE_LEN] = grant_signature
            .try_into()
            .map_err(|_| Error::OperatorUnverified)?;
        let granted = statement(KIND_GRANT, org_id, invitee_id, invite_vk)?;
        check_signature(&self.signing.verifying_key(), &granted, &grant_signature)?;
        let invite_vk: [u8; KEY_LEN] = invite_vk
            .try_into()
            .map_err(|_| Error::OperatorUnverified)?;
        let invite_vk =
            VerifyingKey::from_bytes(&invite_vk).map_err(|_| Error::OperatorUnverified)?;
        let claimed = statement(KIND_CLAIM, org_id, invitee_id, &candidate.identity)?;
        check_signature(&invite_vk, &claimed, &claim)?;
        Ok(candidate)
    }

    /// This key's endorsement of a key it verified: its signature over the statement
    /// `(endorse, org_id, operator_id, identity)` of `key`. Kept by the gateway, it lets this key
    /// verify that seat again ([`OperatorKey::verify_endorsed`]) without the invite or the code.
    #[must_use]
    pub fn endorse(&self, key: &VerifiedOperatorKey) -> [u8; SIGNATURE_LEN] {
        let message = build_statement(KIND_ENDORSE, &key.org_id, &key.operator_id, &key.identity);
        self.signing.sign(&message).to_bytes()
    }

    /// A handle for a key this key endorsed. Only this key's own signature counts: another
    /// operator's endorsement does not verify here.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an `identity` that is not 64 bytes of a usable key, an
    /// `endorsement` that is not 64 bytes, or a bad id; [`Error::OperatorUnverified`] if the
    /// signature fails.
    pub fn verify_endorsed(
        &self,
        org_id: &str,
        operator_id: &str,
        identity: &[u8],
        endorsement: &[u8],
    ) -> Result<VerifiedOperatorKey> {
        let candidate = VerifiedOperatorKey::new(org_id, operator_id, identity)?;
        let endorsement: [u8; SIGNATURE_LEN] = endorsement
            .try_into()
            .map_err(|_| Error::invalid(format!("endorsement must be {SIGNATURE_LEN} bytes")))?;
        let message = build_statement(KIND_ENDORSE, org_id, operator_id, &candidate.identity);
        check_signature(&self.signing.verifying_key(), &message, &endorsement)?;
        Ok(candidate)
    }

    /// This key's trust in a seat as a giver of vault keys: its signature over the statement
    /// `(key giver, org_id, operator_id, identity)` of `key`. Identity vouching
    /// ([`OperatorKey::endorse`]) does not give it: it is a separate act that the caller makes
    /// only when a person has decided to take vault keys from this seat. Kept by the gateway, it
    /// lets this key name the seat to [`OperatorKey::open_wrap`] again
    /// ([`OperatorKey::verify_key_giver`]).
    #[must_use]
    pub fn trust_key_giver(&self, key: &VerifiedOperatorKey) -> [u8; SIGNATURE_LEN] {
        let message = build_statement(KIND_KEY_GIVER, &key.org_id, &key.operator_id, &key.identity);
        self.signing.sign(&message).to_bytes()
    }

    /// The key giver this key trusted. Only this key's own [`OperatorKey::trust_key_giver`]
    /// counts: another operator's, and this key's own endorsement of the same seat, do not verify
    /// here.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an `identity` that is not 64 bytes of a usable key, a
    /// `signature` that is not 64 bytes, or a bad id; [`Error::OperatorUnverified`] if the
    /// signature fails.
    pub fn verify_key_giver(
        &self,
        org_id: &str,
        operator_id: &str,
        identity: &[u8],
        signature: &[u8],
    ) -> Result<KeyGiver> {
        let candidate = VerifiedOperatorKey::new(org_id, operator_id, identity)?;
        let signature: [u8; SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| Error::invalid(format!("signature must be {SIGNATURE_LEN} bytes")))?;
        let message = build_statement(KIND_KEY_GIVER, org_id, operator_id, &candidate.identity);
        check_signature(&self.signing.verifying_key(), &message, &signature)?;
        Ok(KeyGiver(candidate))
    }

    /// The key this seat's own copy of the OVK is sealed under:
    /// `HKDF-SHA256(X25519 secret, info = "nyx-org-web/own-ovk/v1")`, derived per call and wiped
    /// when it drops.
    pub(super) fn own_vault_key(&self) -> Result<Key> {
        let scalar = Zeroizing::new(self.secret.to_bytes());
        hkdf32(&scalar[..], &[INFO_OWN_VAULT])
    }

    /// Seals `vault` to this seat itself for the vault epoch `epoch`: AES-256-GCM under a key only
    /// this key's secret derives, with the statement of kind `0x07` over `org_id`, `operator_id`,
    /// this key's identity and `epoch` as associated data. The OVK a seat opens at unlock is
    /// thereby one that the same key sealed for that epoch, not one a gateway made up or
    /// relabelled. `epoch` is the OVK epoch of `vault`; the handle does not carry it, so the
    /// caller names it.
    ///
    /// Output: `u32be(epoch) (4) || nonce (12) || ciphertext (32) || tag (16)`, [`OWN_VAULT_LEN`]
    /// bytes. The prefix is the clear copy of the epoch that [`OperatorKey::open_vault`] needs to
    /// rebuild the associated data; a changed prefix does not open.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an empty id or one over 128 bytes, an `epoch` of 0, or if the
    /// platform has no entropy source.
    pub fn seal_vault(
        &self,
        vault: &Vault,
        org_id: &str,
        operator_id: &str,
        epoch: u32,
    ) -> Result<Vec<u8>> {
        check_id("organisation id", org_id)?;
        check_id("operator id", operator_id)?;
        if epoch == 0 {
            return Err(Error::invalid("epoch must be at least 1"));
        }
        let aad =
            build_epoch_statement(KIND_OWN_VAULT, org_id, operator_id, &self.identity(), epoch);
        let sealed = seal_with(&self.own_vault_key()?, &aad, &vault.0[..])?;
        let mut out = Vec::with_capacity(OWN_VAULT_LEN);
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Opens a blob [`OperatorKey::seal_vault`] made with this key for this organisation, seat and
    /// vault epoch `epoch`. This is the only way a seat takes an OVK from the gateway's store, and
    /// it opens nothing that another writer made.
    ///
    /// The blob is authenticated first, under the epoch its own prefix names, and the prefix is
    /// compared with `epoch` only after that: an older seal of this seat is genuine, but it does
    /// not pass for the seal of a later epoch.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an empty id or one over 128 bytes;
    /// [`Error::VaultEpoch`] for a blob that opens but was sealed for another epoch than `epoch`;
    /// [`Error::VaultUnauthenticated`] for everything else that does not open, whatever the
    /// reason: an `epoch` of 0, another key, another organisation or seat, a tampered (the prefix
    /// included) or truncated blob, a wrap from [`Vault::wrap_to`], another role's blob of the same
    /// length. It is never [`Error::Decrypt`].
    pub fn open_vault(
        &self,
        org_id: &str,
        operator_id: &str,
        epoch: u32,
        sealed: &[u8],
    ) -> Result<Vault> {
        check_id("organisation id", org_id)?;
        check_id("operator id", operator_id)?;
        let (sealed_epoch, rest) = match split_epoch(sealed) {
            Some(parts) if epoch != 0 => parts,
            _ => return Err(Error::VaultUnauthenticated),
        };
        let aad = build_epoch_statement(
            KIND_OWN_VAULT,
            org_id,
            operator_id,
            &self.identity(),
            sealed_epoch,
        );
        let bytes = open_with(&self.own_vault_key()?, &aad, rest)
            .map_err(|_| Error::VaultUnauthenticated)?;
        if sealed_epoch != epoch {
            return Err(Error::VaultEpoch);
        }
        let ovk: [u8; KEY_LEN] = bytes[..]
            .try_into()
            .map_err(|_| Error::VaultUnauthenticated)?;
        Ok(Vault(Zeroizing::new(ovk)))
    }

    /// Wraps `new_vault` to `recipient` for a rotation and signs the wrap: the construction of
    /// [`Vault::wrap_to`] with the statement of kind `0x08` over the recipient's organisation, seat
    /// and identity, this key's identity, `epoch` and the rotation link of `current_vault`, the OVK
    /// this rotation replaces, as associated data, followed by this key's Ed25519 signature over
    /// that statement and the wrap. A wrap made for one recipient, rotator, epoch or outgoing OVK
    /// opens for no other: a seat that does not hold `current_vault` cannot make one that the
    /// remaining seats open.
    ///
    /// Output: `wrapped OVK (92) || signature (64)`, [`ROTATION_WRAP_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an `epoch` of 0, a recipient whose X25519 key is a low-order
    /// point, or if the platform has no entropy source.
    pub fn wrap_rotation(
        &self,
        current_vault: &Vault,
        new_vault: &Vault,
        recipient: &VerifiedOperatorKey,
        epoch: u32,
    ) -> Result<Vec<u8>> {
        if epoch == 0 {
            return Err(Error::invalid("epoch must be at least 1"));
        }
        let link = current_vault.rotation_link()?;
        let aad = build_rotation_statement(
            &recipient.org_id,
            &recipient.operator_id,
            &recipient.identity,
            &self.identity(),
            epoch,
            &link,
        );
        self.wrap_signed(new_vault, recipient, &aad)
    }

    /// Opens the OVK that `rotator` wrapped to this seat in a rotation to `epoch`
    /// ([`OperatorKey::wrap_rotation`]). `current_vault` is the OVK this seat holds now, the one
    /// the rotation replaces. `rotator` is a handle the acting browser holds for the seat that is
    /// expected to have rotated, in `org_id`: the wrap opens only if that key's signature over the
    /// statement and the wrap checks and the statement names this key, `org_id`, `operator_id`,
    /// that rotator, `epoch` and the rotation link of `current_vault`. A rotator that only holds
    /// an older OVK, such as a seat that a rotation removed, does not open. Nothing falls back to
    /// another way of opening.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an empty id or one over 128 bytes, checked before the blob;
    /// [`Error::VaultUnauthenticated`] for everything else, whatever the reason: another rotator,
    /// epoch, outgoing OVK, recipient key, seat or organisation, a rotator handle of another
    /// organisation, a tampered or truncated wrap or signature, a wrap that [`Vault::wrap_to`]
    /// made without a signature, another role's blob of the same length. The error does not say
    /// which.
    pub fn open_rotation(
        &self,
        current_vault: &Vault,
        org_id: &str,
        operator_id: &str,
        rotator: &VerifiedOperatorKey,
        epoch: u32,
        wrapped: &[u8],
    ) -> Result<Vault> {
        check_id("organisation id", org_id)?;
        check_id("operator id", operator_id)?;
        if epoch == 0 || rotator.org_id != org_id || wrapped.len() != ROTATION_WRAP_LEN {
            return Err(Error::VaultUnauthenticated);
        }
        let link = current_vault
            .rotation_link()
            .map_err(|_| Error::VaultUnauthenticated)?;
        let aad = build_rotation_statement(
            org_id,
            operator_id,
            &self.identity(),
            &rotator.identity,
            epoch,
            &link,
        );
        self.open_signed(&aad, rotator, wrapped)
    }

    /// Wraps `vault` to `recipient` under the statement `aad` and signs `aad || wrap`: the common
    /// body of a rotation wrap and a vault wrap.
    fn wrap_signed(
        &self,
        vault: &Vault,
        recipient: &VerifiedOperatorKey,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let mut out = vault.wrap_to(recipient, aad)?;
        let mut message = Vec::with_capacity(aad.len() + out.len());
        message.extend_from_slice(aad);
        message.extend_from_slice(&out);
        out.extend_from_slice(&self.signing.sign(&message).to_bytes());
        Ok(out)
    }

    /// Opens a wrap [`OperatorKey::wrap_signed`] made, if `signer`'s signature over `aad || wrap`
    /// checks, and only then.
    ///
    /// # Errors
    ///
    /// [`Error::VaultUnauthenticated`] for everything that does not open, whatever the reason.
    fn open_signed(
        &self,
        aad: &[u8],
        signer: &VerifiedOperatorKey,
        wrapped: &[u8],
    ) -> Result<Vault> {
        if wrapped.len() != WRAP_LEN + SIGNATURE_LEN {
            return Err(Error::VaultUnauthenticated);
        }
        let (wrap, signature) = wrapped.split_at(WRAP_LEN);
        let signature: [u8; SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| Error::VaultUnauthenticated)?;
        let verifying = verifying_half(&signer.identity).ok_or(Error::VaultUnauthenticated)?;
        let mut message = Vec::with_capacity(aad.len() + wrap.len());
        message.extend_from_slice(aad);
        message.extend_from_slice(wrap);
        check_signature(&verifying, &message, &signature)
            .map_err(|_| Error::VaultUnauthenticated)?;
        self.open_wrapped(aad, wrap)
            .map_err(|_| Error::VaultUnauthenticated)
    }

    /// Wraps `vault` to `recipient` and signs the wrap: the construction of
    /// [`OperatorKey::wrap_rotation`] without the rotation link. The associated data is the
    /// statement of kind `0x09` over the recipient's organisation, the recipient's identity, this
    /// key's identity and `aad`, which the caller makes bind what the wrap is for: its purpose
    /// (`lead-grant` or `thread`), the recipient's seat, the thread, the key id and the epoch. A
    /// wrap made for one recipient, sender or `aad` opens for no other, and a seat that no
    /// handle vouches for cannot make one that [`OperatorKey::open_wrap`] accepts.
    ///
    /// Output: `wrapped vault key (92) || signature (64)`, [`VAULT_WRAP_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an `aad` over [`MAX_WRAP_AAD_LEN`] bytes, a recipient whose
    /// X25519 key is a low-order point, or if the platform has no entropy source.
    pub fn wrap_vault(
        &self,
        vault: &Vault,
        recipient: &VerifiedOperatorKey,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        if aad.len() > MAX_WRAP_AAD_LEN {
            return Err(Error::invalid(format!(
                "aad must be at most {MAX_WRAP_AAD_LEN} bytes"
            )));
        }
        let statement = build_vault_wrap_statement(
            &recipient.org_id,
            &recipient.identity,
            &self.identity(),
            aad,
        );
        self.wrap_signed(vault, recipient, &statement)
    }

    /// Opens the vault key that `sender` wrapped to this key ([`OperatorKey::wrap_vault`]) under
    /// `aad`. `sender` is the seat this key trusted as a key giver, which the acting browser
    /// holds only after [`OperatorKey::verify_key_giver`]: identity vouching is not enough. The wrap opens only if that key's signature checks and the statement names this
    /// key, that sender, the sender's organisation and `aad`. Nothing falls back to another way of
    /// opening.
    ///
    /// # Errors
    ///
    /// [`Error::VaultUnauthenticated`] for everything that does not open, whatever the reason:
    /// another sender, recipient, organisation or `aad`, an `aad` over [`MAX_WRAP_AAD_LEN`] bytes,
    /// a tampered or truncated wrap or signature, a wrap that [`Vault::wrap_to`] or
    /// [`OperatorKey::wrap_rotation`] made. The error does not say which.
    pub fn open_wrap(&self, sender: &KeyGiver, aad: &[u8], wrapped: &[u8]) -> Result<Vault> {
        if aad.len() > MAX_WRAP_AAD_LEN || wrapped.len() != VAULT_WRAP_LEN {
            return Err(Error::VaultUnauthenticated);
        }
        let sender = &sender.0;
        let statement =
            build_vault_wrap_statement(&sender.org_id, &self.identity(), &sender.identity, aad);
        self.open_signed(&statement, sender, wrapped)
    }

    /// Opens an OVK that [`Vault::wrap_to`] wrapped to this key under `aad`. It checks nothing
    /// about who wrapped it, so it is private: [`OperatorKey::open_rotation`] and
    /// [`OperatorKey::open_wrap`] call it after the sender's signature has checked.
    ///
    /// # Errors
    ///
    /// [`Error::Decrypt`] for anything that does not open: another key, another `aad`, a tampered
    /// or truncated blob, a low-order ephemeral point.
    pub(super) fn open_wrapped(&self, aad: &[u8], wrapped: &[u8]) -> Result<Vault> {
        if wrapped.len() != WRAP_LEN {
            return Err(Error::Decrypt);
        }
        let (epk_bytes, sealed) = wrapped.split_at(KEY_LEN);
        let epk: [u8; KEY_LEN] = epk_bytes.try_into().map_err(|_| Error::Decrypt)?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(epk));
        if !shared.was_contributory() {
            return Err(Error::Decrypt);
        }
        let key = hkdf32(shared.as_bytes(), &[LABEL_WRAP_VAULT, &epk, &self.public])?;
        let bytes = open_with(&key, aad, sealed)?;
        let ovk: [u8; KEY_LEN] = bytes[..].try_into().map_err(|_| Error::Decrypt)?;
        Ok(Vault(Zeroizing::new(ovk)))
    }
}

/// A seat that this key signed as a giver of vault keys ([`OperatorKey::trust_key_giver`]): the
/// only sender [`OperatorKey::open_wrap`] names. The field is private and there is no `Clone`,
/// `Default`, `From`, `Debug` or serde impl, so one exists only through
/// [`OperatorKey::verify_key_giver`]. A [`VerifiedOperatorKey`] does not convert into one:
/// identity vouching says whose key it is, not that its vault keys are taken. Nothing here is
/// secret.
pub struct KeyGiver(VerifiedOperatorKey);

impl KeyGiver {
    /// The operator id this key giver was verified for.
    #[must_use]
    pub fn operator_id(&self) -> &str {
        &self.0.operator_id
    }

    /// The verified identity, `X25519 public key (32) || Ed25519 verifying key (32)`.
    #[must_use]
    pub fn identity(&self) -> [u8; IDENTITY_LEN] {
        self.0.identity
    }
}

/// An operator key that the acting browser has reason to take as the key of one seat: the only
/// thing [`Vault::wrap_to`] accepts. The fields are private and there is no `Clone`, `Default`,
/// `From` or serde impl, so a handle exists only through [`OperatorKey::verified`],
/// [`OperatorKey::verify_invited`], [`OperatorKey::verify_endorsed`],
/// [`VerifiedOperatorKey::from_fingerprint`] and [`VerifiedOperatorKey::from_invite_tag`]. Nothing here
/// is secret.
pub struct VerifiedOperatorKey {
    org_id: String,
    operator_id: String,
    pub(super) identity: [u8; IDENTITY_LEN],
}

impl VerifiedOperatorKey {
    /// The one place a handle is built, after a constructor's own check passed. It re-checks the
    /// ids and the shape of the identity.
    pub(super) fn new(org_id: &str, operator_id: &str, identity: &[u8]) -> Result<Self> {
        check_id("organisation id", org_id)?;
        check_id("operator id", operator_id)?;
        Ok(Self {
            org_id: org_id.to_owned(),
            operator_id: operator_id.to_owned(),
            identity: parse_identity(identity)?,
        })
    }

    /// A handle for `identity` if `entered`, a code a person typed in, is its code under `org_id`
    /// and `operator_id`. `entered` may be in either case, with or without the hyphens or spaces,
    /// and with `O` for `0` and `I` or `L` for `1`. The code must have come from the other
    /// operator over a channel the gateway is not on; nothing here shows the code of a key it did
    /// not make.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for an `identity` that is not 64 bytes of a usable key or a bad
    /// id; [`Error::OperatorUnverified`] if the code does not match.
    pub fn from_fingerprint(
        org_id: &str,
        operator_id: &str,
        identity: &[u8],
        entered: &str,
    ) -> Result<Self> {
        let candidate = Self::new(org_id, operator_id, identity)?;
        let expected = fingerprint_of(org_id, operator_id, &candidate.identity)?.replace('-', "");
        let entered = normalise_fingerprint(entered);
        if bool::from(expected.as_bytes().ct_eq(entered.as_bytes())) {
            Ok(candidate)
        } else {
            Err(Error::OperatorUnverified)
        }
    }

    /// The inviter's handle from an invite link: `tag` is the inviter tag the invite stores
    /// ([`invite_inviter_tag`](super::invite_inviter_tag)), and it checks, in constant time, only
    /// under the secret from the link and these very fields. The link carries the secret and the
    /// gateway never sees it, so the gateway cannot name another inviter, identity or seat for the
    /// invite. The handle is only as good as the link it came in.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if `invite_secret` is not 32 bytes, `inviter_identity` is not 64
    /// bytes of a usable key or an id is bad; [`Error::OperatorUnverified`] if `tag` is not the
    /// tag of these fields, whatever its length.
    pub fn from_invite_tag(
        invite_secret: &[u8],
        org_id: &str,
        invitee_id: &str,
        inviter_id: &str,
        inviter_identity: &[u8],
        tag: &[u8],
    ) -> Result<Self> {
        let inviter = Self::new(org_id, inviter_id, inviter_identity)?;
        check_inviter_tag(
            invite_secret,
            org_id,
            invitee_id,
            inviter_id,
            inviter_identity,
            tag,
        )?;
        Ok(inviter)
    }

    /// The organisation id this key was verified in.
    #[must_use]
    pub fn org_id(&self) -> &str {
        &self.org_id
    }

    /// The operator id this key was verified for.
    #[must_use]
    pub fn operator_id(&self) -> &str {
        &self.operator_id
    }

    /// The verified identity, `X25519 public key (32) || Ed25519 verifying key (32)`.
    #[must_use]
    pub fn identity(&self) -> [u8; IDENTITY_LEN] {
        self.identity
    }
}
