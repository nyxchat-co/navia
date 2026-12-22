//! The signed device list of one root DID.
//!
//! A person's devices are listed per contact and per group. The root is the DID the peer already
//! pinned (the pairwise DID of a direct chat, the member's DID in a group), and its own Ed25519
//! key (`#key-1`) signs the list, so a contact can check a list without trusting the mediator or
//! any device. The list names the linked devices only; the root is always a device.
//!
//! ```text
//! blob = "NYXD" || 0x01 || u32 version || u16 len || root DID
//!        || u8 n || n x (u16 len || device DID || ik[32]) || sig[64]
//! sig  = Ed25519(root #key-1, "nyx-devices/v1" || 0x00 || every byte before sig)
//! tag  = SHA-256(blob)[..8]
//! ```
//!
//! Integers are big-endian. `n` is 0 to 4. Everything here is pure: keys come in as bytes and
//! nothing is stored. Whether the root is one the caller has pinned, whether the version is higher
//! than the stored one and whether a device DID is unused or retired are the caller's checks.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use navia_didcomm::did::{DIDDoc, VerificationMaterial, VerificationMethodType};
use navia_didcomm::secrets::{Secret, SecretMaterial};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::constants::MAX_DID_LEN;

/// The first four bytes of a blob.
pub const MAGIC: &[u8; 4] = b"NYXD";

/// The format byte after the magic.
pub const FORMAT: u8 = 1;

/// The label signed in front of the blob, followed by a zero byte.
pub const SIGN_LABEL: &[u8] = b"nyx-devices/v1";

/// The most linked devices a list names: five devices with the root.
pub const MAX_LINKED_DEVICES: usize = 4;

/// The length of a device's ratchet identity key.
pub const IK_LEN: usize = 32;

/// The length of the signature at the end of a blob.
pub const SIGNATURE_LEN: usize = 64;

/// The length of a list tag.
pub const TAG_LEN: usize = 8;

/// The multicodec prefix of an Ed25519 public key in a Multikey (`0xed 0x01`).
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// Why a device list could not be made, parsed or checked. No variant carries a DID or a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceListError {
    /// The blob is truncated, has bytes left over, or does not start with the magic and format.
    #[error("the device list is malformed")]
    Malformed,
    /// The list names more than four linked devices.
    #[error("the device list names more than four linked devices")]
    TooManyDevices,
    /// A DID is empty, over the size limit, has a fragment or is not well formed.
    #[error("a DID in the device list is not well formed")]
    BadDid,
    /// A device DID is the root or appears twice.
    #[error("a device DID repeats or is the root")]
    DuplicateDevice,
    /// The signature does not verify under the root's key.
    #[error("the device list is not signed by its root")]
    BadSignature,
    /// The root's DID document has no Ed25519 authentication key of 32 bytes.
    #[error("the root has no usable Ed25519 key")]
    BadRootKey,
    /// The stored secret is not an Ed25519 private key of 32 bytes.
    #[error("the signing secret is not an Ed25519 key")]
    BadSecret,
    /// The next version would not fit a `u32`.
    #[error("the device list version cannot rise any further")]
    VersionOverflow,
}

/// One linked device: its DID for this root's contact and its ratchet identity key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The device's DID.
    pub did: String,
    /// The device's ratchet identity key.
    pub ik: [u8; IK_LEN],
}

/// A list as it is signed: the version, the root and the linked devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceList {
    /// Rises with every list the root signs for one contact.
    pub version: u32,
    /// The DID that signs the list.
    pub root_did: String,
    /// The linked devices, at most four.
    pub devices: Vec<Device>,
}

/// The first version of a root: `random` mapped exactly into 1 to 2^24, so two contacts cannot
/// correlate the numbers of one account.
pub fn initial_version(random: u32) -> u32 {
    (random & 0x00FF_FFFF) + 1
}

/// The version of the next list of a root: the highest of the main device's own version and every
/// version a linked device knows, plus a step of `random` mapped exactly into 1 to 2^16.
///
/// # Errors
///
/// `VersionOverflow` if the result does not fit a `u32`.
pub fn next_version(own: u32, known: &[u32], random: u32) -> Result<u32, DeviceListError> {
    let highest = known.iter().copied().fold(own, u32::max);
    highest
        .checked_add((random & 0xFFFF) + 1)
        .ok_or(DeviceListError::VersionOverflow)
}

/// A DID that fits a u16 length, is a well-formed DID and has no fragment.
fn check_did(did: &str) -> Result<(), DeviceListError> {
    let fits = !did.is_empty() && did.len() <= MAX_DID_LEN && !did.contains('#');
    if fits && crate::core::validation::validate_did(did).is_ok() {
        Ok(())
    } else {
        Err(DeviceListError::BadDid)
    }
}

/// The checks that hold for any list, signed or not.
fn check_list(list: &DeviceList) -> Result<(), DeviceListError> {
    if list.devices.len() > MAX_LINKED_DEVICES {
        return Err(DeviceListError::TooManyDevices);
    }
    check_did(&list.root_did)?;
    for (index, device) in list.devices.iter().enumerate() {
        check_did(&device.did)?;
        let repeats = device.did == list.root_did
            || list.devices[..index]
                .iter()
                .any(|seen| seen.did == device.did);
        if repeats {
            return Err(DeviceListError::DuplicateDevice);
        }
    }
    Ok(())
}

/// The bytes that precede the signature.
fn encode_unsigned(list: &DeviceList) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(FORMAT);
    out.extend_from_slice(&list.version.to_be_bytes());
    push_did(&mut out, &list.root_did);
    out.push(list.devices.len() as u8);
    for device in &list.devices {
        push_did(&mut out, &device.did);
        out.extend_from_slice(&device.ik);
    }
    out
}

fn push_did(out: &mut Vec<u8>, did: &str) {
    out.extend_from_slice(&(did.len() as u16).to_be_bytes());
    out.extend_from_slice(did.as_bytes());
}

fn signed_message(unsigned: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGN_LABEL.len() + 1 + unsigned.len());
    message.extend_from_slice(SIGN_LABEL);
    message.push(0);
    message.extend_from_slice(unsigned);
    message
}

/// Signs `list` with the 32-byte Ed25519 private key of its root and returns the blob.
///
/// # Errors
///
/// [`DeviceListError::TooManyDevices`], [`DeviceListError::BadDid`] or
/// [`DeviceListError::DuplicateDevice`] when the list could not be applied by a receiver.
pub fn sign(list: &DeviceList, root_secret: &[u8; 32]) -> Result<Vec<u8>, DeviceListError> {
    check_list(list)?;
    let mut blob = encode_unsigned(list);
    let signature = SigningKey::from_bytes(root_secret).sign(&signed_message(&blob));
    blob.extend_from_slice(&signature.to_bytes());
    Ok(blob)
}

/// The list in `blob` and the bytes its signature covers, with the signature itself.
fn parse(blob: &[u8]) -> Result<(DeviceList, &[u8], [u8; SIGNATURE_LEN]), DeviceListError> {
    let unsigned_len = blob
        .len()
        .checked_sub(SIGNATURE_LEN)
        .ok_or(DeviceListError::Malformed)?;
    let (unsigned, signature) = blob.split_at(unsigned_len);
    let mut reader = Reader(unsigned);

    if reader.take(MAGIC.len())? != MAGIC || reader.take(1)? != [FORMAT] {
        return Err(DeviceListError::Malformed);
    }
    let version = u32::from_be_bytes(reader.array()?);
    let root_did = reader.did()?;
    let count = usize::from(reader.take(1)?[0]);
    if count > MAX_LINKED_DEVICES {
        return Err(DeviceListError::TooManyDevices);
    }
    let mut devices = Vec::with_capacity(count);
    for _ in 0..count {
        let did = reader.did()?;
        let ik = reader.array()?;
        devices.push(Device { did, ik });
    }
    if !reader.0.is_empty() {
        return Err(DeviceListError::Malformed);
    }

    let list = DeviceList {
        version,
        root_did,
        devices,
    };
    check_list(&list)?;
    let signature = signature
        .try_into()
        .map_err(|_| DeviceListError::Malformed)?;
    Ok((list, unsigned, signature))
}

/// A cursor over the bytes of a blob that refuses to read past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], DeviceListError> {
        if self.0.len() < len {
            return Err(DeviceListError::Malformed);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DeviceListError> {
        self.take(N)?
            .try_into()
            .map_err(|_| DeviceListError::Malformed)
    }

    fn did(&mut self) -> Result<String, DeviceListError> {
        let len = usize::from(u16::from_be_bytes(self.array()?));
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| DeviceListError::BadDid)
    }
}

/// The root DID named in `blob`, without checking the signature.
///
/// A caller needs it to find the key that [`verify`] wants. Do not act on anything else in the
/// blob before [`verify`] has passed.
///
/// # Errors
///
/// As for [`verify`], except the signature.
pub fn root_of(blob: &[u8]) -> Result<String, DeviceListError> {
    parse(blob).map(|(list, _, _)| list.root_did)
}

/// The list in `blob`, when `root_public` verifies its signature.
///
/// # Errors
///
/// [`DeviceListError::Malformed`] for a truncated blob, trailing bytes or a wrong magic;
/// [`DeviceListError::TooManyDevices`], [`DeviceListError::BadDid`] and
/// [`DeviceListError::DuplicateDevice`] for a list a receiver could not apply;
/// [`DeviceListError::BadRootKey`] when `root_public` is not a point; and
/// [`DeviceListError::BadSignature`] when any byte of the blob changed or another key signed it.
pub fn verify(blob: &[u8], root_public: &[u8; 32]) -> Result<DeviceList, DeviceListError> {
    let (list, unsigned, signature) = parse(blob)?;
    let key = VerifyingKey::from_bytes(root_public).map_err(|_| DeviceListError::BadRootKey)?;
    key.verify_strict(
        &signed_message(unsigned),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| DeviceListError::BadSignature)?;
    Ok(list)
}

/// The tag of a blob: the first eight bytes of its SHA-256. Senders put it in `dl`.
#[must_use]
pub fn tag(blob: &[u8]) -> [u8; TAG_LEN] {
    let digest = Sha256::digest(blob);
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&digest[..TAG_LEN]);
    out
}

/// The tag of a blob, base64url without padding: the value of `dl`.
#[must_use]
pub fn tag_b64url(blob: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(tag(blob))
}

/// The 32-byte Ed25519 private key of `secret`, a JWK of `kty` `OKP` and `crv` `Ed25519`.
///
/// # Errors
///
/// [`DeviceListError::BadSecret`] for any other key type, a missing or non-base64url `d`, or a `d`
/// that is not 32 bytes.
pub fn ed25519_secret(secret: &Secret) -> Result<Zeroizing<[u8; 32]>, DeviceListError> {
    let SecretMaterial::JWK { private_key_jwk } = &secret.secret_material else {
        return Err(DeviceListError::BadSecret);
    };
    let is_ed25519 = private_key_jwk["kty"] == "OKP" && private_key_jwk["crv"] == "Ed25519";
    let d = private_key_jwk["d"].as_str().filter(|_| is_ed25519);
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(d.ok_or(DeviceListError::BadSecret)?)
            .map_err(|_| DeviceListError::BadSecret)?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    if decoded.len() != key.len() {
        return Err(DeviceListError::BadSecret);
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// The Ed25519 public key of the first authentication entry of `doc`.
///
/// # Errors
///
/// [`DeviceListError::BadRootKey`] when the document has no authentication entry, the entry names
/// no verification method, or the key is not an Ed25519 public key of 32 bytes.
pub fn first_authentication_key(doc: &DIDDoc) -> Result<[u8; 32], DeviceListError> {
    let kid = doc
        .authentication
        .first()
        .ok_or(DeviceListError::BadRootKey)?;
    let method = doc
        .verification_method
        .iter()
        .find(|vm| vm.id == *kid || (kid.starts_with('#') && vm.id == format!("{}{kid}", doc.id)))
        .ok_or(DeviceListError::BadRootKey)?;

    let bytes = match &method.verification_material {
        VerificationMaterial::Multibase {
            public_key_multibase,
        } => {
            let base58 = public_key_multibase
                .strip_prefix('z')
                .ok_or(DeviceListError::BadRootKey)?;
            let decoded = bs58::decode(base58)
                .into_vec()
                .map_err(|_| DeviceListError::BadRootKey)?;
            decoded
                .strip_prefix(&ED25519_MULTICODEC)
                .ok_or(DeviceListError::BadRootKey)?
                .to_vec()
        }
        VerificationMaterial::Base58 { public_key_base58 } => {
            if !matches!(
                method.type_,
                VerificationMethodType::Ed25519VerificationKey2018
            ) {
                return Err(DeviceListError::BadRootKey);
            }
            bs58::decode(public_key_base58)
                .into_vec()
                .map_err(|_| DeviceListError::BadRootKey)?
        }
        VerificationMaterial::JWK { public_key_jwk } => {
            if public_key_jwk["kty"] != "OKP" || public_key_jwk["crv"] != "Ed25519" {
                return Err(DeviceListError::BadRootKey);
            }
            let x = public_key_jwk["x"]
                .as_str()
                .ok_or(DeviceListError::BadRootKey)?;
            URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|_| DeviceListError::BadRootKey)?
        }
    };
    bytes.try_into().map_err(|_| DeviceListError::BadRootKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "did:peer:2.Vz6MkRoot";
    const SECRET: [u8; 32] = [7; 32];

    fn public() -> [u8; 32] {
        SigningKey::from_bytes(&SECRET).verifying_key().to_bytes()
    }

    fn device(n: u8) -> Device {
        Device {
            did: format!("did:peer:2.Vz6MkDevice{n}"),
            ik: [n; 32],
        }
    }

    fn list(devices: u8) -> DeviceList {
        DeviceList {
            version: 3,
            root_did: ROOT.to_string(),
            devices: (1..=devices).map(device).collect(),
        }
    }

    #[test]
    fn a_signed_list_verifies_and_comes_back_whole() {
        for devices in 0..=4 {
            let blob = sign(&list(devices), &SECRET).expect("sign");
            assert_eq!(verify(&blob, &public()), Ok(list(devices)));
            assert_eq!(root_of(&blob).as_deref(), Ok(ROOT));
        }
    }

    #[test]
    fn a_fifth_linked_device_is_refused_on_both_sides() {
        assert_eq!(
            sign(&list(5), &SECRET),
            Err(DeviceListError::TooManyDevices)
        );

        let mut blob = sign(&list(4), &SECRET).expect("sign");
        let count_at = 4 + 1 + 4 + 2 + ROOT.len();
        blob[count_at] = 5;
        assert_eq!(
            verify(&blob, &public()),
            Err(DeviceListError::TooManyDevices)
        );
    }

    #[test]
    fn every_changed_byte_breaks_the_signature_or_the_shape() {
        let blob = sign(&list(2), &SECRET).expect("sign");
        for index in 0..blob.len() {
            let mut changed = blob.clone();
            changed[index] ^= 1;
            assert!(verify(&changed, &public()).is_err(), "byte {index}");
        }
    }

    #[test]
    fn versions_start_in_range_and_step_past_every_known_one() {
        assert_eq!(initial_version(0), 1);
        assert_eq!(initial_version(u32::MAX), 1 << 24);
        assert_eq!(initial_version(0x0100_0000), 1);
        assert_eq!(next_version(5, &[], 0), Ok(6));
        assert_eq!(next_version(5, &[9, 2], 0), Ok(10));
        assert_eq!(next_version(5, &[], u32::MAX), Ok(5 + (1 << 16)));
        assert_eq!(next_version(u32::MAX - 1, &[], 0), Ok(u32::MAX));
        assert_eq!(
            next_version(u32::MAX - 1, &[u32::MAX], 0),
            Err(DeviceListError::VersionOverflow)
        );
    }

    #[test]
    fn another_roots_key_does_not_verify() {
        let blob = sign(&list(1), &SECRET).expect("sign");
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert_eq!(verify(&blob, &other), Err(DeviceListError::BadSignature));
    }

    #[test]
    fn a_truncated_or_extended_blob_is_malformed() {
        let blob = sign(&list(2), &SECRET).expect("sign");
        for len in [0, 3, SIGNATURE_LEN, blob.len() - 1] {
            assert!(verify(&blob[..len], &public()).is_err(), "length {len}");
        }
        let mut longer = blob.clone();
        longer.insert(blob.len() - SIGNATURE_LEN, 0);
        assert!(verify(&longer, &public()).is_err());
    }

    #[test]
    fn a_device_that_is_the_root_or_repeats_is_refused() {
        let mut as_root = list(1);
        as_root.devices[0].did = ROOT.to_string();
        let mut twice = list(2);
        twice.devices[1].did = twice.devices[0].did.clone();
        for bad in [as_root, twice] {
            assert_eq!(sign(&bad, &SECRET), Err(DeviceListError::DuplicateDevice));
        }
    }

    #[test]
    fn a_did_with_a_fragment_or_no_method_is_refused() {
        for did in ["", "peer:2.x", "did:peer:2.x#key-1", "did:x"] {
            let mut bad = list(1);
            bad.devices[0].did = did.to_string();
            assert_eq!(sign(&bad, &SECRET), Err(DeviceListError::BadDid), "{did}");
        }
    }

    #[test]
    fn the_tag_is_the_first_eight_bytes_of_the_hash_and_stable() {
        let blob = sign(&list(1), &SECRET).expect("sign");
        let expected = Sha256::digest(&blob);
        assert_eq!(tag(&blob), expected[..TAG_LEN]);
        assert_eq!(tag(&blob), tag(&blob.clone()));
        let newer = sign(
            &DeviceList {
                version: 4,
                ..list(1)
            },
            &SECRET,
        )
        .expect("sign");
        assert_ne!(tag(&blob), tag(&newer));
        assert_eq!(
            URL_SAFE_NO_PAD.decode(tag_b64url(&blob)).expect("b64"),
            tag(&blob)
        );
    }

    #[test]
    fn a_signing_secret_must_be_a_32_byte_ed25519_jwk() {
        let jwk_secret = |jwk| Secret {
            id: "did:peer:2.x#key-1".to_string(),
            type_: navia_didcomm::secrets::SecretType::JsonWebKey2020,
            secret_material: SecretMaterial::JWK {
                private_key_jwk: jwk,
            },
        };
        let d = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let good = jwk_secret(serde_json::json!({"kty": "OKP", "crv": "Ed25519", "d": d}));
        assert_eq!(*ed25519_secret(&good).expect("a key"), [9u8; 32]);
        for jwk in [
            serde_json::json!({"kty": "OKP", "crv": "X25519", "d": d}),
            serde_json::json!({"kty": "OKP", "crv": "Ed25519"}),
            serde_json::json!({"kty": "OKP", "crv": "Ed25519", "d": "AAAA"}),
        ] {
            assert_eq!(
                ed25519_secret(&jwk_secret(jwk)).map(|_| ()),
                Err(DeviceListError::BadSecret)
            );
        }
    }
}
