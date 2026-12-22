//! The ring token of a call, one per direction.
//!
//! Two pairwise DIDs share one static X25519 secret: the key agreement key of one against the
//! key agreement key of the other. Both sides derive from it a 32-byte token for each direction.
//! The token that rings a callee is `HKDF-SHA256(ikm = secret, salt = TOKEN_SALT,
//! info = callee_did || 0x00 || caller_did, L = 32)`, and its verifier is
//! `SHA-256(VERIFIER_LABEL || token)`. The callee gives the mediator the verifier and the caller
//! presents the token, so the mediator can check a ring without learning who the peer is.
//!
//! Everything here is pure: the secret and the peer key come in as bytes, and nothing is stored.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hkdf::Hkdf;
use navia_didcomm::did::{DIDDoc, VerificationMaterial, VerificationMethodType};
use navia_didcomm::secrets::{Secret, SecretMaterial};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// The HKDF salt of a ring token.
pub const TOKEN_SALT: &[u8] = b"navia/call-token/1";

/// The label hashed in front of a token to make its verifier.
pub const VERIFIER_LABEL: &[u8] = b"navia/call-verifier/1";

/// The length of a token and of a verifier, in bytes.
pub const TOKEN_LEN: usize = 32;

/// The multicodec prefix of an X25519 public key in a Multikey (`0xec 0x01`).
const X25519_MULTICODEC: [u8; 2] = [0xec, 0x01];

/// Why a ring token could not be derived. No variant carries a DID or key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CallTokenError {
    /// The stored secret is not an X25519 private key of 32 bytes.
    #[error("the key agreement secret is not an X25519 key")]
    BadSecret,
    /// The peer's DID document has no key agreement key that is an X25519 public key of 32 bytes.
    #[error("the peer has no usable X25519 key agreement key")]
    BadPeerKey,
    /// The shared secret is all zeros, which only a low-order peer key gives.
    #[error("the peer's key agreement key is a low-order point")]
    LowOrderPeerKey,
    /// The key derivation refused the output length.
    #[error("the token derivation failed")]
    Derivation,
}

/// The 32-byte X25519 private key of `secret`, a JWK of `kty` `OKP` and `crv` `X25519`.
///
/// # Errors
///
/// [`CallTokenError::BadSecret`] for any other key type, a missing or non-base64url `d`, or a `d`
/// that is not 32 bytes.
pub fn x25519_secret(secret: &Secret) -> Result<Zeroizing<[u8; 32]>, CallTokenError> {
    let SecretMaterial::JWK { private_key_jwk } = &secret.secret_material else {
        return Err(CallTokenError::BadSecret);
    };
    let is_x25519 = private_key_jwk["kty"] == "OKP" && private_key_jwk["crv"] == "X25519";
    let d = private_key_jwk["d"].as_str().filter(|_| is_x25519);
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(d.ok_or(CallTokenError::BadSecret)?)
            .map_err(|_| CallTokenError::BadSecret)?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    if decoded.len() != key.len() {
        return Err(CallTokenError::BadSecret);
    }
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// The X25519 public key of the first key agreement entry of `doc`.
///
/// The entry names a verification method of the document, whose key is a Multikey, a base58 key
/// or a JWK.
///
/// # Errors
///
/// [`CallTokenError::BadPeerKey`] when the document has no key agreement entry, the entry names no
/// verification method, or the key is not an X25519 public key of 32 bytes.
pub fn first_key_agreement_key(doc: &DIDDoc) -> Result<[u8; 32], CallTokenError> {
    let kid = doc
        .key_agreement
        .first()
        .ok_or(CallTokenError::BadPeerKey)?;
    let method = doc
        .verification_method
        .iter()
        .find(|vm| vm.id == *kid || (kid.starts_with('#') && vm.id == format!("{}{kid}", doc.id)))
        .ok_or(CallTokenError::BadPeerKey)?;

    let bytes = match &method.verification_material {
        VerificationMaterial::Multibase {
            public_key_multibase,
        } => {
            let base58 = public_key_multibase
                .strip_prefix('z')
                .ok_or(CallTokenError::BadPeerKey)?;
            let decoded = bs58::decode(base58)
                .into_vec()
                .map_err(|_| CallTokenError::BadPeerKey)?;
            decoded
                .strip_prefix(&X25519_MULTICODEC)
                .ok_or(CallTokenError::BadPeerKey)?
                .to_vec()
        }
        VerificationMaterial::Base58 { public_key_base58 } => {
            if !matches!(
                method.type_,
                VerificationMethodType::X25519KeyAgreementKey2019
            ) {
                return Err(CallTokenError::BadPeerKey);
            }
            bs58::decode(public_key_base58)
                .into_vec()
                .map_err(|_| CallTokenError::BadPeerKey)?
        }
        VerificationMaterial::JWK { public_key_jwk } => {
            if public_key_jwk["kty"] != "OKP" || public_key_jwk["crv"] != "X25519" {
                return Err(CallTokenError::BadPeerKey);
            }
            let x = public_key_jwk["x"]
                .as_str()
                .ok_or(CallTokenError::BadPeerKey)?;
            URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|_| CallTokenError::BadPeerKey)?
        }
    };
    bytes.try_into().map_err(|_| CallTokenError::BadPeerKey)
}

/// The token that rings `callee`, when `caller` is the one calling.
///
/// `own_secret` is the X25519 private key of one of the two DIDs and `peer_public` the X25519
/// public key of the other, so both sides derive the same token for the same `(callee, caller)`.
/// The shared secret never leaves this function and its value is wiped on drop; the token is
/// returned in a buffer that wipes itself on drop. The hash and HMAC states of the crates used
/// here are not wiped.
///
/// # Errors
///
/// [`CallTokenError::LowOrderPeerKey`] when the shared secret is all zeros.
pub fn derive_token(
    own_secret: &[u8; 32],
    peer_public: &[u8; 32],
    callee: &str,
    caller: &str,
) -> Result<Zeroizing<[u8; TOKEN_LEN]>, CallTokenError> {
    let shared = StaticSecret::from(*own_secret).diffie_hellman(&PublicKey::from(*peer_public));
    if !shared.was_contributory() {
        return Err(CallTokenError::LowOrderPeerKey);
    }

    let mut info = Vec::with_capacity(callee.len() + 1 + caller.len());
    info.extend_from_slice(callee.as_bytes());
    info.push(0);
    info.extend_from_slice(caller.as_bytes());

    let mut token = Zeroizing::new([0u8; TOKEN_LEN]);
    Hkdf::<Sha256>::new(Some(TOKEN_SALT), shared.as_bytes())
        .expand(&info, token.as_mut_slice())
        .map_err(|_| CallTokenError::Derivation)?;
    Ok(token)
}

/// The verifier of `token`: `SHA-256(VERIFIER_LABEL || token)`.
#[must_use]
pub fn verifier_of(token: &[u8; TOKEN_LEN]) -> [u8; TOKEN_LEN] {
    Sha256::new()
        .chain_update(VERIFIER_LABEL)
        .chain_update(token)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use navia_didcomm::did::VerificationMethod;
    use navia_didcomm::secrets::SecretType;
    use serde_json::json;

    fn jwk_secret(jwk: serde_json::Value) -> Secret {
        Secret {
            id: "did:peer:2.x#key-2".to_string(),
            type_: SecretType::JsonWebKey2020,
            secret_material: SecretMaterial::JWK {
                private_key_jwk: jwk,
            },
        }
    }

    fn doc_with(key_agreement: &[&str], material: VerificationMaterial) -> DIDDoc {
        let type_ = match material {
            VerificationMaterial::Base58 { .. } => {
                VerificationMethodType::X25519KeyAgreementKey2019
            }
            _ => VerificationMethodType::JsonWebKey2020,
        };
        DIDDoc {
            id: "did:peer:2.x".to_string(),
            key_agreement: key_agreement.iter().map(|id| (*id).to_string()).collect(),
            authentication: vec![],
            verification_method: vec![VerificationMethod {
                id: "did:peer:2.x#key-2".to_string(),
                type_,
                controller: "did:peer:2.x".to_string(),
                verification_material: material,
            }],
            service: vec![],
        }
    }

    #[test]
    fn a_secret_must_be_a_32_byte_x25519_jwk() {
        let d = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let good = jwk_secret(json!({"kty": "OKP", "crv": "X25519", "d": d}));
        assert_eq!(*x25519_secret(&good).expect("a key"), [9u8; 32]);

        for jwk in [
            json!({"kty": "OKP", "crv": "Ed25519", "d": d}),
            json!({"kty": "EC", "crv": "X25519", "d": d}),
            json!({"kty": "OKP", "crv": "X25519"}),
            json!({"kty": "OKP", "crv": "X25519", "d": "AAAA"}),
            json!({"kty": "OKP", "crv": "X25519", "d": "!!!"}),
        ] {
            assert_eq!(
                x25519_secret(&jwk_secret(jwk)).map(|_| ()),
                Err(CallTokenError::BadSecret)
            );
        }
    }

    #[test]
    fn the_peer_key_is_the_first_key_agreement_entry_in_any_of_the_three_forms() {
        let key = [5u8; 32];
        let mut prefixed = X25519_MULTICODEC.to_vec();
        prefixed.extend_from_slice(&key);
        let forms = [
            VerificationMaterial::Multibase {
                public_key_multibase: format!("z{}", bs58::encode(&prefixed).into_string()),
            },
            VerificationMaterial::Base58 {
                public_key_base58: bs58::encode(key).into_string(),
            },
            VerificationMaterial::JWK {
                public_key_jwk: json!({"kty": "OKP", "crv": "X25519", "x": URL_SAFE_NO_PAD.encode(key)}),
            },
        ];
        for material in forms {
            for entry in ["did:peer:2.x#key-2", "#key-2"] {
                let doc = doc_with(&[entry], material.clone());
                assert_eq!(first_key_agreement_key(&doc), Ok(key));
            }
        }

        let ed25519 = VerificationMaterial::Multibase {
            public_key_multibase: format!("z{}", bs58::encode([0xed, 0x01, 5, 5]).into_string()),
        };
        for doc in [
            doc_with(&[], forms_first()),
            doc_with(&["did:peer:2.x#key-9"], forms_first()),
            doc_with(&["#key-2"], ed25519),
            doc_with(
                &["#key-2"],
                VerificationMaterial::JWK {
                    public_key_jwk: json!({"kty": "EC", "crv": "P-256"}),
                },
            ),
        ] {
            assert_eq!(
                first_key_agreement_key(&doc),
                Err(CallTokenError::BadPeerKey)
            );
        }
    }

    fn forms_first() -> VerificationMaterial {
        VerificationMaterial::Base58 {
            public_key_base58: bs58::encode([5u8; 32]).into_string(),
        }
    }
}
