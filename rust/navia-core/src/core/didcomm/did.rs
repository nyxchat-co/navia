//! DID generation and management
//!
//! This module provides functionality for creating and managing Decentralized
//! Identifiers (DIDs) using the did:peer method. DIDs are the foundation of
//! DIDComm messaging, providing cryptographically verifiable identities.
//!
//! # DID Structure
//!
//! A generated peer DID include:
//! - An Ed25519 key for signing (authentication)
//! - An X25519 key for encryption (key agreement)
//! - Service endpoints for message routing
//!
//! # Example
//!
//! ```ignore
//! use navia_core::core::didcomm::did::generate_peer_did;
//!
//! // Generate a DID with a service endpoint
//! let (did, secrets) = generate_peer_did(
//!     "https://example.com/didcomm".to_string(),
//!     vec![] // No routing keys
//! )?;
//!
//! println!("Generated DID: {}", did);
//! println!("Number of secrets: {}", secrets.len()); // Will be 2 (signing + encryption)
//! ```

use crate::error::{DidError, NaviaError, NaviaResult};
use did_peer::{
    DIDPeer, DIDPeerCreateKeys, DIDPeerKeyType, DIDPeerKeys, DIDPeerService, DIDService,
};
use navia_didcomm::secrets::{generate_x25519_key_agreement, Secret, SecretMaterial, SecretType};
use serde_json::json;
use serde_json::Value;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The private keys of a generated DID.
///
/// navia-didcomm's `Secret` derives `Debug` and keeps its JWK in plain `String`s, so this wrapper
/// is what navia-core hands around instead: its `Debug` names the key ids and nothing else, and
/// dropping it overwrites every key string it holds. Cloning is not offered. Read the secrets with
/// [`PeerDidSecrets::as_slice`].
///
/// `Send + Sync`: it is plain owned data with no interior mutability.
pub struct PeerDidSecrets(Vec<Secret>);

impl PeerDidSecrets {
    /// The secrets, in key order (signing key first, then the encryption key).
    pub fn as_slice(&self) -> &[Secret] {
        &self.0
    }

    /// How many secrets there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no secrets.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for PeerDidSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerDidSecrets")
            .field("ids", &self.0.iter().map(|s| &s.id).collect::<Vec<_>>())
            .field("key_material", &"<redacted>")
            .finish()
    }
}

impl Drop for PeerDidSecrets {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(scrub);
    }
}

// `Drop` above wipes every key string, which is what the marker promises.
impl ZeroizeOnDrop for PeerDidSecrets {}

/// Overwrites the key material of `secret` with zeros.
fn scrub(secret: &mut Secret) {
    match &mut secret.secret_material {
        SecretMaterial::JWK { private_key_jwk } => scrub_value(private_key_jwk),
        SecretMaterial::Multibase {
            private_key_multibase,
        } => private_key_multibase.zeroize(),
        SecretMaterial::Base58 { private_key_base58 } => private_key_base58.zeroize(),
    }
}

fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub_value),
        Value::Object(map) => map.values_mut().for_each(scrub_value),
        _ => {}
    }
}

/// The private JWK of the Ed25519 verification key did-peer generated.
fn ed25519_jwk(d: &str, x: &str) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "d": d,
        "x": x,
    })
}

/// Generates a new peer DID with associated cryptographic keys.
///
/// Creates a DID using the did:peer method (specifically numalgo 2), which embeds
/// the public keys and service endpoints directly in the DID itself. This makes
/// peer DIDs self-contained and doesn't require a blockchain or registry.
///
/// # Arguments
///
/// * `uri` - The service endpoint URI where this DID can receive DIDComm messages.
///   Should be a valid HTTPS URL or WebSocket endpoint.
/// * `routing_keys` - Optional list of mediator DIDs for message forwarding.
///   Use empty vec of direct messaging without mediators.
///
/// # Returns
///
/// A tuple containing:
/// - The generated DID string (e.g., "did:peer:2.Ez...")
/// - The private keys as [`PeerDidSecrets`]: redacted in `Debug`, wiped on drop
///
/// # Generated Keys
///
/// Two keys are generated for each DID:
/// 1. **Verification Key** (Ed25519): Used for signing messages and authentication
/// 2. **Encryption Key** (X25519): Used for key agreement and message encryption
///
/// # Errors
///
/// * `NaviaError::Did(DidError::GenerationFailed)` - If DID generation fails due to
///   invalid parameters or cryptographic errors
///
/// # Security Considerations
///
/// The generated private keys should be:
/// - Stored securely in encrypted storage
/// - Never logged or transmitted
///
/// [`PeerDidSecrets`] wipes its key strings when dropped, and so does this function for the key
/// copies it makes on the way.
///
/// # Example
///
/// ```ignore
/// // Direct messaging (no mediators)
/// let (did, secrets) = generate_peer_did(
///     "https://example.com/didcomm".to_string(),
///     vec![]
/// )?;
///
/// // With mediator routing
/// let (did, secrets) = generate_peer_did(
///     "https://mediator.com/forward".to_string(),
///     vec!["did:peer:mediator123".to_string()]
/// )?;
///
/// // Store the secrets securely
/// for secret in secrets.as_slice() {
///     secure_storage.store_secret(&secret.id, secret)?;
/// }
/// ```
pub fn generate_peer_did(
    uri: String,
    routing_keys: Vec<String>,
) -> NaviaResult<(String, PeerDidSecrets)> {
    let generation_failed =
        |details: String| NaviaError::Did(DidError::GenerationFailed { details });
    // did-peer takes the key-agreement Multikey as given and generates only the Ed25519 key.
    let (agreement_multikey, agreement_jwk) =
        generate_x25519_key_agreement().map_err(|err| generation_failed(err.to_string()))?;
    let keys = vec![
        DIDPeerCreateKeys::new(
            DIDPeerKeys::Verification,
            Some(DIDPeerKeyType::Ed25519),
            None,
        ),
        DIDPeerCreateKeys::new(DIDPeerKeys::Encryption, None, Some(agreement_multikey)),
    ];

    let services = vec![DIDPeerService::from(DIDService::new(
        uri,
        vec!["didcomm/v2".to_owned()],
        routing_keys,
        None,
    ))];

    let (did, mut created) = DIDPeer::create_peer_did(&keys, Some(&services))
        .map_err(|err| generation_failed(err.to_string()))?;
    if created.len() != 1 {
        created.iter_mut().for_each(|key| key.d.zeroize());
        return Err(generation_failed(
            "did-peer returned an unexpected number of keys".to_owned(),
        ));
    }

    // did-peer returns only the key it generated, the Ed25519 one; `#key-2` is the X25519 key.
    let secrets = vec![
        Secret {
            id: format!("{did}#key-1"),
            type_: SecretType::JsonWebKey2020,
            secret_material: SecretMaterial::JWK {
                private_key_jwk: ed25519_jwk(&created[0].d, &created[0].x),
            },
        },
        Secret {
            id: format!("{did}#key-2"),
            type_: SecretType::JsonWebKey2020,
            secret_material: agreement_jwk,
        },
    ];
    // The JWK above holds its own copy of `d`; the library's copy goes now.
    created.iter_mut().for_each(|key| key.d.zeroize());

    Ok((did, PeerDidSecrets(secrets)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    fn secrets() -> (String, PeerDidSecrets) {
        generate_peer_did("https://example.com/didcomm".to_string(), vec![]).expect("a peer DID")
    }

    #[test]
    fn a_minted_did_has_an_ed25519_key_and_an_x25519_key_agreement_key() {
        let (did, secrets) = secrets();
        assert!(did.contains(".Ez6LS"), "{did}");
        let curves: Vec<(&str, &str)> = secrets
            .as_slice()
            .iter()
            .map(|s| match &s.secret_material {
                SecretMaterial::JWK { private_key_jwk } => (
                    private_key_jwk["kty"].as_str().expect("a kty"),
                    private_key_jwk["crv"].as_str().expect("a crv"),
                ),
                other => panic!("not a JWK: {other:?}"),
            })
            .collect();
        assert_eq!(curves, [("OKP", "Ed25519"), ("OKP", "X25519")]);
        let ids: Vec<&str> = secrets.as_slice().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, [format!("{did}#key-1"), format!("{did}#key-2")]);
    }

    #[test]
    fn debug_of_generated_secrets_prints_no_key_material() {
        let (did, secrets) = secrets();
        assert_eq!(secrets.len(), 2);
        let private: Vec<String> = secrets
            .as_slice()
            .iter()
            .map(|s| match &s.secret_material {
                SecretMaterial::JWK { private_key_jwk } => {
                    private_key_jwk["d"].as_str().expect("a d").to_string()
                }
                other => panic!("not a JWK: {other:?}"),
            })
            .collect();
        assert!(private.iter().all(|d| d.len() >= 40));

        let printed = format!("{secrets:?}");
        for d in &private {
            assert!(!printed.contains(d.as_str()), "{printed}");
        }
        assert!(printed.contains(&format!("{did}#key-1")), "{printed}");
        assert!(printed.contains("<redacted>"), "{printed}");
        // A tuple of the two prints through the same Debug.
        let pair = format!("{:?}", (&did, &secrets));
        assert!(private.iter().all(|d| !pair.contains(d.as_str())), "{pair}");
    }

    #[test]
    fn generated_secrets_are_wiped_on_drop() {
        assert_zeroize_on_drop::<PeerDidSecrets>();
        let (_, mut secrets) = secrets();
        let d_of = |secret: &Secret| match &secret.secret_material {
            SecretMaterial::JWK { private_key_jwk } => {
                private_key_jwk["d"].as_str().expect("a string").len()
            }
            other => panic!("not a JWK: {other:?}"),
        };
        assert!(secrets.as_slice().iter().all(|s| d_of(s) >= 40));
        // What Drop runs, run on the live value: `String::zeroize` writes zeros over the bytes
        // and then empties the string.
        secrets.0.iter_mut().for_each(scrub);
        assert!(secrets.as_slice().iter().all(|s| d_of(s) == 0));
    }
}
