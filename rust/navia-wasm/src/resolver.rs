//! The DID resolver of the browser: did:peer and did:key, resolved from the DID itself, with no
//! network and no storage.
//!
//! The mappers from a resolved document to navia-didcomm's `DIDDoc` below are copied from
//! the messaging library, which is what the gateway and the Android app resolve with, so all three
//! read a DID document the same way. The resolver around them is new: the messaging library resolves through
//! `DIDCacheClient` (tokio "full", reqwest, did:web), none of which builds for
//! wasm32-unknown-unknown, and it guards did-peer with `catch_unwind`, which a wasm module does
//! not have. A panic there traps the instance, so [`validate_did`] refuses every DID did-peer or
//! the did:key decoder could panic on before either sees it.

// The DIDResolver trait fixes navia-didcomm's `Error` (160 bytes) as the error of every method
// here, and navia-didcomm itself allows this lint crate-wide for the same reason.
#![allow(clippy::result_large_err)]

use affinidi_did_common::service::{Endpoint, Service as ResolvedService};
use affinidi_did_common::verification_method::{
    VerificationMethod as ResolvedVerificationMethod, VerificationRelationship,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use navia_didcomm::did::{
    DIDCommMessagingService, DIDDoc, DIDResolver, Service, ServiceKind, VerificationMaterial,
    VerificationMethod, VerificationMethodType,
};
use navia_didcomm::error::{Error, ErrorKind, Result};
use serde_json::{json, Value};

/// The longest DID the resolver looks at, in bytes. The gateway accepts at most 2048.
pub const MAX_DID_LEN: usize = 2048;

/// The DID methods [`LocalDidResolver`] resolves; it refuses every other method as `Unsupported`
/// without looking it up. The same allow-list as the messaging library: an unpack resolves the sender
/// DID from unauthenticated headers, so the sender picks what runs.
const RESOLVABLE_DID_METHODS: [&str; 2] = ["peer", "key"];

/// Resolves did:peer (numalgo 0 and 2) and did:key locally.
///
/// Stateless, so it is `Send + Sync` and free to share.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalDidResolver;

#[async_trait]
impl DIDResolver for LocalDidResolver {
    /// Resolves a did:peer or did:key DID.
    ///
    /// # Errors
    ///
    /// - `Unsupported`: the DID's method is neither did:peer nor did:key (or its numalgo is not 0
    ///   or 2), or a verification method type this resolver does not map.
    /// - `Malformed`: the DID is not well-formed (see [`validate_did`]), or a verification method
    ///   lacks usable key material.
    /// - `DIDNotResolved`: did-peer or the did:key decoder rejected the DID.
    async fn resolve(&self, did: &str) -> Result<Option<DIDDoc>> {
        if !did_method(did).is_some_and(|method| RESOLVABLE_DID_METHODS.contains(&method)) {
            return Err(Error::msg(
                ErrorKind::Unsupported,
                "DID method not supported",
            ));
        }
        validate_did(did)?;

        let resolved_doc = if let Some(id) = did.strip_prefix("did:peer:0") {
            // did-peer maps numalgo 0 to the did:key of the same key; validate_did checked it.
            affinidi_did_key::DIDKey::resolve(&format!("did:key:{id}"))
                .map_err(|err| Error::msg(ErrorKind::DIDNotResolved, err.to_string()))?
        } else if did.starts_with("did:key:") {
            affinidi_did_key::DIDKey::resolve(did)
                .map_err(|err| Error::msg(ErrorKind::DIDNotResolved, err.to_string()))?
        } else {
            did_peer::DIDPeer
                .resolve(did)
                .await
                .map_err(|err| Error::msg(ErrorKind::DIDNotResolved, err.to_string()))?
        };

        let doc = DIDDoc {
            id: resolved_doc.id.to_string(),
            key_agreement: resolved_doc
                .key_agreement
                .iter()
                .map(map_verification_relationship_id)
                .collect(),
            authentication: resolved_doc
                .authentication
                .iter()
                .map(map_verification_relationship_id)
                .collect(),
            service: resolved_doc
                .service
                .iter()
                .map(map_service)
                .collect::<std::result::Result<Vec<_>, Box<Error>>>()
                .map_err(|e| *e)?,
            verification_method: resolved_doc
                .verification_method
                .iter()
                .map(map_verification_method)
                .collect::<std::result::Result<Vec<_>, Box<Error>>>()
                .map_err(|e| *e)?,
        };
        Ok(Some(doc))
    }
}

/// The method of `did`, read from its `did:<method>:` prefix.
fn did_method(did: &str) -> Option<&str> {
    let (method, _) = did.strip_prefix("did:")?.split_once(':')?;
    Some(method)
}

fn malformed(message: &'static str) -> Error {
    Error::msg(ErrorKind::Malformed, message)
}

/// Checks that `did` is a did:peer (numalgo 0 or 2) or did:key whose every key and service segment
/// is structurally sound, so did-peer and the did:key decoder cannot panic on it.
///
/// A wasm module has no unwinding: a panic traps the instance, and the worker has to throw it away
/// and start another. The gateway guards these calls with `catch_unwind`; here the guard is this
/// check. Both libraries slice at offsets they do not check, and the base58 decoder underflows on
/// a long run of leading `1`s, which no real key has (every multicodec prefix this resolver
/// accepts encodes to a base58 string that does not start with `1`).
///
/// The grammar:
///
/// ```text
/// did:key:z<base58 multikey>
/// did:peer:0z<base58 multikey>
/// did:peer:2(.[AEVID]z<base58 multikey> | .S<base64url JSON>)+
/// ```
///
/// where a multikey is one of Ed25519, X25519, P-256, P-384 or secp256k1 with its exact length.
/// A regular expression that wants `[VESA]z...` in every segment would refuse every DID the apps
/// mint: a did:peer service segment is base64url JSON and carries no `z`.
///
/// # Errors
///
/// `Unsupported` for a numalgo other than 0 or 2; `Malformed` for anything else wrong.
pub fn validate_did(did: &str) -> Result<()> {
    if did.len() > MAX_DID_LEN || !did.is_ascii() {
        return Err(malformed("DID is too long or not ASCII"));
    }
    if let Some(key) = did.strip_prefix("did:key:") {
        return validate_multikey(key);
    }
    let Some(rest) = did.strip_prefix("did:peer:") else {
        return Err(Error::msg(
            ErrorKind::Unsupported,
            "DID method not supported",
        ));
    };
    if let Some(key) = rest.strip_prefix('0') {
        return validate_multikey(key);
    }
    let Some(segments) = rest.strip_prefix('2') else {
        return Err(Error::msg(
            ErrorKind::Unsupported,
            "did:peer numalgo not supported",
        ));
    };
    let Some(segments) = segments.strip_prefix('.') else {
        return Err(malformed("did:peer:2 has no key or service segment"));
    };
    for segment in segments.split('.') {
        let mut chars = segment.chars();
        match chars.next() {
            Some('A' | 'E' | 'V' | 'I' | 'D') => validate_multikey(chars.as_str())?,
            Some('S') => validate_service_segment(chars.as_str())?,
            _ => return Err(malformed("did:peer:2 segment has an unknown purpose")),
        }
    }
    Ok(())
}

/// A multibase base58btc (`z`) multikey: a known multicodec prefix and the exact key length.
fn validate_multikey(multibase: &str) -> Result<()> {
    let Some(base58) = multibase.strip_prefix('z') else {
        return Err(malformed("key is not multibase base58btc"));
    };
    // A key is at most 49 bytes plus a two-byte prefix: 70 base58 characters.
    if base58.is_empty() || base58.len() > 80 || base58.starts_with('1') {
        return Err(malformed(
            "key is empty, too long or has leading zero bytes",
        ));
    }
    let decoded = bs58::decode(base58)
        .into_vec()
        .map_err(|_| malformed("key is not base58"))?;
    let (prefix, key) = match decoded.as_slice() {
        [a, b, key @ ..] => ([*a, *b], key),
        _ => return Err(malformed("key is too short")),
    };
    let expected = match prefix {
        [0xed | 0xec, 0x01] => 32,
        [0x80, 0x24] | [0xe7, 0x01] => 33,
        [0x81, 0x24] => 49,
        _ => {
            return Err(Error::msg(
                ErrorKind::Unsupported,
                "key has an unsupported multicodec prefix",
            ))
        }
    };
    if key.len() != expected {
        return Err(malformed("key has the wrong length for its type"));
    }
    Ok(())
}

/// A did:peer service segment: base64url (no padding) of a JSON object or array.
fn validate_service_segment(encoded: &str) -> Result<()> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| malformed("service is not base64url"))?;
    match serde_json::from_slice::<Value>(&decoded) {
        Ok(Value::Object(_) | Value::Array(_)) => Ok(()),
        _ => Err(malformed("service is not a JSON object or array")),
    }
}

fn map_verification_relationship_id(vr: &VerificationRelationship) -> String {
    vr.get_id().to_string()
}

fn map_service(sc: &ResolvedService) -> std::result::Result<Service, Box<Error>> {
    let didcomm_type = "DIDCommMessaging";
    let is_didcomm = sc.type_.iter().any(|t| t == didcomm_type);

    let id = sc.id.as_ref().map(ToString::to_string).unwrap_or_default();

    if is_didcomm {
        Ok(Service {
            id,
            service_endpoint: endpoint_to_didcomm_messaging_service(&sc.service_endpoint)
                .map_err(|e| *e)?,
        })
    } else {
        Ok(Service {
            id,
            service_endpoint: ServiceKind::Other { value: Value::Null },
        })
    }
}

/// The key material `vm` carries under `name`. The document comes from whoever controls the DID,
/// so a missing property is `Malformed`.
fn key_property<'a>(
    vm: &'a ResolvedVerificationMethod,
    name: &str,
) -> std::result::Result<&'a Value, Box<Error>> {
    vm.property_set.get(name).ok_or_else(|| {
        Box::new(Error::msg(
            ErrorKind::Malformed,
            format!("Verification method has no {name}"),
        ))
    })
}

/// The key material `vm` carries under `name`, which must be a string. Anything else is
/// `Malformed`.
fn key_string<'a>(
    vm: &'a ResolvedVerificationMethod,
    name: &str,
) -> std::result::Result<&'a str, Box<Error>> {
    key_property(vm, name)?.as_str().ok_or_else(|| {
        Box::new(Error::msg(
            ErrorKind::Malformed,
            format!("Verification method {name} is not a string"),
        ))
    })
}

fn map_verification_method(
    vm: &ResolvedVerificationMethod,
) -> std::result::Result<VerificationMethod, Box<Error>> {
    let (vmtype, material) = match vm.type_.as_str() {
        "JsonWebKey2020" => (
            VerificationMethodType::JsonWebKey2020,
            VerificationMaterial::JWK {
                public_key_jwk: key_property(vm, "publicKeyJwk")?.clone(),
            },
        ),
        "X25519KeyAgreementKey2019" => (
            VerificationMethodType::X25519KeyAgreementKey2019,
            VerificationMaterial::Base58 {
                public_key_base58: key_string(vm, "publicKeyBase58")?.to_owned(),
            },
        ),
        "Ed25519VerificationKey2018" => (
            VerificationMethodType::Ed25519VerificationKey2018,
            VerificationMaterial::Base58 {
                public_key_base58: key_string(vm, "publicKeyBase58")?.to_owned(),
            },
        ),
        "EcdsaSecp256k1VerificationKey2019" => (
            VerificationMethodType::EcdsaSecp256k1VerificationKey2019,
            VerificationMaterial::JWK {
                public_key_jwk: key_property(vm, "publicKeyJwk")?.clone(),
            },
        ),
        "X25519KeyAgreementKey2020" => (
            VerificationMethodType::X25519KeyAgreementKey2020,
            VerificationMaterial::Multibase {
                public_key_multibase: key_string(vm, "publicKeyMultibase")?.to_owned(),
            },
        ),
        "Ed25519VerificationKey2020" => (
            VerificationMethodType::Ed25519VerificationKey2020,
            VerificationMaterial::Multibase {
                public_key_multibase: key_string(vm, "publicKeyMultibase")?.to_owned(),
            },
        ),
        "Multikey" => convert_multikey_to_vm(key_string(vm, "publicKeyMultibase")?)?,
        _ => {
            return Err(Box::new(Error::msg(
                ErrorKind::Unsupported,
                "Unsupported method",
            )))
        }
    };
    Ok(VerificationMethod {
        id: vm.id.to_string(),
        type_: vmtype,
        controller: vm.controller.to_string(),
        verification_material: material,
    })
}

/// Convert a Multikey to the appropriate verification method type and material.
/// This handles Ed25519, X25519, P-256, and P-384 keys.
fn convert_multikey_to_vm(
    public_key_multibase: &str,
) -> std::result::Result<(VerificationMethodType, VerificationMaterial), Box<Error>> {
    if !public_key_multibase.starts_with('z') {
        return Err(Box::new(Error::msg(
            ErrorKind::Malformed,
            "Multibase must start with 'z'",
        )));
    }

    let decoded = bs58::decode(&public_key_multibase[1..])
        .into_vec()
        .map_err(|_| Box::new(Error::msg(ErrorKind::Malformed, "Invalid base58")))?;

    if decoded.len() < 2 {
        return Err(Box::new(Error::msg(
            ErrorKind::Malformed,
            "Decoded key too short",
        )));
    }

    // Multicodec prefix, a varint: 0xed Ed25519, 0xec X25519, [0x80, 0x24] P-256 (0x1200),
    // [0x81, 0x24] P-384 (0x1201).
    let first_byte = decoded[0];

    match first_byte {
        0xed => Ok((
            VerificationMethodType::Ed25519VerificationKey2020,
            VerificationMaterial::Multibase {
                public_key_multibase: public_key_multibase.to_string(),
            },
        )),
        0xec => Ok((
            VerificationMethodType::X25519KeyAgreementKey2020,
            VerificationMaterial::Multibase {
                public_key_multibase: public_key_multibase.to_string(),
            },
        )),
        0x80 if decoded.len() > 2 && decoded[1] == 0x24 => {
            let key_bytes = &decoded[2..];
            let jwk = p256_compressed_to_jwk(key_bytes)?;
            Ok((
                VerificationMethodType::JsonWebKey2020,
                VerificationMaterial::JWK {
                    public_key_jwk: jwk,
                },
            ))
        }
        0x81 if decoded.len() > 2 && decoded[1] == 0x24 => {
            let key_bytes = &decoded[2..];
            let jwk = p384_compressed_to_jwk(key_bytes)?;
            Ok((
                VerificationMethodType::JsonWebKey2020,
                VerificationMaterial::JWK {
                    public_key_jwk: jwk,
                },
            ))
        }
        _ => Err(Box::new(Error::msg(
            ErrorKind::Unsupported,
            format!("Unsupported multicodec prefix: 0x{first_byte:02x}"),
        ))),
    }
}

/// Convert a compressed P-256 public key to JWK format
fn p256_compressed_to_jwk(compressed: &[u8]) -> std::result::Result<Value, Box<Error>> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::PublicKey;

    if compressed.len() != 33 {
        return Err(Box::new(Error::msg(
            ErrorKind::Malformed,
            "Invalid P-256 compressed key length",
        )));
    }

    let public_key = PublicKey::from_sec1_bytes(compressed)
        .map_err(|_| Box::new(Error::msg(ErrorKind::Malformed, "Invalid P-256 key")))?;

    let point = public_key.to_encoded_point(false);
    let x = point
        .x()
        .ok_or_else(|| Box::new(Error::msg(ErrorKind::Malformed, "Missing x coordinate")))?;
    let y = point
        .y()
        .ok_or_else(|| Box::new(Error::msg(ErrorKind::Malformed, "Missing y coordinate")))?;

    Ok(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y)
    }))
}

/// Convert a compressed P-384 public key to JWK format
fn p384_compressed_to_jwk(compressed: &[u8]) -> std::result::Result<Value, Box<Error>> {
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    use p384::PublicKey;

    if compressed.len() != 49 {
        return Err(Box::new(Error::msg(
            ErrorKind::Malformed,
            "Invalid P-384 compressed key length",
        )));
    }

    let public_key = PublicKey::from_sec1_bytes(compressed)
        .map_err(|_| Box::new(Error::msg(ErrorKind::Malformed, "Invalid P-384 key")))?;

    let point = public_key.to_encoded_point(false);
    let x = point
        .x()
        .ok_or_else(|| Box::new(Error::msg(ErrorKind::Malformed, "Missing x coordinate")))?;
    let y = point
        .y()
        .ok_or_else(|| Box::new(Error::msg(ErrorKind::Malformed, "Missing y coordinate")))?;

    Ok(json!({
        "kty": "EC",
        "crv": "P-384",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y)
    }))
}

fn endpoint_to_didcomm_messaging_service(
    endpoint: &Endpoint,
) -> std::result::Result<ServiceKind, Box<Error>> {
    match endpoint {
        Endpoint::Url(url) => Ok(ServiceKind::DIDCommMessaging {
            value: DIDCommMessagingService {
                uri: url.to_string(),
                accept: None,
                routing_keys: vec![],
            },
        }),
        Endpoint::Map(value) => {
            let value = fix_routing_keys(value.clone());
            Ok(ServiceKind::DIDCommMessaging {
                value: serde_json::from_value(value)
                    .map_err(|e| Box::new(Error::new(ErrorKind::Malformed, e)))?,
            })
        }
    }
}

// fixes the bug in resolver code, routing_keys instead of routingKeys
fn fix_routing_keys(mut value: Value) -> Value {
    if let Value::Object(ref mut map) = value {
        if let Some(v) = map.remove("routing_keys") {
            map.insert("routingKeys".to_string(), v);
        }
    }
    value
}

#[cfg(test)]
mod tests {
    // The mapper tests are the messaging library's resolver tests, unchanged.
    use super::*;

    // Key vectors from navia-didcomm's DID utility tests.
    const X25519_MULTIBASE: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
    const ED25519_MULTIBASE: &str = "z6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V";
    const X25519_BASE58: &str = "JhNWeSVLMYccCk7iopQW4guaSJTojqpMEELgSLhKwRr";
    const ED25519_BASE58: &str = "ByHnpUCFb1vAfh9CFZ8ZkmUZguURW8nSw889hy6rD8L7";

    /// Every verification method type the resolver maps, with the property its key sits under.
    const KEY_PROPERTIES: [(&str, &str); 7] = [
        ("JsonWebKey2020", "publicKeyJwk"),
        ("EcdsaSecp256k1VerificationKey2019", "publicKeyJwk"),
        ("X25519KeyAgreementKey2019", "publicKeyBase58"),
        ("Ed25519VerificationKey2018", "publicKeyBase58"),
        ("X25519KeyAgreementKey2020", "publicKeyMultibase"),
        ("Ed25519VerificationKey2020", "publicKeyMultibase"),
        ("Multikey", "publicKeyMultibase"),
    ];

    /// A verification method of `type_` whose other properties are those of the JSON object
    /// `properties`.
    fn vm(type_: &str, properties: Value) -> ResolvedVerificationMethod {
        let mut vm = json!({
            "id": "did:example:alice#key-1",
            "type": type_,
            "controller": "did:example:alice",
        });
        if let (Value::Object(vm), Value::Object(properties)) = (&mut vm, properties) {
            vm.extend(properties);
        }
        serde_json::from_value(vm).expect("the verification method is well-formed")
    }

    #[test]
    fn multibase_keys_of_2020_verification_methods_come_back_unquoted() {
        for (type_, key) in [
            ("X25519KeyAgreementKey2020", X25519_MULTIBASE),
            ("Ed25519VerificationKey2020", ED25519_MULTIBASE),
        ] {
            let mapped = map_verification_method(&vm(type_, json!({"publicKeyMultibase": key})))
                .expect(type_);
            match mapped.verification_material {
                VerificationMaterial::Multibase {
                    public_key_multibase,
                } => assert_eq!(public_key_multibase, key, "{type_}"),
                other => panic!("{type_}: {other:?}"),
            }
        }
    }

    #[test]
    fn base58_keys_of_2018_and_2019_verification_methods_come_back_unquoted() {
        for (type_, key) in [
            ("X25519KeyAgreementKey2019", X25519_BASE58),
            ("Ed25519VerificationKey2018", ED25519_BASE58),
        ] {
            let mapped =
                map_verification_method(&vm(type_, json!({"publicKeyBase58": key}))).expect(type_);
            match mapped.verification_material {
                VerificationMaterial::Base58 { public_key_base58 } => {
                    assert_eq!(public_key_base58, key, "{type_}")
                }
                other => panic!("{type_}: {other:?}"),
            }
        }
    }

    #[test]
    fn jwk_keys_come_back_as_the_jwk_object() {
        let jwk = json!({"kty": "EC", "crv": "secp256k1", "x": "AAAA", "y": "BBBB"});
        for type_ in ["JsonWebKey2020", "EcdsaSecp256k1VerificationKey2019"] {
            let mapped =
                map_verification_method(&vm(type_, json!({"publicKeyJwk": jwk}))).expect(type_);
            match mapped.verification_material {
                VerificationMaterial::JWK { public_key_jwk } => {
                    assert_eq!(public_key_jwk, jwk, "{type_}")
                }
                other => panic!("{type_}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_verification_method_without_its_key_is_malformed() {
        for (type_, _) in KEY_PROPERTIES {
            // The key sits under a property this type does not use.
            let err = map_verification_method(&vm(type_, json!({"publicKeyHex": "00"})))
                .expect_err(type_);
            assert_eq!(err.kind(), ErrorKind::Malformed, "{type_}: {err}");
        }
    }

    #[test]
    fn a_base58_or_multibase_key_that_is_not_a_string_is_malformed() {
        for (type_, property) in KEY_PROPERTIES {
            if property == "publicKeyJwk" {
                continue;
            }
            // An array that holds the key string.
            let err = map_verification_method(&vm(type_, json!({ property: [X25519_MULTIBASE] })))
                .expect_err(type_);
            assert_eq!(err.kind(), ErrorKind::Malformed, "{type_}: {err}");
        }
    }
}
