//! The in-memory secrets resolver: the DID secrets a call needs, and nothing else.
//!
//! A [`SecretStore`] lives for one pack or unpack. In the browser it holds the secrets *sealed*
//! (each under the OVK's DID-secret subkey, with `did || 0x00 || kid` as associated data) and opens
//! one only when navia-didcomm asks for that key id, so a secret is in the clear only for the
//! moment it is used. [`SecretStore::plain`] exists for native tests and for callers that mint a
//! DID in Rust; no wasm export builds one.
//!
//! The store wipes what it holds when it drops. navia-didcomm takes an owned [`Secret`] from
//! [`SecretsResolver::get_secret`] and parses it into a key; the key types of askar-crypto wipe
//! themselves, but the `Secret` it was parsed from is dropped by navia-didcomm, which this crate
//! cannot reach. That copy lives in freed wasm memory until it is overwritten.

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use navia_didcomm::error::{Error as DidcommError, ErrorKind, Result as DidcommResult};
use navia_didcomm::secrets::{Secret, SecretMaterial, SecretsResolver};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::vault::{self, Key, Vault};

/// The most sealed secrets one call takes. A minted DID has two, and a call takes one DID's.
pub const MAX_SEALED_SECRETS: usize = 4;

/// One DID secret sealed under the vault key, as the gateway stores it and hands it to the browser.
///
/// The JSON form is `{"id": "<kid>", "sealed": "<base64url, no padding>"}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedSecret {
    /// The key id (`did#key-1`), also the secret's `id`.
    pub id: String,
    /// `nonce || ciphertext || tag` of the secret's JSON, base64url without padding.
    pub sealed: String,
}

impl SealedSecret {
    /// Seals `secret` under the vault key, bound to its DID and key id.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the secret does not serialise.
    pub fn seal(vault: &Vault, secret: &Secret) -> Result<Self> {
        // A pre-sized buffer, so the JSON of the key is never copied by a growing `Vec`, which
        // would leave a copy of it in freed memory. A JWK secret is a few hundred bytes.
        let mut json = Zeroizing::new(Vec::with_capacity(2048));
        serde_json::to_writer(&mut *json, secret)
            .map_err(|_| Error::malformed("secret does not serialise"))?;
        let aad = vault::secret_aad(did_of_kid(&secret.id), &secret.id);
        let sealed = vault.seal_did_secret(&aad, &json)?;
        Ok(Self {
            id: secret.id.clone(),
            sealed: URL_SAFE_NO_PAD.encode(sealed),
        })
    }
}

impl Vault {
    /// Moves the sealed secrets of `did` from this vault key to `to` (a rotation): each
    /// `{id, sealed}` of `sealed_secrets_json`, the form the gateway stores, is opened under this
    /// key with `did || 0x00 || id` as associated data and sealed again under `to` with the same
    /// associated data, so the result opens exactly where the input did, under the new key. The
    /// plaintext of a secret lives in a wiped buffer for the length of one entry and is never
    /// returned. The result is the same array, in the same order, with the new `sealed` values.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the input is not a JSON array of `{id, sealed}`;
    /// [`Error::InvalidArgument`] for more than [`MAX_SEALED_SECRETS`] entries;
    /// [`Error::Decrypt`] if any entry does not open under this key for `did` (a wrong key, a
    /// wrong `did` or key id, a tampered blob, a `sealed` that is not base64url). Nothing is
    /// returned for the entries before it.
    pub fn reseal_secrets(
        &self,
        did: &str,
        sealed_secrets_json: &str,
        to: &Vault,
    ) -> Result<String> {
        let entries: Vec<SealedSecret> = serde_json::from_str(sealed_secrets_json)
            .map_err(|_| Error::malformed("sealed secrets are not a JSON array of {id, sealed}"))?;
        if entries.len() > MAX_SEALED_SECRETS {
            return Err(Error::invalid("too many sealed secrets"));
        }
        let from_key = self.did_secret_key()?;
        let mut moved = Vec::with_capacity(entries.len());
        for entry in &entries {
            let sealed = URL_SAFE_NO_PAD
                .decode(&entry.sealed)
                .map_err(|_| Error::Decrypt)?;
            let aad = vault::secret_aad(did, &entry.id);
            let plaintext = vault::open_with(&from_key, &aad, &sealed)?;
            moved.push(SealedSecret {
                id: entry.id.clone(),
                sealed: URL_SAFE_NO_PAD.encode(to.seal_did_secret(&aad, &plaintext)?),
            });
        }
        serde_json::to_string(&moved)
            .map_err(|_| Error::malformed("sealed secrets do not serialise"))
    }
}

/// The DID a key id belongs to: everything before the `#` fragment, or the whole value.
pub(crate) fn did_of_kid(kid: &str) -> &str {
    kid.split_once('#').map_or(kid, |(did, _)| did)
}

enum Source {
    Plain(Vec<Secret>),
    Sealed {
        /// The vault key's DID-secret subkey.
        key: Key,
        entries: Vec<SealedSecret>,
    },
}

/// The secrets of one call. See the module docs.
pub struct SecretStore {
    source: Source,
}

impl SecretStore {
    /// A store over secrets already in the clear. Native tests and Rust callers only.
    #[must_use]
    pub fn plain(secrets: Vec<Secret>) -> Self {
        Self {
            source: Source::Plain(secrets),
        }
    }

    /// A store over `entries`, opened one at a time under the vault key as navia-didcomm asks for
    /// them.
    ///
    /// All entries must be keys of **one DID**, and there are at most [`MAX_SEALED_SECRETS`]:
    /// navia-didcomm's unpack requires the keys the resolver finds to belong to a single DID
    /// (`message/unpack/authcrypt.rs`, "Validate that all our keys belong to the same DID"), so a
    /// frame addressed to two DIDs that the store both holds keys for does not unpack. A call
    /// takes one DID's secrets.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for too many entries or entries of more than one DID.
    pub fn sealed(vault: &Vault, entries: Vec<SealedSecret>) -> Result<Self> {
        if entries.len() > MAX_SEALED_SECRETS {
            return Err(Error::invalid("too many sealed secrets"));
        }
        if let Some(first) = entries.first() {
            let did = did_of_kid(&first.id);
            if entries.iter().any(|e| did_of_kid(&e.id) != did) {
                return Err(Error::invalid("sealed secrets of more than one DID"));
            }
        }
        Ok(Self {
            source: Source::Sealed {
                key: vault.did_secret_key()?,
                entries,
            },
        })
    }

    /// A store from the JSON array of [`SealedSecret`] the gateway serves.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `json` is not that array; plus those of [`SecretStore::sealed`].
    pub fn sealed_from_json(vault: &Vault, json: &str) -> Result<Self> {
        let entries: Vec<SealedSecret> = serde_json::from_str(json)
            .map_err(|_| Error::malformed("sealed secrets are not a JSON array of {id, sealed}"))?;
        Self::sealed(vault, entries)
    }
}

impl Drop for SecretStore {
    fn drop(&mut self) {
        if let Source::Plain(secrets) = &mut self.source {
            for secret in secrets {
                scrub(secret);
            }
        }
        // The key is `Zeroizing`; the sealed entries are ciphertext.
    }
}

/// Overwrites the key material of `secret` with zeros.
pub(crate) fn scrub(secret: &mut Secret) {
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

fn store_error(message: &'static str) -> DidcommError {
    DidcommError::msg(ErrorKind::InvalidState, message)
}

#[async_trait]
impl SecretsResolver for SecretStore {
    async fn get_secret(&self, secret_id: &str) -> DidcommResult<Option<Secret>> {
        match &self.source {
            Source::Plain(secrets) => Ok(secrets.iter().find(|s| s.id == secret_id).cloned()),
            Source::Sealed { key, entries } => {
                let Some(entry) = entries.iter().find(|e| e.id == secret_id) else {
                    return Ok(None);
                };
                let sealed = URL_SAFE_NO_PAD
                    .decode(&entry.sealed)
                    .map_err(|_| store_error("sealed secret is not base64url"))?;
                let aad = vault::secret_aad(did_of_kid(secret_id), secret_id);
                let json = vault::open_with(key, &aad, &sealed)
                    .map_err(|_| store_error("sealed secret does not open"))?;
                // No serde detail in the error: serde quotes the value it choked on.
                let secret: Secret = serde_json::from_slice(&json[..])
                    .map_err(|_| store_error("secret is not well-formed"))?;
                if secret.id != secret_id {
                    let mut secret = secret;
                    scrub(&mut secret);
                    return Err(store_error("sealed secret is for another key id"));
                }
                Ok(Some(secret))
            }
        }
    }

    async fn find_secrets<'a>(&self, secret_ids: &'a [&'a str]) -> DidcommResult<Vec<&'a str>> {
        let held = |id: &str| match &self.source {
            Source::Plain(secrets) => secrets.iter().any(|s| s.id == id),
            Source::Sealed { entries, .. } => entries.iter().any(|e| e.id == id),
        };
        Ok(secret_ids.iter().copied().filter(|id| held(id)).collect())
    }
}
