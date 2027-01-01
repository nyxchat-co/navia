//! Main FFI interface for DIDComm functionality
//!
//! This module provides the UniFFI-exposed interface that Kotlin/Swift
//! applications use to interact with the navia library.

use crate::core::call_token::{
    derive_token, first_key_agreement_key, verifier_of, x25519_secret, CallTokenError,
};
use crate::core::closing::{self, ClosingError};
use crate::core::constants::MAX_FRAME_SIZE;
use crate::core::devices::{self as device_list, DeviceList};
use crate::core::didcomm::handler::{map_unpacking_error, message_to_didcomm, DidcommMessaging};
use crate::core::didcomm::message::Message;
use crate::core::validation::{
    validate_did, validate_message_body, validate_seed, validate_storage_category,
    validate_storage_key, validate_stored_entry_name, validate_uri,
};
use crate::error::ValidationError;
use crate::ffi::devices::{map_device_list_error, LinkedDevice, VerifiedDeviceList};
use crate::ffi::types::{
    DIDCommMessage, DidCommError, KeyValue, NaviaSecretBytes, PackedFrame, RawEntry,
    UnpackedMessage,
};
use affinidi_did_resolver_cache_sdk::{config::DIDCacheConfigBuilder, DIDCacheClient};
use askar_storage::generate_raw_store_key;
use navia_didcomm::did::DIDResolver;
use navia_didcomm::secrets::SecretsResolver;
use navia_messaging::askardb::AskarDB;
use navia_messaging::messaging::FRAME_TTL_SECS;
use navia_messaging::resolvers::did::AskarDIDResolver;
use navia_messaging::resolvers::secrets::AskarSecretsResolver;
use navia_messaging::ErrorKind;
use once_cell::sync::OnceCell;
use std::future::Future;
use std::sync::{Arc, PoisonError, RwLock};
use tokio::runtime::{Handle, Runtime};
use zeroize::{Zeroize, Zeroizing};

/// DIDComm messaging interface for secure peer-to-peer communication.
///
/// `DidComInterface` provides a high-level API for DIDComm v2 messaging operations,
/// including message encryption/decryption, DID generation, and secure storage.
/// This is the main entry point for FFI consumers (Kotlin/Swift).
///
/// # Architecture
///
/// The interface maintains an internal `DidcommMessaging` instance that handles
/// the actual DIDComm protocol operations. All operations are thread-safe through
/// the use of `RwLock`.
///
/// # Kotlin and Swift
///
/// UniFFI renames the methods to camelCase (`pack_routed` is `packRouted`). An `async fn` is a
/// `suspend fun` in Kotlin and an `async throws` function in Swift. `Vec<u8>` is a `ByteArray` in
/// Kotlin and `Data` in Swift. A failing call throws `DidCommException` in Kotlin and
/// `DidCommError` in Swift, with one case per `DidCommError` variant and the text in `message`;
/// Kotlin spells the variants that end in `Error` with `Exception` instead
/// (`DidCommException.ValidationException`). The record `DIDCommMessage` is `DidCommMessage` in
/// both languages. The object frees its native memory when the garbage collector or ARC releases
/// it; keep one instance for the life of the process.
///
/// # Wire
///
/// A frame for a peer is sealed-sender: `pack_routed` authcrypts the message from the sender to
/// the recipient, anoncrypts that to the recipient again, and puts the result in a
/// `routing/2.0/forward` anoncrypted to the routing key of the recipient's DID document. The
/// mediator that opens the forward finds no sender in it. A frame for a party the app talks to
/// directly, the mediator, is `pack_direct`: authcrypt, no forward. Nothing is signed. `unpack`
/// returns a message only when its sender is proven.
///
/// Both packs pad the message inside the authcrypt to a rung of a size ladder (2 048, 4 096,
/// 16 384 and 65 536 bytes, then 32 768 further for each step; at least 2 048 for `pack_direct`
/// and 4 096 for `pack_routed`), so the length of a frame tells its rung and nothing else. The
/// forward is not padded. `unpack` takes the `pad` member out and refuses a frame whose sender is
/// proven and whose plaintext is not on the ladder.
///
/// # Examples
///
/// ```ignore
/// # use crate::ffi::DidComInterface;
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// // Create and initialize the interface
/// let interface = DidComInterface::new("/path/to/db".to_string());
/// let seed = vec![0u8; 32]; // Use a secure seed in production
/// interface.open("/path/to/db".to_string(), seed).await?;
///
/// // Generate a DID that names its mediator
/// let my_did = interface.generate_did(
///     "https://mediator.example.com".to_string(),
///     vec!["did:peer:mediator123".to_string()],
/// ).await?;
///
/// // Pack a message for a peer
/// let message = DIDCommMessage {
///     created_time: None,
///     id: "unique-id".to_string(),
///     msg_type: "https://example.org/protocols/basicmessage/2.0/message".to_string(),
///     body: r#"{"content": "Hello, World!"}"#.to_string(),
///     from: Some(my_did.clone()),
///     to: vec!["did:peer:recipient".to_string()],
/// };
///
/// let packed = interface.pack_routed(
///     message,
///     my_did,
///     "did:peer:recipient".to_string(),
/// ).await?;
/// // Send packed.frame to the mediator at packed.service_endpoint, then wait for the
/// // ACK or NACK that names packed.ack_id
/// # Ok(())
/// # }
/// ```
#[derive(uniffi::Object)]
pub struct DidComInterface {
    /// Thread-safe storage for the DIDComm messaging handler
    didcomm_messaging: RwLock<Option<Arc<DidcommMessaging>>>,
    /// Dedicated Tokio runtime for async operations, built by the first call that needs it. The
    /// constructor cannot return an error to Kotlin or Swift as a value, and a runtime that cannot
    /// start (no threads or memory left) must not abort the host, so the failure comes back from
    /// that first call instead.
    runtime: OnceCell<Arc<Runtime>>,
}

impl DidComInterface {
    /// The runtime of this interface, built on first use. A failed build is not remembered: the
    /// next call tries again.
    ///
    /// # Errors
    ///
    /// `DidCommError::GeneralError` when the runtime cannot be built.
    pub(crate) fn runtime(&self) -> Result<Arc<Runtime>, DidCommError> {
        self.runtime
            .get_or_try_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("uniffi-async-runtime")
                    .build()
                    .map(Arc::new)
            })
            .cloned()
            .map_err(|e| DidCommError::GeneralError {
                message: format!("the async runtime could not start: {e}"),
            })
    }

    /// Gets the messaging handler if initialized, otherwise returns an error. The `Arc` is cloned
    /// out so no lock is held across an await.
    fn get_messaging(&self) -> Result<Arc<DidcommMessaging>, DidCommError> {
        let lock = self
            .didcomm_messaging
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        lock.as_ref()
            .ok_or(DidCommError::GeneralError {
                message: "Not initialized".to_string(),
            })
            .cloned()
    }

    /// Refuses a DID that `validate_did` rejects, as `ValidationError`.
    fn check_did(did: &str) -> Result<(), DidCommError> {
        validate_did(did).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })
    }

    /// Refuses a storage category that `validate_storage_category` rejects, as `ValidationError`.
    fn check_category(category: &str) -> Result<(), DidCommError> {
        validate_storage_category(category).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })
    }

    /// Refuses a storage key that `validate_storage_key` rejects, as `ValidationError`.
    fn check_key(name: &str) -> Result<(), DidCommError> {
        validate_storage_key(name).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })
    }

    /// Refuses a name that `validate_stored_entry_name` rejects, as `ValidationError`. For the
    /// two calls that reach entries `insert` cannot name: `remove` and `import_entries` (the
    /// `secret` category holds `<did>#key-1`).
    fn check_entry_name(name: &str) -> Result<(), DidCommError> {
        validate_stored_entry_name(name).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })
    }

    /// Refuses a service endpoint that `validate_uri` rejects, as `ValidationError`.
    fn check_uri(uri: &str) -> Result<(), DidCommError> {
        validate_uri(uri).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })
    }

    /// Refuses what `check_did` refuses and a DID URL: a sender or recipient is a DID, and the
    /// receiver compares it with the DID of a key, so a `#fragment` would never match.
    fn check_peer_did(did: &str) -> Result<(), DidCommError> {
        Self::check_did(did)?;
        if did.contains('#') {
            return Err(DidCommError::ValidationError {
                message: "a DID URL is not a DID: it has a fragment".to_string(),
            });
        }
        Ok(())
    }

    /// Runs `task` where it can be awaited: in place when the caller is on a Tokio runtime, on
    /// this interface's runtime otherwise (the way Kotlin and Swift reach it).
    async fn run<T, F>(&self, task: F) -> Result<T, DidCommError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, DidCommError>> + Send + 'static,
    {
        if Handle::try_current().is_ok() {
            task.await
        } else {
            self.runtime()?
                .spawn(task)
                .await
                .map_err(|e| DidCommError::GeneralError {
                    message: e.to_string(),
                })?
        }
    }

    /// Refuses to pack when the device clock is earlier than the moment this library was built.
    ///
    /// A frame carries `expires_time` 30 days after the sender's `created_time`, and the receiver
    /// refuses it on its own clock with no grace, because that expiry is the replay window. A
    /// sender whose clock is more than 30 days behind therefore makes a frame that is expired on
    /// arrival, which the receiver can only drop. The receiver cannot tell that sender from a frame
    /// that really sat in the queue for 30 days, so the check belongs here, where the user can set
    /// the clock and send again. A clock earlier than the build is wrong whatever the date is, so
    /// this never refuses a right clock.
    fn check_clock() -> Result<(), DidCommError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        Self::check_clock_at(now, env!("NAVIA_BUILT_AT").parse().unwrap_or(0))
    }

    fn check_clock_at(now: u64, built_at: u64) -> Result<(), DidCommError> {
        if now < built_at {
            return Err(DidCommError::PackingError {
                message: "The device clock is earlier than the date this app was built, so the \
                          frame would expire before it arrives. Set the date and time right."
                    .to_string(),
            });
        }
        Ok(())
    }

    /// The wire message for a pack of `msg` from `from` to `to`, after the checks both pack
    /// calls share: the body is within `MAX_MESSAGE_SIZE`, `from` and `to` are DIDs, `msg.from`
    /// is `from` or unset, and an empty `msg.to` is `[to]`. A `created_time` stamps the message
    /// with that time and an `expires_time` of `FRAME_TTL_SECS` after it; `None` leaves both for
    /// the packer to fill in from the clock.
    fn wire_message(
        mut msg: DIDCommMessage,
        created_time: Option<u64>,
        from: &str,
        to: &str,
    ) -> Result<navia_didcomm::Message, DidCommError> {
        Self::check_clock()?;
        validate_message_body(&msg.body).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })?;
        Self::check_peer_did(from)?;
        Self::check_peer_did(to)?;
        if msg.from.as_deref().is_some_and(|msg_from| msg_from != from) {
            return Err(DidCommError::ValidationError {
                message: "the message's `from` is not the sender DID".to_string(),
            });
        }
        msg.from = Some(from.to_string());
        if msg.to.is_empty() {
            msg.to.push(to.to_string());
        }

        let message: Message = msg.into();
        let mut wire = message_to_didcomm(&message);
        if let Some(created) = created_time {
            wire.created_time = Some(created);
            wire.expires_time = Some(created.saturating_add(FRAME_TTL_SECS));
        }
        Ok(wire)
    }

    /// The ring token between `own_did` and `peer_did`, for the direction `rings_peer` names: the
    /// token that rings `peer_did` when it is true, the one that rings `own_did` when it is false.
    ///
    /// The private key is read through the secrets resolver packing uses and the peer's key from
    /// its resolved DID document. The key copies and the shared secret are wiped when they go out
    /// of scope.
    async fn ring_token(
        &self,
        own_did: String,
        peer_did: String,
        rings_peer: bool,
    ) -> Result<Zeroizing<[u8; 32]>, DidCommError> {
        Self::check_peer_did(&own_did)?;
        Self::check_peer_did(&peer_did)?;
        let messaging = self.get_messaging()?;

        self.run(async move {
            let secret = AskarSecretsResolver::new(messaging.db.clone())
                .get_secret(&format!("{own_did}#key-2"))
                .await
                .map_err(Self::map_db_error)?
                .ok_or_else(|| DidCommError::PackingError {
                    message: "Key agreement key of the own DID not found in storage".to_string(),
                })?;
            let own_key = x25519_secret(&secret).map_err(Self::map_call_token_error)?;
            drop(secret);

            let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .map_err(|e| DidCommError::GeneralError {
                    message: e.to_string(),
                })?;
            let doc = AskarDIDResolver::new(client)
                .resolve(&peer_did)
                .await
                .map_err(|e| DidCommError::PackingError {
                    message: format!("Peer DID cannot be resolved: {:?}", e.kind()),
                })?
                .ok_or_else(|| DidCommError::PackingError {
                    message: "Peer DID cannot be resolved".to_string(),
                })?;
            let peer_key = first_key_agreement_key(&doc).map_err(Self::map_call_token_error)?;

            let (callee, caller) = if rings_peer {
                (&peer_did, &own_did)
            } else {
                (&own_did, &peer_did)
            };
            derive_token(&own_key, &peer_key, callee, caller).map_err(Self::map_call_token_error)
        })
        .await
    }

    /// Maps a failed ring token derivation to `PackingError`: the keys of the pair cannot make a
    /// token, which is the same class of failure as keys that cannot make a packed frame.
    fn map_call_token_error(err: CallTokenError) -> DidCommError {
        DidCommError::PackingError {
            message: err.to_string(),
        }
    }

    /// Refuses a frame over the socket cap of the mediator (`MAX_FRAME_SIZE`).
    fn check_frame_size(frame: &str) -> Result<(), DidCommError> {
        if frame.len() > MAX_FRAME_SIZE {
            return Err(DidCommError::ValidationError {
                message: ValidationError::SizeExceeded {
                    name: "packed frame".to_string(),
                    max_size: MAX_FRAME_SIZE,
                }
                .to_string(),
            });
        }
        Ok(())
    }

    /// Maps a failed pack to the FFI error it calls for: `NotRoutable` for a recipient whose DID
    /// document names no routing key, `PackingError` for the rest.
    fn map_pack_error(err: navia_messaging::error::Error) -> DidCommError {
        let message = err.to_string();
        match err.kind() {
            ErrorKind::NotRoutable => DidCommError::NotRoutable { message },
            _ => DidCommError::PackingError { message },
        }
    }

    /// Maps a database error to DidCommError::DatabaseError
    fn map_db_error<E: std::fmt::Display>(err: E) -> DidCommError {
        DidCommError::DatabaseError {
            message: err.to_string(),
        }
    }

    /// Maps a failed unpack to the FFI error its classification calls for.
    ///
    /// `UnpackingError` for a frame that can never be unpacked, `DatabaseError`
    /// for a failure a later attempt can get past (see `map_unpacking_error`).
    /// Both unpack branches use it, so they classify the same way.
    fn map_unpack_error(err: navia_messaging::error::Error) -> DidCommError {
        DidCommError::from(map_unpacking_error(err))
    }

    /// Fetches multiple values from storage and converts them to KeyValue objects
    async fn fetch_batch_as_keyvalues(
        messaging: &Arc<DidcommMessaging>,
        category: &str,
        keys: Vec<String>,
    ) -> Result<Vec<KeyValue>, DidCommError> {
        let mut results = Vec::new();
        for key in keys {
            let value = messaging
                .db
                .get(category, &key)
                .await
                .map_err(Self::map_db_error)?;

            if let Some(val) = value {
                results.push(KeyValue {
                    key: key.clone(),
                    value: val,
                    metadata: None,
                });
            }
        }
        Ok(results)
    }
}

/// Smallest salt `derive_key_argon2id` accepts, in bytes.
const ARGON2_MIN_SALT_LEN: usize = 16;
/// Length of the key `derive_key_argon2id` returns, in bytes.
const ARGON2_KEY_LEN: usize = 32;
/// Memory cost bounds `derive_key_argon2id` accepts, in KiB: 64 MiB to 256 MiB. The Android PIN
/// KEK runs at 64 MiB and the backup writer at 128 MiB (64 MiB on a low-RAM device); a caller that
/// asks for less, such as a 32 MiB low-RAM PIN KEK, is refused.
const ARGON2_M_KIB_RANGE: std::ops::RangeInclusive<u32> = 65_536..=262_144;
/// Pass-count bounds `derive_key_argon2id` accepts.
const ARGON2_T_RANGE: std::ops::RangeInclusive<u32> = 3..=10;
/// Lane-count bounds `derive_key_argon2id` accepts.
const ARGON2_P_RANGE: std::ops::RangeInclusive<u32> = 1..=4;

/// The Ed25519 key that `did` signs with, read from its resolved document. `what` names the DID
/// in the error; the DID itself is not in it.
async fn signing_key(did: &str, what: &str) -> Result<[u8; 32], DidCommError> {
    let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .map_err(|e| DidCommError::GeneralError {
            message: e.to_string(),
        })?;
    let doc = AskarDIDResolver::new(client)
        .resolve(did)
        .await
        .map_err(|e| DidCommError::PackingError {
            message: format!("{what} cannot be resolved: {:?}", e.kind()),
        })?
        .ok_or_else(|| DidCommError::PackingError {
            message: format!("{what} cannot be resolved"),
        })?;
    device_list::first_authentication_key(&doc).map_err(map_device_list_error)
}

/// A DID with no usable key is `PackingError`, like the keys of a device list, and everything
/// about the closing itself is `ValidationError`.
fn map_closing_error(err: ClosingError) -> DidCommError {
    match err {
        ClosingError::BadKey => DidCommError::PackingError {
            message: err.to_string(),
        },
        _ => DidCommError::ValidationError {
            message: err.to_string(),
        },
    }
}

/// Derives a 32-byte key from a passphrase with Argon2id (version 0x13).
///
/// The passphrase is consumed and zeroized before this returns, on every path,
/// as are the Argon2 memory blocks. UniFFI's own FFI buffers that carried the
/// arguments across the boundary are not scrubbed by this function. The caller
/// owns the returned key and zeroizes it after use. Error messages name the
/// offending parameter, never the passphrase or the salt.
///
/// # Arguments
///
/// * `passphrase` - Non-empty passphrase bytes (the caller normalizes the text)
/// * `salt` - At least 16 bytes
/// * `m_kib` - Memory cost in KiB, 65536 (64 MiB) to 262144
/// * `t` - Number of passes, 3 to 10
/// * `p` - Number of lanes, 1 to 4
///
/// # Errors
///
/// - `ValidationError`: empty passphrase, salt under 16 bytes, or a cost
///   parameter out of range
/// - `GeneralError`: the memory could not be allocated, or the derivation failed
#[uniffi::export]
pub fn derive_key_argon2id(
    passphrase: Vec<u8>,
    salt: Vec<u8>,
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<Vec<u8>, DidCommError> {
    let passphrase = Zeroizing::new(passphrase);
    argon2id_derive(&passphrase, &salt, m_kib, t, p)
}

fn argon2id_derive(
    passphrase: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<Vec<u8>, DidCommError> {
    use argon2::{Algorithm, Argon2, Block, Params, Version};

    let invalid = |message: &str| DidCommError::ValidationError {
        message: message.to_string(),
    };
    if passphrase.is_empty() {
        return Err(invalid("passphrase is empty"));
    }
    if salt.len() < ARGON2_MIN_SALT_LEN {
        return Err(invalid("salt is shorter than 16 bytes"));
    }
    if !ARGON2_M_KIB_RANGE.contains(&m_kib) {
        return Err(invalid("memory cost is outside 65536..=262144 KiB"));
    }
    if !ARGON2_T_RANGE.contains(&t) {
        return Err(invalid("pass count is outside 3..=10"));
    }
    if !ARGON2_P_RANGE.contains(&p) {
        return Err(invalid("lane count is outside 1..=4"));
    }

    let general = |message: &str| DidCommError::GeneralError {
        message: message.to_string(),
    };
    let params = Params::new(m_kib, t, p, Some(ARGON2_KEY_LEN))
        .map_err(|_| general("invalid Argon2 parameters"))?;

    // Allocate the blocks fallibly: a phone short of memory gets an error, not an abort.
    let block_count = params.block_count();
    let mut blocks: Vec<Block> = Vec::new();
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| general("not enough memory for Argon2id"))?;
    blocks.resize(block_count, Block::default());
    let mut blocks = Zeroizing::new(blocks);

    let mut key = Zeroizing::new(vec![0u8; ARGON2_KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase, salt, &mut key, blocks.as_mut_slice())
        .map_err(|_| general("Argon2id derivation failed"))?;
    Ok(std::mem::take(&mut *key))
}

impl DidComInterface {
    async fn import_entries_inner(
        &self,
        category: &str,
        entries: &mut [RawEntry],
    ) -> Result<(), DidCommError> {
        entries
            .iter()
            .try_for_each(|entry| Self::check_entry_name(&entry.key))?;
        let messaging = self.get_messaging()?;
        let category = category.to_string();
        let items: Vec<(String, Zeroizing<Vec<u8>>)> = entries
            .iter_mut()
            .map(|e| (e.key.clone(), e.value.take()))
            .collect();
        let run = async move {
            for (key, value) in items.iter() {
                messaging
                    .db
                    .insert_entry(&category, key, value)
                    .await
                    .map_err(Self::map_db_error)?;
            }
            Ok(())
        };
        self.run(run).await
    }
}

#[uniffi::export]
impl DidComInterface {
    /// Creates a new `DidComInterface` instance.
    ///
    /// # Arguments
    ///
    /// * `_path` - Database path (currently unused, kept for API compatibility)
    ///
    /// # Returns
    ///
    /// A new instance with an uninitialized messaging handler. You must call
    /// `open` before using any other methods. The async runtime is built by the first call
    /// that needs it, so this constructor cannot fail; a runtime that cannot start fails that
    /// call with `DidCommError::GeneralError`.
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// let interface = DidComInterface::new("/path/to/db".to_string());
    /// ```
    #[uniffi::constructor]
    pub fn new(_path: String) -> Self {
        Self {
            didcomm_messaging: RwLock::new(None),
            runtime: OnceCell::new(),
        }
    }

    /// Initializes the DIDComm interface with a secure database.
    ///
    /// This method must be called before any other operations. It sets up:
    /// - An encrypted Askar database for storing DIDs and keys
    /// - A DID resolver client for looking up external DIDs
    /// - The internal messaging handler
    ///
    /// # Arguments
    ///
    /// * `path` - File path where the encrypted database will be stored
    /// * `seed` - Exactly 32 bytes for database encryption (31 or 33 are refused). This should be:
    ///   - Cryptographically secure (e.g., from Android Keystore)
    ///   - Consistent across app launches
    ///   - Unique per installation
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if the seed is not exactly 32 bytes. The seed is
    /// wiped on every path, this one included.
    ///
    /// Returns `DidCommError::DatabaseError` if:
    /// - Database creation fails
    /// - The store key cannot be derived from the seed
    /// - File system permissions are not enough
    ///
    /// Returns `DidCommError::GeneralError` if:
    /// - DID resolver client initialization fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let interface = DidComInterface::new("/data/navia.db".to_string());
    /// let seed = generate_secure_seed(); // Your secure seed generation
    /// interface.open("/data/navia.db".to_string(), seed).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn open(&self, path: String, seed: Vec<u8>) -> Result<(), DidCommError> {
        // The seed is wiped when it drops, on every path out of here
        let seed = Zeroizing::new(seed);
        validate_seed(&seed).map_err(|e| DidCommError::ValidationError {
            message: e.to_string(),
        })?;

        let not_open = self
            .didcomm_messaging
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none();
        if not_open {
            let store_key = generate_raw_store_key(Some(&seed)).map_err(Self::map_db_error)?;
            drop(seed);

            let (db, client) = if Handle::try_current().is_ok() {
                let db = AskarDB::provision_sqlite(&path, store_key)
                    .await
                    .map_err(Self::map_db_error)?;

                let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                    .await
                    .map_err(|e| DidCommError::GeneralError {
                        message: e.to_string(),
                    })?;

                (db, client)
            } else {
                let runtime = self.runtime()?;
                let path_clone = path.clone();

                let handle = runtime.spawn(async move {
                    let db = AskarDB::provision_sqlite(&path_clone, store_key)
                        .await
                        .map_err(|e| crate::error::NaviaError::External(e.to_string()))?;
                    let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                        .await
                        .map_err(|e| crate::error::NaviaError::External(e.to_string()))?;
                    Ok::<_, crate::error::NaviaError>((db, client))
                });

                handle
                    .await
                    .map_err(|e| DidCommError::GeneralError {
                        message: e.to_string(),
                    })?
                    .map_err(Self::map_db_error)?
            };

            let messaging = Arc::new(DidcommMessaging::new(Arc::new(db), client));

            self.didcomm_messaging
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .replace(messaging);
        }
        Ok(())
    }

    /// Unpacks (decrypts) a DIDComm frame and returns its message, only when the sender is proven.
    ///
    /// The frame is whatever the mediator delivered: the attachment of a forward sealed by
    /// `pack_routed`, or a frame `pack_direct` made. Unpacking
    /// 1. decrypts the envelope (anoncrypt, then the authcrypt inside it, or authcrypt alone),
    /// 2. resolves the sender's DID and proves the sender: an authcrypt layer is there, `from` is
    ///    set and is the DID of the key that authcrypted the frame (and of the signer, if the
    ///    frame is also signed),
    /// 3. checks the time fields: `created_time` and `expires_time` are both present,
    ///    `expires_time` is in the future and `created_time` is at most 24 hours ahead,
    /// 4. removes the `pad` member and checks that the padded plaintext is on the size ladder: a
    ///    frame from a packer that did not pad is `Malformed`.
    ///
    /// A frame that is not proven or not current is an error, never a message with a flag: no
    /// caller reads the `from` of an unproven frame. A signature never proves a sender.
    ///
    /// # Arguments
    ///
    /// * `msg` - The DIDComm frame as a JSON string
    ///
    /// # Returns
    ///
    /// An `UnpackedMessage` containing:
    /// - `id`: Message identifier
    /// - `msg_type`: Protocol message type
    /// - `body`: Message body text. A JSON-string body comes back verbatim as
    ///   plain text; an object, array, number, bool or null body comes back as
    ///   its compact JSON text (see `ffi::conversions` for the body rule)
    /// - `from`: The proven sender DID
    /// - `to`: List of recipient DIDs
    /// - `created_time`, `expires_time`: Seconds since the Unix epoch
    /// - `channel`: always `Channel::Bare`; `unpack` opens no ratchet layer
    ///
    /// # Errors
    ///
    /// - `DidCommError::SenderNotProven` when the sender is not proven: the frame is plaintext, a
    ///   bare signed message, an anoncrypt envelope around a message that is not authcrypted, an
    ///   authcrypt message without `from`, or one whose `from` is another DID than the DID of the
    ///   key that authcrypted it or signed it. Permanent: a redelivery fails the same way, so a
    ///   consumer can acknowledge the frame and drop it.
    /// - `DidCommError::Expired` when `expires_time` has passed on this device's clock. The frame
    ///   is dropped by design, with no grace past `expires_time`: that expiry is the replay
    ///   window, and a frame that really waited 30 days in the mediator's queue looks the same as
    ///   one from a sender whose clock is 30 days behind. The clock decides: a device whose
    ///   clock is set ahead expires every frame, so count and log the drop, and do not show it
    ///   as a message. `pack_direct` and `pack_routed` refuse a sender clock earlier than the
    ///   library's build, so the sender hears about that case.
    /// - `DidCommError::NotYetValid` when `created_time` is more than 24 hours ahead of this
    ///   device's clock. It unpacks once the clock catches up (the sender's clock may be ahead, or
    ///   this device's behind), so leave the frame for redelivery, with a cap per frame, rather
    ///   than acknowledging it.
    /// - `DidCommError::UnpackingError` when the frame itself can never be unpacked, so a
    ///   redelivery fails the same way and a consumer can acknowledge the frame to the mediator.
    ///   Its message names the cause (see the list after this one).
    /// - `DidCommError::DatabaseError` when the store, I/O or DID resolution
    ///   failed; a later attempt can succeed, so leave the frame for redelivery.
    ///   Three other causes land here, because their kind cannot be told apart
    ///   from such a failure: a DID the frame names that does not resolve
    ///   (`DIDNotResolved`), such as the sender's or signer's; a key the frame
    ///   names that its DID document does not list (`DIDUrlNotFound`); and a
    ///   navia-didcomm `InvalidState`, which it keeps for its own library
    ///   errors. The first two are faults of the frame and fail the same way on
    ///   every redelivery, so cap redeliveries per frame (the stored payload with
    ///   the mediator's `delivery_id` left out, since the mediator mints a new
    ///   `delivery_id` for every delivery) rather than retrying a
    ///   `DatabaseError` forever.
    /// - `DidCommError::GeneralError` when the interface is not open or the
    ///   runtime task fails.
    ///
    /// An `UnpackingError` message starts with one of these:
    ///
    /// - `Malformed message: `: not a well-formed JWE/JWS/JWM, or its
    ///   encryption or signature does not verify (sender and recipient keys on
    ///   different curves included); truncated JSON in the frame or its
    ///   protected header (an empty frame included); an anoncrypt envelope that
    ///   carries `apu` or is addressed to other keys than the authcrypt inside
    ///   it; an authcrypt tag longer than 124 bytes; a signature or
    ///   `from_prior` `alg` that does not match the signer's or issuer's key
    ///   type; a sender or signer key, or a recipient secret in this store,
    ///   that cannot be decoded; a message with a proven sender that lacks
    ///   `created_time` or `expires_time`; a `from_prior` whose `iss` or `sub`
    ///   does not belong to the frame.
    /// - `No matching recipient key found: `: addressed to keys this store does
    ///   not hold, or a recipient key removed while the frame is unpacked.
    /// - `Decryption failed: `: a crypto algorithm or key agreement method this
    ///   build does not support, including a sender verification method of a
    ///   type the DID resolver does not support and a signer or `from_prior`
    ///   issuer key of a type navia-didcomm does not support.
    /// - `Invalid message format: `: an argument navia-didcomm rejects, such as
    ///   multibase key material without the `z` prefix or with an unknown or
    ///   wrong multicodec prefix.
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let frame = receive_frame(); // Your message receiving logic
    /// let message = interface.unpack(frame).await?;
    ///
    /// println!("Received message type: {}", message.msg_type);
    /// println!("From (proven): {}", message.from);
    /// println!("Body: {}", message.body);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn unpack(&self, msg: String) -> Result<UnpackedMessage, DidCommError> {
        let messaging = self.get_messaging()?;

        self.run(async move {
            let (message, metadata) = messaging
                .unpack_proven(&msg)
                .await
                .map_err(Self::map_unpack_error)?;

            // Check the proof again where the sender and the times leave their options
            UnpackedMessage::from_unpacked(message, &metadata).map_err(DidCommError::from)
        })
        .await
    }

    /// Packs (encrypts) a message directly for `to`, with no forward and no mediator routing.
    ///
    /// The message is authcrypted from `from` to `to` and goes to the recipient as it is, even
    /// when the recipient's DID document names routing keys. Use it for a party the app talks to
    /// directly: the mediator (AUTH, ACK, control and advertise frames). Nothing is signed.
    ///
    /// `created_time` is set to now and `expires_time` to 30 days after: the receiver refuses a
    /// frame without both.
    ///
    /// # Arguments
    ///
    /// * `msg` - The message to encrypt, containing:
    ///   - `id`: Unique message identifier
    ///   - `msg_type`: Protocol identifier (e.g., `https://example.org/protocols/1.0/message`)
    ///   - `body`: Message content. Text whose first non-whitespace char is `{`
    ///     or `[` and that parses as JSON travels as that object or array; any
    ///     other text travels as a JSON string
    ///   - `from`: Unset or the `from` argument
    ///   - `to`: Empty, or the recipient list the plaintext names
    ///   - `created_time`: Unset to stamp the device clock, or the time to stamp instead; the frame
    ///     then expires 30 days after it. It has to pass the bounds `unpack` applies, so one more
    ///     than 24 hours ahead of the clock is refused as `PackingError`
    /// * `from` - Sender's DID (must have keys in storage)
    /// * `to` - The recipient's DID (resolved to fetch its encryption key)
    ///
    /// # Returns
    ///
    /// The encrypted DIDComm frame as a JSON string, ready to send to `to`.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::PackingError` when the device clock is earlier than the date this
    /// library was built: the frame would carry an `expires_time` that has passed for the
    /// receiver, which drops it. Nothing is packed.
    ///
    /// Returns `DidCommError::ValidationError` if the body is over the size cap, `from` or `to` is
    /// not a well-formed DID (see `validate_did`) or has a `#fragment`, the message's `from` is
    /// another DID than `from`, the message has a `pad` member of its own, or the packed frame is
    /// over 4 MiB, the largest frame the mediator takes (JSON escaping, the padding and the
    /// encryption layers grow a body, so one under the body cap can reach it).
    ///
    /// Returns `DidCommError::PackingError` if:
    /// - Sender keys not found in storage
    /// - Recipient DID cannot be resolved
    /// - Encryption fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::{DidComInterface, DIDCommMessage};
    /// # async fn example(interface: &DidComInterface, message: DIDCommMessage) -> Result<(), Box<dyn std::error::Error>> {
    /// let frame = interface.pack_direct(
    ///     message,
    ///     "did:peer:my-did".to_string(),
    ///     "did:peer:the-mediator".to_string()
    /// ).await?;
    ///
    /// // Send the frame to the mediator it is addressed to
    /// send_to_mediator(frame);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn pack_direct(
        &self,
        msg: DIDCommMessage,
        from: String,
        to: String,
    ) -> Result<String, DidCommError> {
        let created_time = msg.created_time;
        let didcomm_msg = Self::wire_message(msg, created_time, &from, &to)?;

        let messaging = self.get_messaging()?;
        let (task_from, task_to) = (from.clone(), to.clone());

        let frame = self
            .run(async move {
                messaging
                    .pack_direct(&didcomm_msg, &task_to, &task_from)
                    .await
                    .map_err(Self::map_pack_error)
            })
            .await?;
        Self::check_frame_size(&frame)?;
        Ok(frame)
    }

    /// The token that rings `peer_did`, derived from the key agreement keys of the pair.
    ///
    /// Both DIDs are pairwise DIDs of this library. The token is the HKDF-SHA-256 of the static
    /// X25519 secret that `own_did` and `peer_did` share (the `#key-2` secret of `own_did` against
    /// the first key agreement key of `peer_did`), with the salt `navia/call-token/1` and the info
    /// `peer_did || 0x00 || own_did`, 32 bytes long. The caller presents it to the mediator to ring
    /// `peer_did`, which gave the mediator only its hash (`call_verifier`), so the mediator cannot
    /// tell which DID of the caller is ringing. The token is a bearer secret: keep it in memory,
    /// send it only inside the control frame to the mediator, and never log it. The shared secret
    /// never leaves the library and its value is wiped on drop; the returned bytes are the
    /// caller's to wipe.
    ///
    /// # Arguments
    ///
    /// * `own_did` - The caller's DID. Its `#key-2` secret must be in storage.
    /// * `peer_did` - The DID to ring. It is resolved to read its first key agreement key; only
    ///   `did:peer` and `did:key` resolve.
    ///
    /// # Returns
    ///
    /// The 32-byte token. The same call with the same pair gives the same bytes on every device.
    /// `call_token(a, b)` differs from `call_token(b, a)`.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `own_did` or `peer_did` is not a well-formed DID
    /// or has a `#fragment`.
    ///
    /// Returns `DidCommError::GeneralError` if the store was never opened (`"Not initialized"`),
    /// the DID resolver cannot start or the async runtime cannot run the call.
    ///
    /// Returns `DidCommError::DatabaseError` if the store cannot be read, or the stored secret is
    /// not a valid secret.
    ///
    /// Returns `DidCommError::PackingError` if:
    /// - the `#key-2` secret of `own_did` is not in storage, or is not an X25519 key
    /// - `peer_did` cannot be resolved
    /// - `peer_did` has no X25519 key agreement key
    /// - the peer key is a low-order point, so the shared secret is all zeros
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let token = interface.call_token(
    ///     "did:peer:my-did".to_string(),
    ///     "did:peer:their-did".to_string(),
    /// ).await?;
    /// assert_eq!(token.len(), 32);
    /// // Base64url without padding, inside the call-relay frame to the mediator
    /// # Ok(())
    /// # }
    /// ```
    pub async fn call_token(
        &self,
        own_did: String,
        peer_did: String,
    ) -> Result<Vec<u8>, DidCommError> {
        let token = self.ring_token(own_did, peer_did, true).await?;
        Ok(token.to_vec())
    }

    /// The verifier of the token that rings `own_did`: what `own_did` gives the mediator so that
    /// `peer_did` can ring it.
    ///
    /// It is `SHA-256("navia/call-verifier/1" || token)`, where `token` is the token `peer_did`
    /// derives with `call_token(peer_did, own_did)`: the HKDF-SHA-256 of the static X25519 secret
    /// of the pair with the info `own_did || 0x00 || peer_did`. The mediator holds only this hash,
    /// so it can check a token without being able to make one. So `call_token(a, b)` hashes to
    /// `call_verifier(b, a)`. The shared secret and the token buffers are wiped on drop.
    ///
    /// # Arguments
    ///
    /// * `own_did` - The callee's DID, the one that is rung. Its `#key-2` secret must be in
    ///   storage.
    /// * `peer_did` - The DID that may ring `own_did`. It is resolved to read its first key
    ///   agreement key; only `did:peer` and `did:key` resolve.
    ///
    /// # Returns
    ///
    /// The 32-byte verifier. Not a secret, but it names the pair to the mediator as a stable
    /// value: send it only in the advertise or `call-auth` frame to the mediator.
    ///
    /// # Errors
    ///
    /// As for `call_token`.
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let verifier = interface.call_verifier(
    ///     "did:peer:my-did".to_string(),
    ///     "did:peer:their-did".to_string(),
    /// ).await?;
    /// assert_eq!(verifier.len(), 32);
    /// // Base64url without padding, as `call_auth` in the advertise frame
    /// # Ok(())
    /// # }
    /// ```
    pub async fn call_verifier(
        &self,
        own_did: String,
        peer_did: String,
    ) -> Result<Vec<u8>, DidCommError> {
        let token = self.ring_token(own_did, peer_did, false).await?;
        Ok(verifier_of(&token).to_vec())
    }

    /// Signs the device list of `root_did` with the root's own Ed25519 key.
    ///
    /// `root_did` is the DID a contact already pinned for this person (a pairwise or group DID);
    /// its `#key-1` secret must be in storage, which is so only on the main device. The list
    /// names the linked devices only. The blob is `"NYXD" || 0x01 || u32 version || u16 len ||
    /// root DID || u8 n || n x (u16 len || device DID || ik[32]) || sig[64]`, and the signature is
    /// `Ed25519(#key-1, "nyx-devices/v1" || 0x00 || every byte before it)`.
    ///
    /// # Arguments
    ///
    /// * `root_did` - The signing DID. It is not in `devices`.
    /// * `version` - Higher than the version last signed for this root.
    /// * `devices` - At most four linked devices, each with a distinct DID and a 32-byte
    ///   identity key.
    ///
    /// # Returns
    ///
    /// The blob. Send it base64url in the `list` of a `navia/1.0/devices` body, and its tag
    /// (`device_list_tag`) as `dl`.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `root_did` or a device DID is not a well-formed
    /// DID or has a `#fragment`, a device DID is the root or repeats, an identity key is not 32
    /// bytes, or there are more than four devices.
    ///
    /// Returns `DidCommError::GeneralError` if the store was never opened (`"Not initialized"`).
    ///
    /// Returns `DidCommError::DatabaseError` if the store cannot be read.
    ///
    /// Returns `DidCommError::PackingError` if the `#key-1` secret of `root_did` is not in
    /// storage or is not an Ed25519 key.
    pub async fn sign_device_list(
        &self,
        root_did: String,
        version: u32,
        devices: Vec<LinkedDevice>,
    ) -> Result<Vec<u8>, DidCommError> {
        Self::check_peer_did(&root_did)?;
        let messaging = self.get_messaging()?;
        let devices = devices
            .into_iter()
            .map(LinkedDevice::into_device)
            .collect::<Result<Vec<_>, _>>()?;

        self.run(async move {
            let secret = AskarSecretsResolver::new(messaging.db.clone())
                .get_secret(&format!("{root_did}#key-1"))
                .await
                .map_err(Self::map_db_error)?
                .ok_or_else(|| DidCommError::PackingError {
                    message: "Signing key of the root DID not found in storage".to_string(),
                })?;
            let key = device_list::ed25519_secret(&secret).map_err(map_device_list_error)?;
            drop(secret);
            let list = DeviceList {
                version,
                root_did,
                devices,
            };
            device_list::sign(&list, &key).map_err(map_device_list_error)
        })
        .await
    }

    /// Checks a signed device list against the key of the root DID it names.
    ///
    /// The root's `#key-1` public key is read from its resolved DID document (a `did:peer:2`
    /// carries it, so nothing leaves the device). Nothing is stored: whether the root is one
    /// this device has pinned, whether the version is higher than the stored one and whether a
    /// device DID is unused and not retired are the caller's checks, made after this one passes.
    ///
    /// # Arguments
    ///
    /// * `blob` - The signed list.
    /// * `expected_root` - The root DID the caller pinned for this contact or group member. A list
    ///   that names any other root is refused before its signature is checked.
    ///
    /// # Returns
    ///
    /// The list with its tag.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if the list names a root other than
    /// `expected_root`, the blob is truncated, has bytes left over,
    /// names more than four linked devices, holds a DID that is not well formed, a device that is
    /// the root or repeats, or a signature that does not verify.
    ///
    /// Returns `DidCommError::GeneralError` if the DID resolver cannot start.
    ///
    /// Returns `DidCommError::PackingError` if the root cannot be resolved or has no Ed25519
    /// authentication key.
    pub async fn verify_device_list(
        &self,
        blob: Vec<u8>,
        expected_root: String,
    ) -> Result<VerifiedDeviceList, DidCommError> {
        let root_did = device_list::root_of(&blob).map_err(map_device_list_error)?;
        if root_did != expected_root {
            return Err(DidCommError::ValidationError {
                message: "the device list names another root".to_string(),
            });
        }
        Self::check_peer_did(&root_did)?;

        self.run(async move {
            let root_key = signing_key(&root_did, "Root DID").await?;
            let list = device_list::verify(&blob, &root_key).map_err(map_device_list_error)?;
            Ok(VerifiedDeviceList {
                version: list.version,
                root_did: list.root_did,
                devices: list.devices.into_iter().map(LinkedDevice::from).collect(),
                tag: device_list::tag_b64url(&blob),
            })
        })
        .await
    }

    /// Signs the closing of `did` with the DID's own Ed25519 key (`#key-1`).
    ///
    /// A closing says that `did` is closed for ever, and a mediator that is handed one refuses
    /// the DID from then on. It does not expire and cannot be taken back, so keep it as you keep
    /// a key: whoever holds it can close that one DID, and nothing else. The blob is `"NYXC" ||
    /// 0x01 || u16 len || DID || sig[64]`, and the signature is `Ed25519(#key-1, "nyx-close/v1"
    /// || 0x00 || every byte before it)`. The same DID gives the same blob every time.
    ///
    /// # Arguments
    ///
    /// * `did` - The DID to close, a `did:peer:2` whose keys are in storage.
    ///
    /// # Returns
    ///
    /// The blob.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `did` is not a well-formed `did:peer:2` or has
    /// a `#fragment`.
    ///
    /// Returns `DidCommError::GeneralError` if the store was never opened (`"Not initialized"`).
    ///
    /// Returns `DidCommError::DatabaseError` if the store cannot be read.
    ///
    /// Returns `DidCommError::PackingError` if the `#key-1` secret of `did` is not in storage or
    /// is not an Ed25519 key.
    pub async fn sign_did_closing(&self, did: String) -> Result<Vec<u8>, DidCommError> {
        closing::check_did(&did).map_err(map_closing_error)?;
        let messaging = self.get_messaging()?;

        self.run(async move {
            let secret = AskarSecretsResolver::new(messaging.db.clone())
                .get_secret(&format!("{did}#key-1"))
                .await
                .map_err(Self::map_db_error)?
                .ok_or_else(|| DidCommError::PackingError {
                    message: "Signing key of the DID not found in storage".to_string(),
                })?;
            let key = device_list::ed25519_secret(&secret).map_err(map_device_list_error)?;
            drop(secret);
            closing::sign(&did, &key).map_err(map_closing_error)
        })
        .await
    }

    /// Checks a closing against the key of the DID it names and returns that DID.
    ///
    /// The key is read from the resolved DID document (a `did:peer:2` carries it, so nothing
    /// leaves the device). Nothing is stored, and whose DID it is stays the caller's check.
    ///
    /// # Arguments
    ///
    /// * `blob` - The closing.
    ///
    /// # Returns
    ///
    /// The DID that the closing closes.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if the blob is truncated, has bytes left over,
    /// holds a DID that is not a well-formed `did:peer:2`, or a signature that does not verify.
    ///
    /// Returns `DidCommError::GeneralError` if the DID resolver cannot start.
    ///
    /// Returns `DidCommError::PackingError` if the DID cannot be resolved or has no Ed25519
    /// authentication key.
    pub async fn verify_did_closing(&self, blob: Vec<u8>) -> Result<String, DidCommError> {
        let did = closing::did_of(&blob).map_err(map_closing_error)?;

        self.run(async move {
            let key = signing_key(&did, "DID").await?;
            closing::verify(&blob, &key).map_err(map_closing_error)
        })
        .await
    }

    /// Packs (encrypts) a message for a peer as a sealed-sender frame for the peer's mediator.
    ///
    /// The message is authcrypted from `from` to `to`, that frame is anoncrypted to `to` again,
    /// and the result travels as the attachment of a `routing/2.0/forward` anoncrypted to the
    /// routing key in `to`'s DID document. The mediator that opens the forward finds no sender in
    /// it, and nothing is signed. The recipient's DID document names its mediator: the service
    /// uri is the mediator's origin and the routing key is its DID, exactly one.
    ///
    /// `created_time` is set to now and `expires_time` to 30 days after: the receiver refuses a
    /// frame without both.
    ///
    /// # Arguments
    ///
    /// * `msg`, `from`, `to` - As for `pack_direct`. `to` is the recipient's DID, not the
    ///   mediator's: no mediator DID is passed anywhere.
    ///
    /// # Returns
    ///
    /// A `PackedFrame`:
    /// - `frame`: the forward, a JSON string, to send to the mediator
    /// - `ack_id`: the id of the forward; the mediator answers with an ACK or a NACK that names it
    /// - `service_endpoint`: the service uri of the recipient's DID document, the mediator to send
    ///   `frame` to. A client sends on its own socket only when it is its own mediator.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` as `pack_direct` does.
    ///
    /// Returns `DidCommError::NotRoutable` if the recipient's DID document names no routing key
    /// or no service, so no mediator can take the frame.
    ///
    /// Returns `DidCommError::PackingError` if:
    /// - Sender keys not found in storage
    /// - Recipient or mediator DID cannot be resolved
    /// - The recipient names more than one routing key
    /// - Encryption fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::{DidComInterface, DIDCommMessage};
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let message = DIDCommMessage {
    ///     created_time: None,
    ///     id: "msg-123".to_string(),
    ///     msg_type: "https://didcomm.org/basicmessage/2.0/message".to_string(),
    ///     body: r#"{"content": "Hello!"}"#.to_string(),
    ///     from: Some("did:peer:my-did".to_string()),
    ///     to: vec!["did:peer:their-did".to_string()],
    /// };
    ///
    /// let packed = interface.pack_routed(
    ///     message,
    ///     "did:peer:my-did".to_string(),
    ///     "did:peer:their-did".to_string()
    /// ).await?;
    ///
    /// // Send packed.frame to the mediator at packed.service_endpoint, then wait for the
    /// // ACK or NACK of packed.ack_id
    /// send_to_mediator(packed.frame);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn pack_routed(
        &self,
        msg: DIDCommMessage,
        from: String,
        to: String,
    ) -> Result<PackedFrame, DidCommError> {
        let didcomm_msg = Self::wire_message(msg, None, &from, &to)?;

        let messaging = self.get_messaging()?;
        let (task_from, task_to) = (from.clone(), to.clone());

        let packed = self
            .run(async move {
                messaging
                    .pack_routed(&didcomm_msg, &task_to, &task_from)
                    .await
                    .map_err(Self::map_pack_error)
            })
            .await?;
        Self::check_frame_size(&packed.frame)?;
        Ok(PackedFrame {
            frame: packed.frame,
            ack_id: packed.ack_id,
            service_endpoint: packed.service_endpoint,
        })
    }

    /// Generates a new peer DID with associated encryption and signing keys.
    ///
    /// Creates a DID using the did:peer method, which includes:
    /// - An Ed25519 key for signing (authentication)
    /// - An X25519 key for key agreement
    /// - Service endpoint for message routing
    ///
    /// The generated keys are automatically stored in the encrypted database.
    ///
    /// # Arguments
    ///
    /// * `uri` - Service endpoint URI where this DID can receive messages
    ///   (e.g., `https://example.com/didcomm`)
    /// * `routing_keys` - Optional mediator DIDs for message forwarding.
    ///   Use an empty vector for direct messaging.
    ///
    /// # Returns
    ///
    /// The generated DID string (e.g., "did:peer:1zQm...")
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `uri` is not an `http://` or `https://`
    /// URI of at most 2048 characters, or a routing key is not a well-formed DID (see
    /// `validate_did`). Nothing is generated or stored then.
    ///
    /// Returns `DidCommError::DidGenerationError` if:
    /// - Key generation fails
    /// - Database storage fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// // Generate DID for direct messaging
    /// let my_did = interface.generate_did(
    ///     "https://myserver.com/didcomm".to_string(),
    ///     vec![]
    /// ).await?;
    ///
    /// // Generate DID with mediator routing
    /// let routed_did = interface.generate_did(
    ///     "https://mediator.com/forward".to_string(),
    ///     vec!["did:peer:mediator123".to_string()]
    /// ).await?;
    ///
    /// println!("Generated DID: {}", my_did);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn generate_did(
        &self,
        uri: String,
        routing_keys: Vec<String>,
    ) -> Result<String, DidCommError> {
        Self::check_uri(&uri)?;
        routing_keys
            .iter()
            .try_for_each(|did| Self::check_did(did))?;

        let messaging = self.get_messaging()?;

        self.run(async move {
            messaging
                .generate_did(uri, routing_keys)
                .await
                .map_err(|e| DidCommError::DidGenerationError {
                    message: e.to_string(),
                })
        })
        .await
    }

    /// Stores a value in the encrypted database.
    ///
    /// Data is organized by category and name for efficient retrieval.
    /// All data is encrypted at rest using the database seed.
    ///
    /// # Arguments
    ///
    /// * `category` - Category for grouping related data (e.g., "contacts", "settings")
    /// * `name` - Unique identifier within the category
    /// * `value` - Data to store (any string value)
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::DatabaseError` if storage fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// // Store user preferences
    /// interface.insert(
    ///     "settings".to_string(),
    ///     "theme".to_string(),
    ///     "dark".to_string()
    /// ).await?;
    ///
    /// // Store contact information
    /// interface.insert(
    ///     "contacts".to_string(),
    ///     "alice".to_string(),
    ///     r#"{"did": "did:peer:alice123", "name": "Alice"}"#.to_string()
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn insert(
        &self,
        category: String,
        name: String,
        value: String,
    ) -> Result<(), DidCommError> {
        Self::check_category(&category)?;
        Self::check_key(&name)?;

        let messaging = self.get_messaging()?;

        self.run(async move {
            messaging
                .db
                .insert(&category, &name, &value)
                .await
                .map_err(Self::map_db_error)
        })
        .await
    }

    /// Retrieves a value from the encrypted database.
    ///
    /// # Arguments
    ///
    /// * `category` - Category where the data is stored
    /// * `name` - Identifier of the data to retrieve
    ///
    /// # Returns
    ///
    /// The stored value or empty string if not found
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::DatabaseError` if retrieval fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let theme = interface.get(
    ///     "settings".to_string(),
    ///     "theme".to_string()
    /// ).await?;
    ///
    /// if !theme.is_empty() {
    ///     println!("Current theme: {}", theme);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get(&self, category: String, name: String) -> Result<String, DidCommError> {
        Self::check_category(&category)?;
        Self::check_key(&name)?;

        let messaging = self.get_messaging()?;

        self.run(async move {
            let value = messaging
                .db
                .get(&category, &name)
                .await
                .map_err(Self::map_db_error)?;
            Ok(value.unwrap_or_default())
        })
        .await
    }

    /// Removes a value from the encrypted database.
    ///
    /// # Arguments
    ///
    /// * `category` - Category containing the data
    /// * `name` - Identifier of the data to remove
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `category` is not a valid category name, or
    /// `name` is empty or has a control character. `name` is not held to the key rules of
    /// `insert`: the `secret` category holds entries named `<did>#key-1`, and `remove` deletes
    /// them.
    ///
    /// Returns `DidCommError::DatabaseError` if removal fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// interface.remove(
    ///     "contacts".to_string(),
    ///     "alice".to_string()
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn remove(&self, category: String, name: String) -> Result<(), DidCommError> {
        Self::check_category(&category)?;
        Self::check_entry_name(&name)?;
        let messaging = self.get_messaging()?;

        self.run(async move {
            messaging
                .db
                .remove(&category, &name)
                .await
                .map_err(Self::map_db_error)
        })
        .await
    }

    /// Updates an existing value in the encrypted database.
    ///
    /// # Arguments
    ///
    /// * `category` - Category containing the data
    /// * `name` - Identifier of the data to update
    /// * `value` - New value to store
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `category` or `name` is invalid, as for
    /// `insert`.
    ///
    /// Returns `DidCommError::DatabaseError` if the update fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// interface.update(
    ///     "settings".to_string(),
    ///     "theme".to_string(),
    ///     "light".to_string()
    /// ).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn update(
        &self,
        category: String,
        name: String,
        value: String,
    ) -> Result<(), DidCommError> {
        Self::check_category(&category)?;
        Self::check_key(&name)?;
        let messaging = self.get_messaging()?;

        self.run(async move {
            messaging
                .db
                .update(&category, &name, &value)
                .await
                .map_err(Self::map_db_error)
        })
        .await
    }

    /// Inserts multiple values in a single transaction for better performance.
    ///
    /// Use this method when you need to store multiple related items to avoid
    /// the overhead of individual transactions.
    ///
    /// # Arguments
    ///
    /// * `category` - Category for all items
    /// * `items` - Vector of key-value pairs to insert
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `category` or any key is invalid, as for
    /// `insert`. Every key is checked before the first insert, so nothing is stored then.
    ///
    /// Returns `DidCommError::DatabaseError` if any insertion fails.
    /// Note: Insertions are not atomic - some items may be inserted before failure.
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::{DidComInterface, KeyValue};
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let contacts = vec![
    ///     KeyValue {
    ///         key: "alice".to_string(),
    ///         value: r#"{"did": "did:peer:alice"}"#.to_string(),
    ///         metadata: None,
    ///     },
    ///     KeyValue {
    ///         key: "bob".to_string(),
    ///         value: r#"{"did": "did:peer:bob"}"#.to_string(),
    ///         metadata: None,
    ///     },
    /// ];
    ///
    /// interface.insert_batch("contacts".to_string(), contacts).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn insert_batch(
        &self,
        category: String,
        items: Vec<KeyValue>,
    ) -> Result<(), DidCommError> {
        Self::check_category(&category)?;
        // Every key is checked before the first insert, so a bad one leaves nothing half-written
        items
            .iter()
            .try_for_each(|item| Self::check_key(&item.key))?;
        let messaging = self.get_messaging()?;

        self.run(async move {
            for item in items {
                messaging
                    .db
                    .insert(&category, &item.key, &item.value)
                    .await
                    .map_err(Self::map_db_error)?;
            }
            Ok(())
        })
        .await
    }

    /// Retrieves multiple values in a single operation for better performance.
    ///
    /// # Arguments
    ///
    /// * `category` - Category to search in
    /// * `keys` - List of identifiers to retrieve
    ///
    /// # Returns
    ///
    /// Vector of `KeyValue` items for keys that were found.
    /// Missing keys are silently skipped.
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::ValidationError` if `category` or any key is invalid, as for
    /// `insert`.
    ///
    /// Returns `DidCommError::DatabaseError` if retrieval fails
    ///
    /// # Example
    ///
    /// ```ignore
    /// # use crate::ffi::DidComInterface;
    /// # async fn example(interface: &DidComInterface) -> Result<(), Box<dyn std::error::Error>> {
    /// let keys = vec!["alice".to_string(), "bob".to_string(), "charlie".to_string()];
    /// let contacts = interface.get_batch("contacts".to_string(), keys).await?;
    ///
    /// for contact in contacts {
    ///     println!("Found contact {}: {}", contact.key, contact.value);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_batch(
        &self,
        category: String,
        keys: Vec<String>,
    ) -> Result<Vec<KeyValue>, DidCommError> {
        Self::check_category(&category)?;
        keys.iter().try_for_each(|key| Self::check_key(key))?;
        let messaging = self.get_messaging()?;

        self.run(async move { Self::fetch_batch_as_keyvalues(&messaging, &category, keys).await })
            .await
    }

    /// Returns every entry of a category with its stored value as raw bytes.
    ///
    /// The value is exactly what the store holds: a value written through
    /// `insert` is its JSON encoding, a secret is its JSON document. Order is
    /// unspecified. A category without entries gives an empty list. The values
    /// include key material; the caller wipes the byte arrays after use.
    ///
    /// # Errors
    ///
    /// - `ValidationError`: invalid category name
    /// - `GeneralError`: the store was never opened (`"Not initialized"`)
    /// - `DatabaseError`: the store failed
    pub async fn export_entries(&self, category: String) -> Result<Vec<RawEntry>, DidCommError> {
        Self::check_category(&category)?;
        let messaging = self.get_messaging()?;

        let run = async move {
            let entries = messaging
                .db
                .scan_category(&category)
                .await
                .map_err(Self::map_db_error)?;
            Ok(entries
                .into_iter()
                .map(|entry| RawEntry {
                    key: entry.name.clone(),
                    value: NaviaSecretBytes::new(entry.value.as_ref().to_vec()),
                })
                .collect())
        };

        self.run(run).await
    }

    /// Stores entries exported by `export_entries`, byte for byte.
    ///
    /// # Arguments
    ///
    /// * `category` - The storage category the entries belong to, as given to `export_entries`
    /// * `entries` - The `RawEntry` values to store; their `value` buffers are wiped after the call
    ///
    /// Values are written as given, with no JSON re-encoding, so a secret
    /// exported from one store works in another. The values are wiped from
    /// the copies this function holds once they are stored. It is not atomic:
    /// entries before a failure stay inserted. An entry that already exists
    /// fails the call, so import into a fresh store.
    ///
    /// # Errors
    ///
    /// - `ValidationError`: invalid category name, or an entry key that is empty or has a control
    ///   character. Keys are not held to the key rules of `insert`: the `secret` category holds
    ///   entries named `<did>#key-1`
    /// - `GeneralError`: the store was never opened (`"Not initialized"`)
    /// - `DatabaseError`: the store failed, or an entry already exists
    pub async fn import_entries(
        &self,
        category: String,
        entries: Vec<RawEntry>,
    ) -> Result<(), DidCommError> {
        Self::check_category(&category)?;
        let mut entries = entries;
        let result = self.import_entries_inner(&category, &mut entries).await;
        for entry in entries.iter_mut() {
            entry.value.zeroize();
        }
        result
    }

    /// Performs a comprehensive health check of all library components.
    ///
    /// This method checks:
    /// - Storage connectivity and operations
    /// - Cryptographic functionality
    /// - Rate limiter status
    ///
    /// # Returns
    ///
    /// A JSON string containing the health check results with:
    /// - Overall status (Healthy, Degraded, or Unhealthy)
    /// - Individual component statuses
    /// - Check duration and timestamp
    ///
    /// # Errors
    ///
    /// Returns `DidCommError::GeneralError` if the store was never opened (`"Database not opened"`) or the result cannot be serialised
    ///
    /// # Example Output
    ///
    /// ```json
    /// {
    ///   "status": "Healthy",
    ///   "components": [
    ///     {
    ///       "name": "Storage",
    ///       "status": "Healthy",
    ///       "check_duration": { "secs": 0, "nanos": 1234567 },
    ///       "details": "Read/write operations successful"
    ///     },
    ///     {
    ///       "name": "Cryptography",
    ///       "status": "Healthy",
    ///       "check_duration": { "secs": 0, "nanos": 2345678 },
    ///       "details": "Key generation successful"
    ///     }
    ///   ],
    ///   "total_duration": { "secs": 0, "nanos": 3456789 },
    ///   "timestamp": { "secs_since_epoch": 1234567890, "nanos_since_epoch": 0 }
    /// }
    /// ```
    pub async fn check_health(&self) -> Result<String, DidCommError> {
        let messaging = self
            .get_messaging()
            .map_err(|_| DidCommError::GeneralError {
                message: "Database not opened".to_string(),
            })?;

        let health_checker = crate::core::health::HealthChecker::new(messaging.db.clone());

        self.run(async move {
            health_checker
                .get_health_json()
                .await
                .map_err(|e| DidCommError::GeneralError {
                    message: e.to_string(),
                })
        })
        .await
    }

    /// Performs a quick health check to verify basic functionality.
    ///
    /// This is a lightweight check that only verifies storage connectivity.
    /// Use this for frequent health monitoring where speed is important.
    ///
    /// # Returns
    ///
    /// `true` if the system is operational, `false` otherwise, and also `false` before `open`.
    /// It never throws.
    ///
    /// # Example
    ///
    /// ```ignore
    /// if interface.is_healthy().await {
    ///     // System is ready for operations
    /// } else {
    ///     // System needs attention
    /// }
    /// ```
    pub async fn is_healthy(&self) -> bool {
        let Ok(messaging) = self.get_messaging() else {
            return false;
        };

        let health_checker = crate::core::health::HealthChecker::new(messaging.db.clone());

        self.run(async move { Ok(health_checker.is_healthy().await) })
            .await
            .unwrap_or(false)
    }

    /// Export error logs for crash reporting.
    ///
    /// Returns all error logs as JSON array. Use this when the user
    /// consents to send crash logs for debugging. Error logging is off until
    /// `set_error_logging_enabled(true)` is called, so the array is empty before that.
    /// Peer DIDs never appear in it: each one is replaced by `did:<method>:[<8 hex digits>]`,
    /// the method and a short hash prefix, when the error is recorded.
    ///
    /// # Errors
    ///
    /// - `GeneralError`: the log could not be serialised to JSON
    ///
    /// # Example
    ///
    /// ```kotlin
    /// // After crash, ask user:
    /// if (showCrashDialog("Send error logs?")) {
    ///     val logs = didcomm.exportErrorLogs()
    ///     sendToSupport(logs)
    /// }
    /// ```
    pub fn export_error_logs(&self) -> Result<String, DidCommError> {
        use crate::core::metrics::METRICS;

        METRICS
            .export_json()
            .map_err(|e| DidCommError::GeneralError {
                message: e.to_string(),
            })
    }

    /// Clear all error logs.
    ///
    /// Removes all logged errors from memory and from the log file.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` is part of the exported signature.
    pub fn clear_error_logs(&self) -> Result<(), DidCommError> {
        use crate::core::metrics::METRICS;

        METRICS.clear();
        Ok(())
    }

    /// Enable or disable error logging. It is off by default: no error is recorded, in
    /// memory or in the file, until this is called with `true`.
    ///
    /// # Arguments
    ///
    /// * `enabled` - Whether to log errors to file. Peer DIDs in the errors are redacted to
    ///   their method and a short hash prefix.
    ///
    /// # Errors
    ///
    /// Never fails; the `Result` is part of the exported signature.
    pub fn set_error_logging_enabled(&self, enabled: bool) -> Result<(), DidCommError> {
        use crate::core::metrics::METRICS;

        METRICS.set_enabled(enabled);
        Ok(())
    }

    /// Initialize error logging with a file path.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the error log file (e.g., "/data/app/errors.log")
    ///
    /// # Note
    ///
    /// The file will be created if it doesn't exist. Keeps last 1000 errors.
    ///
    /// # Errors
    ///
    /// - `GeneralError`: the file exists and could not be read or parsed. A file that does not exist
    ///   yet is created on the first write
    pub fn init_error_logging(&self, path: String) -> Result<(), DidCommError> {
        use crate::core::metrics::METRICS;
        use std::path::PathBuf;

        METRICS
            .init(PathBuf::from(path))
            .map_err(|e| DidCommError::GeneralError {
                message: e.to_string(),
            })
    }
}

#[cfg(test)]
mod tests;
