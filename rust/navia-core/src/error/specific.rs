//! Specific error types for detailed error handling
//!
//! These provide more actionable error information than generic string errors.

use thiserror::Error;

/// Errors that can occur during message packing (encryption)
#[derive(Debug, Clone, Error)]
pub enum PackingError {
    /// Sender's private key isn't found in storage
    #[error("Sender key not found for DID: {did}")]
    SenderKeyNotFound {
        /// The DID involved.
        did: String,
    },

    /// Recipient's public key could not be resolved
    #[error("Recipient unreachable - DID: {did}, reason: {reason}")]
    RecipientUnreachable {
        /// The DID involved.
        did: String,
        /// Why it failed.
        reason: String,
    },

    /// Encryption operation failed
    #[error("Encryption failed: {details}")]
    EncryptionFailed {
        /// What went wrong, in words.
        details: String,
    },

    /// Message size exceeds the maximum allowed
    #[error("Message too large: {size} bytes exceeds maximum of {max_size} bytes")]
    MessageTooLarge {
        /// The size of the message, in bytes.
        size: usize,
        /// The largest size allowed, in bytes.
        max_size: usize,
    },

    /// Recipient key isn't found for DID
    #[error("Recipient key not found for DID: {did}")]
    RecipientKeyNotFound {
        /// The DID involved.
        did: String,
    },

    /// Invalid recipient DID
    #[error("Invalid recipient DID: {did}")]
    InvalidRecipientDid {
        /// The DID involved.
        did: String,
    },

    /// Encryption algorithm error
    #[error("Encryption failed with algorithm {algorithm}: {details}")]
    AlgorithmEncryptionFailed {
        /// The algorithm in use.
        algorithm: String,
        /// What went wrong, in words.
        details: String,
    },

    /// The recipient's DID document names no routing key, so no mediator can take the frame
    #[error("Recipient is not routable: {details}")]
    NotRoutable {
        /// What went wrong, in words.
        details: String,
    },
}

/// Errors that can occur during message unpacking (decryption)
#[derive(Debug, Clone, Error)]
pub enum UnpackingError {
    /// No matching recipient key found for decryption
    #[error("No matching recipient key found: {details}")]
    RecipientKeyNotFound {
        /// What went wrong, in words.
        details: String,
    },

    /// Message signature verification failed
    #[error("Signature verification failed for sender: {sender}")]
    SignatureVerificationFailed {
        /// The sender named by the message.
        sender: String,
    },

    /// Message format is invalid or corrupted
    #[error("Invalid message format: {details}")]
    InvalidMessageFormat {
        /// What went wrong, in words.
        details: String,
    },

    /// Decryption operation failed
    #[error("Decryption failed: {details}")]
    DecryptionFailed {
        /// What went wrong, in words.
        details: String,
    },

    /// Invalid signature
    #[error("Invalid signature from signer: {signer}")]
    InvalidSignature {
        /// The signer named by the signature.
        signer: String,
    },

    /// Malformed message
    #[error("Malformed message: {details}")]
    MalformedMessage {
        /// What went wrong, in words.
        details: String,
    },

    /// Decryption algorithm error
    #[error("Decryption failed with algorithm {algorithm}: {details}")]
    AlgorithmDecryptionFailed {
        /// The algorithm in use.
        algorithm: String,
        /// What went wrong, in words.
        details: String,
    },

    /// The sender is not proven: the frame is not authcrypted, has no `from`, or its `from` is not
    /// the DID of the key that authcrypted it (or of the signer)
    #[error("Sender not proven")]
    SenderNotProven,

    /// The message's `expires_time` has passed on this device's clock
    #[error("Message expired: {details}")]
    Expired {
        /// What went wrong, in words.
        details: String,
    },

    /// The message's `created_time` (or its `from_prior` `nbf`) is more than 24 hours ahead of this
    /// device's clock. Clock-dependent: the frame unpacks once the clock catches up
    #[error("Message not yet valid: {details}")]
    NotYetValid {
        /// What went wrong, in words.
        details: String,
    },
}

/// Errors that can occur during DID operations
#[derive(Debug, Clone, Error)]
pub enum DidError {
    /// Failed to generate cryptographic keys
    #[error("Key generation failed: {details}")]
    KeyGenerationFailed {
        /// What went wrong, in words.
        details: String,
    },

    /// DID resolution fail
    #[error("Failed to resolve DID {did}: {reason}")]
    ResolutionFailed {
        /// The DID involved.
        did: String,
        /// Why it failed.
        reason: String,
    },

    /// Invalid DID format
    #[error("Invalid DID format: {did}")]
    InvalidFormat {
        /// The DID involved.
        did: String,
    },

    /// Rate limit exceeded for DID generation
    #[error("Rate limit exceeded: {details}")]
    RateLimitExceeded {
        /// What went wrong, in words.
        details: String,
    },

    /// DID generation fail
    #[error("DID generation failed: {details}")]
    GenerationFailed {
        /// What went wrong, in words.
        details: String,
    },
}

/// Errors that can occur during storage operations
#[derive(Debug, Clone, Error)]
pub enum StorageError {
    /// Database connection failed
    #[error("Database connection failed: {details}")]
    ConnectionFailed {
        /// What went wrong, in words.
        details: String,
    },

    /// Entry isn't found in storage
    #[error("Entry not found - category: {category}, key: {key}")]
    EntryNotFound {
        /// The storage category.
        category: String,
        /// The entry name.
        key: String,
    },

    /// Storage operation failed
    #[error("Storage operation failed: {operation} - {details}")]
    OperationFailed {
        /// The storage operation that failed.
        operation: String,
        /// What went wrong, in words.
        details: String,
    },

    /// Database is locked
    #[error("Database locked: {details}")]
    DatabaseLocked {
        /// What went wrong, in words.
        details: String,
    },
}

/// Errors that can occur during validation
#[derive(Debug, Clone, Error)]
pub enum ValidationError {
    /// Invalid DID format
    #[error("Invalid DID: {value} - {reason}")]
    InvalidDid {
        /// The rejected value.
        value: String,
        /// Why it failed.
        reason: String,
    },

    /// Invalid URI format
    #[error("Invalid URI: {value} - {reason}")]
    InvalidUri {
        /// The rejected value.
        value: String,
        /// Why it failed.
        reason: String,
    },

    /// Invalid storage key
    #[error("Invalid storage key: {value} - {reason}")]
    InvalidStorageKey {
        /// The rejected value.
        value: String,
        /// Why it failed.
        reason: String,
    },

    /// Invalid seed
    #[error("Invalid seed: {reason}")]
    InvalidSeed {
        /// Why it failed.
        reason: String,
    },

    /// Value exceeds size limit
    #[error("Value too large: {name} exceeds {max_size} bytes")]
    SizeExceeded {
        /// The name of the value that is too large.
        name: String,
        /// The largest size allowed, in bytes.
        max_size: usize,
    },

    /// Invalid message format
    #[error("Invalid message format: {details}")]
    InvalidMessageFormat {
        /// What went wrong, in words.
        details: String,
    },
}

/// Errors that can occur during resolution operations
#[derive(Debug, Clone, Error)]
pub enum ResolutionError {
    /// Resolver error
    #[error("Resolver error: {details}")]
    ResolverError {
        /// What went wrong, in words.
        details: String,
    },

    /// DID not find
    #[error("DID not found: {did}")]
    DidNotFound {
        /// The DID involved.
        did: String,
    },

    /// Service endpoint not found
    #[error("Service endpoint not found for DID: {did}")]
    ServiceNotFound {
        /// The DID involved.
        did: String,
    },
}

/// Errors that can occur during serialization operations
#[derive(Debug, Clone, Error)]
pub enum SerializationError {
    /// JSON serialization/deserialization error
    #[error("JSON error in {context}: {details}")]
    JsonError {
        /// Where the JSON was being read or written.
        context: String,
        /// What went wrong, in words.
        details: String,
    },

    /// Invalid data format
    #[error("Invalid data format: {details}")]
    InvalidFormat {
        /// What went wrong, in words.
        details: String,
    },
}
