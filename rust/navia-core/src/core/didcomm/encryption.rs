//! Encryption and decryption utilities for DIDComm messaging
//!
//! This module provides cryptographic operations and validation functions for
//! DIDComm message encryption. It handles the configuration of encryption
//! algorithms and ensures messages meet the requirements for secure transmission.
//!
//! # Encryption Standards
//!
//! DIDComm v2 uses JSON Web Encryption (JWE) for message confidentiality:
//! - Authenticated encryption by default (sender is verified)
//! - Anonymous encryption supported (no sender authentication)
//!
//! Messages use static-key DIDComm authcrypt/anoncrypt; forward secrecy comes from the pairwise
//! ratchet (navia-ratchet), which the app layers inside the message body.
//!
//! # Default Algorithms
//!
//! The default encryption configuration uses:
//! - Key Agreement: ECDH-ES (Elliptic Curve Diffie-Hellman Ephemeral Static)
//! - Content Encryption: A256GCM (AES-256 in GCM mode)
//!
//! # Example
//!
//! ```
//! use navia_core::core::didcomm::encryption::{
//!     default_pack_options,
//!     validate_pack_params
//! };
//!
//! // Validate parameters before packing
//! assert!(validate_pack_params("did:peer:bob", Some("did:peer:alice")).is_ok());
//!
//! // Get default encryption options
//! let pack_opts = default_pack_options();
//! assert!(pack_opts.pad.is_some());
//! ```

use crate::error::{NaviaError, NaviaResult, ValidationError};
use navia_didcomm::{PackEncryptedOptions, PadFloor, PadRequirement, UnpackOptions};

/// Returns the default options for packing (encrypting) DIDComm messages.
///
/// The default configuration provides:
/// - Authenticated encryption (sender's identity is cryptographically proven)
/// - Standard DIDComm v2 encryption algorithms, with static keys on both sides
/// - The message padded to navia-didcomm's size ladder, 4 096 bytes at least, as `pack_routed`
///   pads, so a frame packed with these options passes the receiving side of `unpack`, which
///   refuses a proven frame that is not on the ladder
///
/// # Default Settings
///
/// - **Algorithm**: ECDH-ES+A256KW (key wrapping with AES-256)
/// - **Encryption**: A256GCM (AES-256 in Galois/Counter Mode)
/// - **Protect Sender**: Enabled (sender's ID is encrypted)
///
/// # When to Use
///
/// Use these defaults for standard DIDComm messaging where:
/// - You want the recipient to know who sent the message
/// - You're following DIDComm v2 best practices
///
/// # Example
///
/// ```
/// use navia_core::core::didcomm::encryption::default_pack_options;
///
/// let pack_options = default_pack_options();
/// // Options are ready to use for packing
/// ```
pub fn default_pack_options() -> PackEncryptedOptions {
    PackEncryptedOptions {
        pad: Some(PadFloor::Peer),
        ..PackEncryptedOptions::default()
    }
}

/// Returns the default options for unpacking (decrypting) DIDComm messages.
///
/// The default configuration:
/// - Expects authenticated encryption (verifies sender when present)
/// - Validates message integrity
/// - Resolves sender DIDs automatically
/// - Requires the ladder size of a message whose sender is proven, as `unpack` does
///
/// # Default Settings
///
/// - **Expect Decrypt By All Keys**: false (use a specific recipient key)
/// - **Unwrap Re-Wrapped In Forward**: true (support message forwarding)
///
/// # When to Use
///
/// Use these defaults for standard DIDComm message reception where:
/// - You want to verify the sender's identity when provided
/// - You support message forwarding through mediators
/// - You're following DIDComm v2 best practices
///
/// # Example
///
/// ```
/// use navia_core::core::didcomm::encryption::default_unpack_options;
/// use navia_didcomm::PadRequirement;
///
/// let unpack_options = default_unpack_options();
/// // A proven frame whose plaintext is off the ladder is refused
/// assert_eq!(unpack_options.pad, PadRequirement::Required);
/// ```
pub fn default_unpack_options() -> UnpackOptions {
    UnpackOptions {
        pad: PadRequirement::Required,
        ..UnpackOptions::default()
    }
}

/// Validates parameters before packing a DIDComm message.
///
/// Ensures that the required fields are present and valid before attempting
/// to encrypt a message. This prevents cryptographic operations from failing
/// due to invalid inputs.
///
/// # Arguments
///
/// * `to` - The recipient's DID (must not be empty)
/// * `from` - Optional sender's DID (if provided, must not be empty)
///
/// # Returns
///
/// * `Ok(())` if all parameters are valid
/// * `Err(NaviaError::Validation)` if validation fails
///
/// # Validation Rules
///
/// 1. Recipient (`to`) must not be empty
/// 2. Sender (`from`), if provided, must not be empty
/// 3. DIDs are not validated for the format here (done elsewhere)
///
/// # Errors
///
/// * `ValidationError::InvalidDid` - If `to` or `from` is empty
///
/// # Example
///
/// ```
/// use navia_core::core::didcomm::encryption::validate_pack_params;
///
/// // Valid authenticated encryption
/// assert!(validate_pack_params("did:peer:bob", Some("did:peer:alice")).is_ok());
///
/// // Valid anonymous encryption
/// assert!(validate_pack_params("did:peer:bob", None).is_ok());
///
/// // Invalid - empty recipient
/// assert!(validate_pack_params("", Some("did:peer:alice")).is_err());
/// ```
pub fn validate_pack_params(to: &str, from: Option<&str>) -> NaviaResult<()> {
    if to.is_empty() {
        return Err(NaviaError::Validation(ValidationError::InvalidDid {
            value: to.to_string(),
            reason: "Recipient 'to' cannot be empty".to_string(),
        }));
    }

    if let Some(f) = from {
        if f.is_empty() {
            return Err(NaviaError::Validation(ValidationError::InvalidDid {
                value: f.to_string(),
                reason: "Sender 'from' cannot be empty".to_string(),
            }));
        }
    }

    Ok(())
}
