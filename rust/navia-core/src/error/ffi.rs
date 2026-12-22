//! FFI-specific error types
//!
//! Error types that are exposed through UniFFI to Kotlin/Swift.

use crate::error::{NaviaError, PackingError, UnpackingError};

/// Error types for DIDComm operations exposed through FFI.
///
/// These errors provide meaningful information about failures while
/// being simple enough to map cleanly to Kotlin/Swift exceptions.
/// All errors contain a human-readable message describing the failure.
///
/// # Error Categories
///
/// * `DatabaseError` - Storage-related failures (encryption, I/O, permissions)
/// * `ParsingError` - JSON parsing or data format errors
/// * `DidGenerationError` - DID creation or resolution failures
/// * `PackingError` - Message encryption failures (missing keys, invalid recipient)
/// * `UnpackingError` - Message decryption failures (corruption, wrong recipient)
/// * `SenderNotProven` - `unpack` refused a frame whose sender it cannot prove
/// * `Expired` - `unpack` refused a frame past its `expires_time` on this device's clock
/// * `NotYetValid` - `unpack` refused a frame created more than 24 hours ahead of this device's clock
/// * `NotRoutable` - `pack_routed` found no routing key in the recipient's DID document
/// * `GeneralError` - Other errors (initialization, invalid state)
///
/// # FFI Mapping
///
/// These errors are automatically converted to native exceptions:
/// - Kotlin: `DidCommException` with specific subclasses
/// - Swift: `DidCommError` enum with associated values
///
/// # Examples
///
/// ```
/// use navia_core::DidCommError;
///
/// // Different error types
/// let db_error = DidCommError::DatabaseError {
///     message: "Failed to open database: Permission denied".to_string()
/// };
///
/// let parse_error = DidCommError::ParsingError {
///     message: "Invalid JSON in message body".to_string()
/// };
///
/// let pack_error = DidCommError::PackingError {
///     message: "Sender keys not found in storage".to_string()
/// };
///
/// // Error messages are accessible
/// assert!(db_error.to_string().contains("Database error"));
/// assert!(parse_error.to_string().contains("Parsing error"));
/// ```
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum DidCommError {
    /// Database or storage operation failed
    #[error("Database error: {message}")]
    DatabaseError {
        /// What went wrong, in words.
        message: String,
    },

    /// Data parsing or serialization failed
    #[error("Parsing error: {message}")]
    ParsingError {
        /// What went wrong, in words.
        message: String,
    },

    /// DID generation or resolution failed
    #[error("DID generation error: {message}")]
    DidGenerationError {
        /// What went wrong, in words.
        message: String,
    },

    /// Message encryption/packing failed
    #[error("Packing error: {message}")]
    PackingError {
        /// What went wrong, in words.
        message: String,
    },

    /// Message decryption/unpacking failed
    #[error("Unpacking error: {message}")]
    UnpackingError {
        /// What went wrong, in words.
        message: String,
    },

    /// The frame's sender is not proven (no authcrypt layer, no `from`, or a `from` that is not
    /// the DID of the key that authcrypted it). Permanent: a redelivery fails the same way, so
    /// acknowledge the frame and drop it.
    #[error("Sender not proven: {message}")]
    SenderNotProven {
        /// What went wrong, in words.
        message: String,
    },

    /// The frame's `expires_time` has passed on this device's clock. The frame is dropped by
    /// design (an expired message is not delivered), with no grace past `expires_time`, since that
    /// expiry is the replay window. The verdict comes from the local clock: a clock set ahead
    /// expires every frame, so a consumer counts and logs the drop rather than treating it as
    /// proof the sender misbehaved. A frame from a sender whose clock is more than 30 days behind
    /// arrives expired too, which the receiver cannot tell from a frame that sat in the queue that
    /// long; the sender's `pack_direct` and `pack_routed` refuse a clock earlier than the
    /// library's build instead.
    #[error("Expired: {message}")]
    Expired {
        /// What went wrong, in words.
        message: String,
    },

    /// The frame's `created_time` is more than 24 hours ahead of this device's clock. Clock-dependent:
    /// the sender's clock may be ahead or this device's behind, and the frame unpacks once the
    /// time catches up. Leave the frame for redelivery, with a cap per frame, instead of
    /// acknowledging it.
    #[error("Not yet valid: {message}")]
    NotYetValid {
        /// What went wrong, in words.
        message: String,
    },

    /// `pack_routed` found no routing key in the recipient's DID document: no mediator can take
    /// the frame. Permanent for that DID document.
    #[error("Not routable: {message}")]
    NotRoutable {
        /// What went wrong, in words.
        message: String,
    },

    /// Input validation failed
    #[error("Validation error: {message}")]
    ValidationError {
        /// What went wrong, in words.
        message: String,
    },

    /// General errors not covered by specific categories
    #[error("General error: {message}")]
    GeneralError {
        /// What went wrong, in words.
        message: String,
    },
}

impl From<NaviaError> for DidCommError {
    fn from(err: NaviaError) -> Self {
        match err {
            NaviaError::Storage(_) => DidCommError::DatabaseError {
                message: err.to_string(),
            },
            NaviaError::Serialization(_) => DidCommError::ParsingError {
                message: err.to_string(),
            },
            NaviaError::Did(_) | NaviaError::Resolution(_) => DidCommError::DidGenerationError {
                message: err.to_string(),
            },
            NaviaError::Packing(PackingError::NotRoutable { .. }) => DidCommError::NotRoutable {
                message: err.to_string(),
            },
            NaviaError::Packing(_) => DidCommError::PackingError {
                message: err.to_string(),
            },
            NaviaError::Unpacking(UnpackingError::SenderNotProven) => {
                DidCommError::SenderNotProven {
                    message: err.to_string(),
                }
            }
            NaviaError::Unpacking(UnpackingError::Expired { .. }) => DidCommError::Expired {
                message: err.to_string(),
            },
            NaviaError::Unpacking(UnpackingError::NotYetValid { .. }) => {
                DidCommError::NotYetValid {
                    message: err.to_string(),
                }
            }
            NaviaError::Unpacking(_) => DidCommError::UnpackingError {
                message: err.to_string(),
            },
            NaviaError::Validation(_) => DidCommError::ValidationError {
                message: err.to_string(),
            },
            NaviaError::External(_) => DidCommError::GeneralError {
                message: err.to_string(),
            },
        }
    }
}

impl From<serde_json::Error> for DidCommError {
    fn from(err: serde_json::Error) -> Self {
        DidCommError::ParsingError {
            message: err.to_string(),
        }
    }
}
