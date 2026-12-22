//! Input validation for security-sensitive operations
//!
//! This module provides validation functions to ensure input data
//! meets security requirements before processing.

use crate::core::constants::{
    MAX_CATEGORY_LEN, MAX_DID_LEN, MAX_KEY_LEN, MAX_MESSAGE_SIZE, MAX_URI_LEN, SEED_LEN,
};
use crate::error::{NaviaResult, ValidationError};

/// Checks if a character is valid for storage identifiers (alphanumeric, dash, or underscore)
#[inline]
fn is_valid_storage_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || c == '_'
}

/// Validates that a string contains only valid storage characters
fn validate_storage_chars(value: &str) -> NaviaResult<()> {
    if !value.chars().all(is_valid_storage_char) {
        return Err(ValidationError::InvalidStorageKey {
            value: value.to_string(),
            reason: "contains invalid characters (only alphanumeric, -, _ allowed)".to_string(),
        }
        .into());
    }
    Ok(())
}

/// Validates a DID string
///
/// Ensures the DID:
/// - Is not empty
/// - Does not exceed maximum length
/// - Starts with "did:"
/// - Has a method name after "did:"
/// - Contains only valid characters
pub fn validate_did(did: &str) -> NaviaResult<()> {
    if did.is_empty() {
        return Err(ValidationError::InvalidDid {
            value: did.to_string(),
            reason: "DID cannot be empty".to_string(),
        }
        .into());
    }

    if did.len() > MAX_DID_LEN {
        return Err(ValidationError::InvalidDid {
            value: did.to_string(),
            reason: format!("exceeds maximum length of {MAX_DID_LEN} characters"),
        }
        .into());
    }

    if !did.starts_with("did:") {
        return Err(ValidationError::InvalidDid {
            value: did.to_string(),
            reason: "must start with 'did:'".to_string(),
        }
        .into());
    }

    if did.len() <= 4 || !did[4..].contains(':') {
        return Err(ValidationError::InvalidDid {
            value: did.to_string(),
            reason: "must have a method name (e.g., did:peer:...)".to_string(),
        }
        .into());
    }

    if !did.chars().all(|c| {
        c.is_alphanumeric()
            || matches!(c, ':' | '-' | '_' | '.' | '#' | '?' | '=' | '&' | '/' | '%')
    }) {
        return Err(ValidationError::InvalidDid {
            value: did.to_string(),
            reason: "contains invalid characters".to_string(),
        }
        .into());
    }

    Ok(())
}

/// Validates a URI string
///
/// Ensures the URI:
/// - Is not empty
/// - Does not exceed maximum length
/// - Starts with http:// or https://
pub fn validate_uri(uri: &str) -> NaviaResult<()> {
    if uri.is_empty() {
        return Err(ValidationError::InvalidUri {
            value: uri.to_string(),
            reason: "URI cannot be empty".to_string(),
        }
        .into());
    }

    if uri.len() > MAX_URI_LEN {
        return Err(ValidationError::InvalidUri {
            value: uri.to_string(),
            reason: format!("exceeds maximum length of {MAX_URI_LEN} characters"),
        }
        .into());
    }

    if !uri.starts_with("http://") && !uri.starts_with("https://") {
        return Err(ValidationError::InvalidUri {
            value: uri.to_string(),
            reason: "must start with http:// or https://".to_string(),
        }
        .into());
    }

    Ok(())
}

/// Validates a message body
///
/// Ensures the message body:
/// - Does not exceed maximum length (1MB)
pub fn validate_message_body(body: &str) -> NaviaResult<()> {
    if body.len() > MAX_MESSAGE_SIZE {
        return Err(ValidationError::SizeExceeded {
            name: "message body".to_string(),
            max_size: MAX_MESSAGE_SIZE,
        }
        .into());
    }

    Ok(())
}

/// Validates a seed for database encryption
///
/// Ensures the seed is exactly [`SEED_LEN`] (32) bytes: the error says so without echoing the
/// seed or its actual length.
pub fn validate_seed(seed: &[u8]) -> NaviaResult<()> {
    if seed.len() != SEED_LEN {
        return Err(ValidationError::InvalidSeed {
            reason: format!("Seed must be exactly {SEED_LEN} bytes"),
        }
        .into());
    }

    Ok(())
}

/// Validates a storage key
///
/// Ensures the key:
/// - Is not empty
/// - Contains only valid characters (alphanumeric, -, _)
/// - Does not exceed a reasonable length
pub fn validate_storage_key(key: &str) -> NaviaResult<()> {
    if key.is_empty() {
        return Err(ValidationError::InvalidStorageKey {
            value: key.to_string(),
            reason: "Storage key cannot be empty".to_string(),
        }
        .into());
    }

    if key.len() > MAX_KEY_LEN {
        return Err(ValidationError::InvalidStorageKey {
            value: key.to_string(),
            reason: format!("exceeds maximum length of {MAX_KEY_LEN} characters"),
        }
        .into());
    }

    validate_storage_chars(key)?;

    Ok(())
}

/// Validates the name of an entry that is already stored or about to be restored: not empty and
/// free of control characters.
///
/// Looser than `validate_storage_key` on purpose. Entries that `insert` could never create
/// exist: DID generation stores the private keys in the `secret` category as `<did>#key-1`, and
/// a backup restores them under the same names. `remove` and `import_entries` have to reach them.
pub fn validate_stored_entry_name(name: &str) -> NaviaResult<()> {
    if name.is_empty() {
        return Err(ValidationError::InvalidStorageKey {
            value: name.to_string(),
            reason: "Storage key cannot be empty".to_string(),
        }
        .into());
    }

    if name.chars().any(char::is_control) {
        return Err(ValidationError::InvalidStorageKey {
            value: name.to_string(),
            reason: "contains a control character".to_string(),
        }
        .into());
    }

    Ok(())
}

/// Validates a storage category
///
/// Ensures the category:
/// - Is not empty
/// - Contains only valid characters (alphanumeric, -, _)
/// - Does not exceed a reasonable length
pub fn validate_storage_category(category: &str) -> NaviaResult<()> {
    if category.is_empty() {
        return Err(ValidationError::InvalidStorageKey {
            value: category.to_string(),
            reason: "Storage category cannot be empty".to_string(),
        }
        .into());
    }

    if category.len() > MAX_CATEGORY_LEN {
        return Err(ValidationError::InvalidStorageKey {
            value: category.to_string(),
            reason: format!("exceeds maximum length of {MAX_CATEGORY_LEN} characters"),
        }
        .into());
    }

    validate_storage_chars(category)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dids_are_checked_for_shape_characters_and_length() {
        for did in [
            "did:peer:123abc",
            "did:example:123#key-1",
            "did:web:example.com",
        ] {
            assert!(validate_did(did).is_ok(), "{did}");
        }
        let at_cap = format!("did:peer:{}", "a".repeat(MAX_DID_LEN - 9));
        let over_cap = format!("did:peer:{}", "a".repeat(MAX_DID_LEN));
        assert!(validate_did(&at_cap).is_ok());
        for did in ["", "not-a-did", "did:", "did:test:123<script>", &over_cap] {
            assert!(validate_did(did).is_err(), "{did}");
        }
    }

    #[test]
    fn uris_must_be_http_or_https() {
        for uri in ["https://example.com", "http://localhost:8080/path"] {
            assert!(validate_uri(uri).is_ok(), "{uri}");
        }
        for uri in ["", "not-a-uri", "ftp://example.com"] {
            assert!(validate_uri(uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn storage_names_are_checked_for_characters_and_length() {
        type Check = fn(&str) -> NaviaResult<()>;
        for (check, cap) in [
            (validate_storage_key as Check, MAX_KEY_LEN),
            (validate_storage_category as Check, MAX_CATEGORY_LEN),
        ] {
            assert!(check("did_key-1").is_ok());
            assert!(check(&"a".repeat(cap)).is_ok());
            for name in ["", "a b", "a/b", &"a".repeat(cap + 1)] {
                assert!(check(name).is_err(), "{name:?}");
            }
        }
    }

    #[test]
    fn a_stored_entry_name_may_be_a_did_url_but_not_empty_or_a_control_character() {
        for name in ["did:peer:2.Ez6L#key-1", "alice", "a.b"] {
            assert!(validate_stored_entry_name(name).is_ok(), "{name}");
        }
        for name in ["", "a\nb", "a\0b", "\u{7f}"] {
            assert!(validate_stored_entry_name(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_seed_of_exactly_32_bytes_is_accepted() {
        for seed in [[0u8; SEED_LEN], [0xA5u8; SEED_LEN]] {
            assert!(validate_seed(&seed).is_ok());
        }
    }

    #[test]
    fn a_seed_of_any_other_length_is_refused() {
        for len in [0usize, 1, 8, 16, 31, 33, 64, 128, 1024, 1025, 1 << 20] {
            let err = validate_seed(&vec![0u8; len]).expect_err("wrong length");
            assert_eq!(
                err.to_string(),
                "Invalid seed: Seed must be exactly 32 bytes"
            );
        }
    }

    #[test]
    fn a_seed_error_never_echoes_the_seed() {
        let err = validate_seed(&[0xC3u8; 31]).unwrap_err().to_string();
        assert!(
            !err.contains("31") && !err.contains("195") && !err.contains("c3"),
            "{err}"
        );
    }
}
