//! FFI type definitions for UniFFI
//!
//! These types are exposed through the FFI boundary and are
//! designed to be simple DTOs that map well to Kotlin/Swift.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A DIDComm v2 message the app packs, in a format Rust, Kotlin and Swift pass through UniFFI.
///
/// # Fields
///
/// * `id` - Unique message identifier. Should be a UUID or similar unique string.
/// * `msg_type` - Message type URI indicating the protocol and message type
///   (e.g., `https://didcomm.org/basicmessage/2.0/message`)
/// * `body` - Message body text: JSON text for an object/array body, plain text
///   for a string body. `unpack` returns a string body verbatim, so plain text
///   round-trips unchanged. The structure depends on the protocol; the full
///   body rule lives in `ffi::conversions`.
/// * `from` - Sender DID. `pack_direct` and `pack_routed` take the sender from their `from`
///   argument: `None` here is filled in from it, a different DID is refused.
/// * `to` - Recipient DIDs the plaintext names. The receiver checks none of them; an empty list is
///   filled in with the `to` argument of `pack_direct` / `pack_routed`.
///
/// `pack_direct` and `pack_routed` set `created_time` to now and `expires_time` to 30 days after,
/// and `unpack` returns them in `UnpackedMessage`. `pack_direct` takes a `created_time` set here
/// instead of now and puts `expires_time` 30 days after it; `pack_routed` ignores it.
///
/// `Debug` prints the lengths of the fields, never their text: the body is plaintext.
///
/// # Examples
///
/// ```
/// use navia_core::ffi::types::DIDCommMessage;
/// // Basic message
/// let message = DIDCommMessage {
///     created_time: None,
///     id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
///     msg_type: "https://example.org/protocols/1.0/ping".to_string(),
///     body: "{}".to_string(),
///     from: Some("did:peer:sender123".to_string()),
///     to: vec!["did:peer:recipient456".to_string()],
/// };
///
/// // Message with JSON body
/// let message_with_content = DIDCommMessage {
///     created_time: None,
///     id: "msg-001".to_string(),
///     msg_type: "https://didcomm.org/basicmessage/2.0/message".to_string(),
///     body: r#"{"content": "Hello, World!", "sent_time": "2024-01-01T12:00:00Z"}"#.to_string(),
///     from: Some("did:peer:alice".to_string()),
///     to: vec!["did:peer:bob".to_string()],
/// };
///
/// assert_eq!(message.msg_type, "https://example.org/protocols/1.0/ping");
/// assert_eq!(message_with_content.to.len(), 1);
/// ```
#[derive(uniffi::Record, Clone)]
pub struct DIDCommMessage {
    /// Unique message identifier
    pub id: String,
    /// Protocol message type URI
    pub msg_type: String,
    /// Message body: JSON text for an object/array body, plain text for a string body
    pub body: String,
    /// Sender DID; `pack_direct` and `pack_routed` fill it in from their `from` argument
    pub from: Option<String>,
    /// List of recipient DIDs
    pub to: Vec<String>,
    /// Seconds since the Unix epoch to stamp on a `pack_direct` frame instead of the device clock,
    /// for a sender that follows the mediator's time. `None` stamps now.
    pub created_time: Option<u64>,
}

impl std::fmt::Debug for DIDCommMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DIDCommMessage")
            .field("body_len", &self.body.len())
            .field("to_len", &self.to.len())
            .finish_non_exhaustive()
    }
}

/// How an unpacked message reached the app.
///
/// `unpack` returns only `Channel::Bare`. `Channel::Ratchet` marks a message that came out of
/// a `navia-ratchet` session: the app allow-lists, per message type, which channel may carry it,
/// so a type that must travel inside the ratchet is refused when it arrives bare.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// The frame was a sealed-sender DIDComm message with no ratchet layer.
    Bare,
    /// The message came out of a ratchet session.
    Ratchet,
}

/// A message `unpack` returned: its sender is proven and its time fields are set and current.
///
/// # Fields
///
/// * `id`, `msg_type`, `to` - as in `DIDCommMessage`.
/// * `body` - Body text by the same rule as `DIDCommMessage.body`: a string body verbatim, any
///   other value as compact JSON text.
/// * `from` - The sender DID. It is the DID of the key that authcrypted the frame, checked
///   against the message's own `from`; it is never empty and never taken from an unproven frame.
/// * `created_time`, `expires_time` - Seconds since the Unix epoch. `unpack` has checked that
///   `expires_time` is in the future and `created_time` is at most 24 hours ahead.
/// * `channel` - Always `Channel::Bare` from `unpack`.
///
/// `Debug` prints the lengths of the fields, never their text: the body is plaintext.
#[derive(uniffi::Record, Clone)]
pub struct UnpackedMessage {
    /// Unique message identifier
    pub id: String,
    /// Protocol message type URI
    pub msg_type: String,
    /// Message body: JSON text for an object/array body, plain text for a string body
    pub body: String,
    /// The proven sender DID
    pub from: String,
    /// List of recipient DIDs
    pub to: Vec<String>,
    /// When the sender created the message, in seconds since the Unix epoch
    pub created_time: u64,
    /// When the message stops being valid, in seconds since the Unix epoch
    pub expires_time: u64,
    /// How the message reached the app
    pub channel: Channel,
}

impl std::fmt::Debug for UnpackedMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnpackedMessage")
            .field("body_len", &self.body.len())
            .field("to_len", &self.to.len())
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// A sealed-sender frame `pack_routed` made, with what the sender needs to deliver it and to
/// match the mediator's answer.
///
/// # Fields
///
/// * `frame` - The frame, a `routing/2.0/forward` anoncrypted to the routing key in the
///   recipient's DID document. Send it to the mediator at `service_endpoint`.
/// * `ack_id` - The id of the forward: the mediator answers with an ACK or a NACK that names it.
/// * `service_endpoint` - The service endpoint of the recipient's DID document, which names the
///   mediator to send `frame` to.
///
/// `Debug` prints the size of the frame only.
#[derive(uniffi::Record, Clone)]
pub struct PackedFrame {
    /// The frame to send
    pub frame: String,
    /// The id of the forward, which the mediator's ACK or NACK names
    pub ack_id: String,
    /// The service endpoint of the recipient's DID document
    pub service_endpoint: String,
}

impl std::fmt::Debug for PackedFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackedFrame")
            .field("frame_len", &self.frame.len())
            .finish_non_exhaustive()
    }
}

/// Key-value pair for batch database operations.
///
/// Used for efficient batch insertions and retrievals to minimize
/// database transaction overhead.
///
/// # Fields
///
/// * `key` - Unique identifier within a category
/// * `value` - String value to store (can be JSON)
/// * `metadata` - Reserved for future use (e.g., timestamps, tags)
///
/// # Examples
///
/// ```
/// use navia_core::ffi::types::KeyValue;
/// // Simple key-value
/// let setting = KeyValue {
///     key: "theme".to_string(),
///     value: "dark".to_string(),
///     metadata: None,
/// };
///
/// // JSON value with metadata
/// let contact = KeyValue {
///     key: "alice".to_string(),
///     value: r#"{"did": "did:peer:alice", "name": "Alice Smith"}"#.to_string(),
///     metadata: Some("imported:2024-01-01".to_string()),
/// };
///
/// assert_eq!(setting.key, "theme");
/// assert!(contact.metadata.is_some());
/// ```
#[derive(uniffi::Record, Clone, Debug)]
pub struct KeyValue {
    /// Unique key within the category
    pub key: String,
    /// Value to store (any string, including JSON)
    pub value: String,
    /// Optional metadata for future extensibility
    pub metadata: Option<String>,
}

/// Bytes of key material that overwrite themselves when dropped and never print.
///
/// Across the FFI boundary it is a plain byte array (`ByteArray` in Kotlin, `Data` in Swift): it
/// is a UniFFI custom type over `Vec<u8>` with the same wire format. The converter below is
/// written by hand instead of with `uniffi::custom_type!`, because the macro hands the buffer to
/// UniFFI's `Vec<u8>` writer as a plain `Vec`, which frees it without wiping. Here the bytes are
/// copied into the transfer buffer and this value then drops, which wipes the original. On the Rust
/// side the buffer is wiped on every path that drops it, `Debug` shows only its length, and
/// reading it takes a deliberate deref. UniFFI's own transfer buffers are not covered: the copy
/// that crosses the boundary is the caller's to wipe.
///
/// The name differs from the Swift app's own `SecretBytes` on purpose: UniFFI turns this type into
/// a top-level `NaviaSecretBytes` typealias, and a second `SecretBytes` in the same scope would be
/// ambiguous.
///
/// `Send + Sync`: it owns its bytes and has no interior mutability. A clone is a second buffer that
/// wipes itself too.
#[derive(Clone)]
pub struct NaviaSecretBytes(Zeroizing<Vec<u8>>);

impl NaviaSecretBytes {
    /// Takes ownership of `bytes`, which are wiped when the value drops. Not exported: foreign
    /// code passes a plain byte array and the converter builds this type on the Rust side.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Moves the bytes out into a buffer that still wipes itself, leaving this value empty. A
    /// second call returns an empty buffer.
    pub fn take(&mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut *self.0))
    }
}

impl From<Vec<u8>> for NaviaSecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl std::ops::Deref for NaviaSecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for NaviaSecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NaviaSecretBytes(<{} bytes>)", self.0.len())
    }
}

impl Zeroize for NaviaSecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// The inner `Zeroizing` wipes on drop, which is what the marker promises.
impl ZeroizeOnDrop for NaviaSecretBytes {}

// SAFETY: the wire format is the one UniFFI's `Vec<u8>` converter uses (a big-endian `i32` length,
// then the bytes), and `TYPE_ID_META` is what `uniffi::custom_type!(_, Vec<u8>)` would emit, so the
// generated Kotlin and Swift code reads and writes it as a custom type over a byte array.
unsafe impl uniffi::FfiConverter<crate::UniFfiTag> for NaviaSecretBytes {
    type FfiType = uniffi::RustBuffer;

    fn lower(obj: Self) -> Self::FfiType {
        let mut buf = Vec::with_capacity(4 + obj.len());
        <Self as uniffi::FfiConverter<crate::UniFfiTag>>::write(obj, &mut buf);
        uniffi::RustBuffer::from_vec(buf)
    }

    fn try_lift(v: Self::FfiType) -> uniffi::Result<Self> {
        // The vector that held the caller's copy is ours once the buffer is destroyed: wipe it.
        let transfer = Zeroizing::new(v.destroy_into_vec());
        let mut buf = transfer.as_slice();
        let value = <Self as uniffi::FfiConverter<crate::UniFfiTag>>::try_read(&mut buf)?;
        if !buf.is_empty() {
            uniffi::deps::anyhow::bail!(
                "junk data left in buffer after lifting (count: {})",
                buf.len()
            );
        }
        Ok(value)
    }

    fn write(obj: Self, buf: &mut Vec<u8>) {
        // UniFFI's own writers panic on a length over i32::MAX too, and the scaffolding turns the
        // panic into an error for the caller; a key never gets near it.
        let len = i32::try_from(obj.len()).expect("secret longer than i32::MAX bytes");
        buf.reserve(4 + obj.len());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&obj);
        // `obj` drops here and wipes the original allocation.
    }

    fn try_read(buf: &mut &[u8]) -> uniffi::Result<Self> {
        let Some((len_bytes, rest)) = buf.split_at_checked(4) else {
            uniffi::deps::anyhow::bail!("not enough bytes left in buffer to read a length");
        };
        let mut len_array = [0u8; 4];
        len_array.copy_from_slice(len_bytes);
        let len = usize::try_from(i32::from_be_bytes(len_array))?;
        let Some((bytes, rest)) = rest.split_at_checked(len) else {
            uniffi::deps::anyhow::bail!(
                "not enough bytes left in buffer ({} of {len})",
                rest.len()
            );
        };
        *buf = rest;
        Ok(Self::new(bytes.to_vec()))
    }

    const TYPE_ID_META: uniffi::MetadataBuffer =
        uniffi::MetadataBuffer::from_code(uniffi::metadata::codes::TYPE_CUSTOM)
            .concat_str(env!("CARGO_CRATE_NAME"))
            .concat_str("NaviaSecretBytes")
            .concat(<Vec<u8> as uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META);
}

uniffi::derive_ffi_traits!(local NaviaSecretBytes);

/// A stored entry with its value as raw bytes, for backup export and import.
///
/// The value is exactly what the store holds (for a secret, its JSON document). It is a
/// `NaviaSecretBytes`: wiped when this record drops on the Rust side, and left out of `Debug`,
/// which prints the key and the value's length only. Kotlin and Swift see a byte array, which the
/// caller wipes once it has been written out.
#[derive(uniffi::Record, Clone)]
pub struct RawEntry {
    /// Name of the entry within its category
    pub key: String,
    /// Stored value, unmodified
    pub value: NaviaSecretBytes,
}

impl std::fmt::Debug for RawEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawEntry")
            .field("key", &self.key)
            .field("value", &self.value)
            .finish()
    }
}

// Re-export error from error module
pub use crate::error::ffi::DidCommError;

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn debug_of_a_raw_entry_prints_no_value_bytes() {
        let secret = br#"{"id":"did:peer:2.Vz#key-1","privateKeyJwk":{"d":"s3cr3t-d-value"}}"#;
        let entry = RawEntry {
            key: "did:peer:2.Vz#key-1".to_string(),
            value: NaviaSecretBytes::new(secret.to_vec()),
        };
        let printed = format!("{entry:?} {:?}", entry.value);
        assert!(!printed.contains("s3cr3t"), "{printed}");
        assert!(!printed.contains("privateKeyJwk"), "{printed}");
        // The bytes as a list of numbers is how a derived Debug would print a Vec<u8>.
        assert!(!printed.contains("123, 34"), "{printed}");
        assert!(
            printed.contains(&format!("<{} bytes>", secret.len())),
            "{printed}"
        );
        assert!(printed.contains("did:peer:2.Vz#key-1"), "{printed}");
    }

    #[test]
    fn secret_bytes_wipe_on_every_path_that_takes_them() {
        assert_zeroize_on_drop::<NaviaSecretBytes>();
        let mut secret = NaviaSecretBytes::new(vec![7u8; 48]);
        assert_eq!(secret.len(), 48);
        secret.zeroize();
        assert!(
            secret.is_empty(),
            "zeroize empties the buffer after writing zeros"
        );

        let mut secret = NaviaSecretBytes::new(vec![9u8; 16]);
        let taken = secret.take();
        assert_eq!(&taken[..], &[9u8; 16]);
        assert!(secret.is_empty());
    }

    #[test]
    fn secret_bytes_use_the_vec_u8_wire_format() {
        let mut written = Vec::new();
        <NaviaSecretBytes as uniffi::Lower<crate::UniFfiTag>>::write(
            NaviaSecretBytes::new(vec![5, 6, 7]),
            &mut written,
        );
        let mut expected = Vec::new();
        <Vec<u8> as uniffi::Lower<crate::UniFfiTag>>::write(vec![5, 6, 7], &mut expected);
        assert_eq!(written, expected);
        assert_eq!(written, [0, 0, 0, 3, 5, 6, 7]);

        let mut cursor = written.as_slice();
        let read = <NaviaSecretBytes as uniffi::Lift<crate::UniFfiTag>>::try_read(&mut cursor)
            .expect("a well-formed buffer reads back");
        assert_eq!(&read[..], &[5, 6, 7]);
        assert!(cursor.is_empty());

        let lowered = <NaviaSecretBytes as uniffi::Lower<crate::UniFfiTag>>::lower(
            NaviaSecretBytes::new(vec![9; 4]),
        );
        let lifted = <NaviaSecretBytes as uniffi::Lift<crate::UniFfiTag>>::try_lift(lowered)
            .expect("a lowered buffer lifts back");
        assert_eq!(&lifted[..], &[9; 4]);
    }

    #[test]
    fn secret_bytes_reject_short_and_trailing_buffers() {
        let read = |bytes: &[u8]| {
            let mut cursor = bytes;
            <NaviaSecretBytes as uniffi::Lift<crate::UniFfiTag>>::try_read(&mut cursor)
        };
        assert!(read(&[0, 0]).is_err(), "length prefix cut short");
        assert!(
            read(&[0, 0, 0, 3, 1, 2]).is_err(),
            "body shorter than its length"
        );
        assert!(read(&[255, 255, 255, 255]).is_err(), "negative length");

        let junk = uniffi::RustBuffer::from_vec(vec![0, 0, 0, 1, 1, 99]);
        assert!(
            <NaviaSecretBytes as uniffi::Lift<crate::UniFfiTag>>::try_lift(junk).is_err(),
            "bytes after the value"
        );
    }
}
