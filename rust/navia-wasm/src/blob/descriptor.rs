//! The members of a `navia-media/1.0/attachment` item that describe its blob: which object to
//! fetch, how long it is, and how to open and check it.
//!
//! ```json
//! {
//!   "blob": "0m2JeFP9JgrI1NtrYYWwSg",
//!   "alg": "nyx-blob-1",
//!   "key": "IbGtcPcjVvHvyEq8xfIIUx4tg0igtWQRKUkVQk8K1Cc",
//!   "digest": "0EzqLI0KSMAXuh09IQHD1nDfY5H7837mUxm8pQ0jLzc",
//!   "size": 482113,
//!   "padded_size": 483328
//! }
//! ```
//!
//! The other members of an item (kind, media type, dimensions, thumbnail,
//! filename, …) are not read here. The readings are those of the Android app's
//! `AttachmentDescriptorCodec`:
//!
//! - A member that is JSON `null` fails as a missing one does: every member
//!   read here is required.
//! - `size` and `padded_size` must be JSON integers: `1.0`, `1e3`, negative
//!   numbers, strings and booleans fail, and so does an integer beyond `u64`.
//! - `blob`, `key` and `digest` must be canonical unpadded base64url
//!   (RFC 4648 §5): only the 64 URL-safe characters, no padding, and the unused
//!   low bits of the last character zero, so two different strings never
//!   decode to the same bytes.
//! - The members are checked in the order above, and the first that fails
//!   names the [`DescriptorError`].

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::digest::BlobDigest;
use super::format::{AttachmentKey, BlobLayout, ALG, MAX_PADDED_SIZE};

/// Length of a blob id in characters: base64url of 16 bytes.
pub const BLOB_ID_CHARS: usize = 22;

/// Bytes a blob id encodes.
const BLOB_ID_BYTES: usize = 16;

const FIELD_BLOB: &str = "blob";
const FIELD_ALG: &str = "alg";
const FIELD_KEY: &str = "key";
const FIELD_DIGEST: &str = "digest";
const FIELD_SIZE: &str = "size";
const FIELD_PADDED_SIZE: &str = "padded_size";

/// The member an item broke. It names the member, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DescriptorError {
    /// The item is not a JSON object.
    #[error("attachment item is not an object")]
    Item,

    /// `blob` is missing or not 22 characters of canonical base64url.
    #[error("blob is missing or malformed")]
    Blob,

    /// `alg` is missing or not `nyx-blob-1`.
    #[error("alg is missing or unsupported")]
    Alg,

    /// `key` is missing or not 32 bytes of canonical base64url.
    #[error("key is missing or malformed")]
    Key,

    /// `digest` is missing or not 32 bytes of canonical base64url.
    #[error("digest is missing or malformed")]
    Digest,

    /// `size` is missing, not a non-negative integer, or above `padded_size`.
    #[error("size is missing or malformed")]
    Size,

    /// `padded_size` is missing, not a non-negative integer, or above
    /// 104 857 600.
    #[error("padded_size is missing or malformed")]
    PaddedSize,
}

/// A blob id: 16 random bytes the mediator minted, as the 22
/// characters of base64url that `^[A-Za-z0-9_-]{22}$` matches.
///
/// `Debug` prints a placeholder: a blob id links a descriptor to a download,
/// so it stays out of every log.
#[derive(Clone, PartialEq, Eq)]
pub struct BlobId(String);

impl BlobId {
    /// `text` as a blob id, when it is 22 characters of canonical base64url.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != BLOB_ID_CHARS {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        (bytes.len() == BLOB_ID_BYTES).then(|| Self(text.to_owned()))
    }

    /// The 22 characters, for a request path segment or a database column.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BlobId {
    /// Never prints the id.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobId(<redacted>)")
    }
}

/// The blob members of one descriptor item, validated.
///
/// `Debug` shows the sizes only: never the blob id, the key or the digest.
#[derive(Clone)]
pub struct BlobDescriptor {
    blob_id: BlobId,
    key: AttachmentKey,
    digest: BlobDigest,
    layout: BlobLayout,
}

impl BlobDescriptor {
    /// The members of a blob this side encrypted and uploaded.
    #[must_use]
    pub fn new(
        blob_id: BlobId,
        key: AttachmentKey,
        digest: BlobDigest,
        layout: BlobLayout,
    ) -> Self {
        Self {
            blob_id,
            key,
            digest,
            layout,
        }
    }

    /// Reads the blob members of `item`, one entry of a descriptor's `items`.
    /// Never panics; anything unexpected is a [`DescriptorError`].
    ///
    /// # Errors
    ///
    /// The first member, in the order `blob`, `alg`, `key`, `digest`, `size`,
    /// `padded_size`, that is missing or malformed. `size > padded_size` is a
    /// [`DescriptorError::Size`].
    pub fn from_item(item: &Value) -> Result<Self, DescriptorError> {
        let item = item.as_object().ok_or(DescriptorError::Item)?;

        let blob_id = item
            .get(FIELD_BLOB)
            .and_then(Value::as_str)
            .and_then(BlobId::parse)
            .ok_or(DescriptorError::Blob)?;

        if item.get(FIELD_ALG).and_then(Value::as_str) != Some(ALG) {
            return Err(DescriptorError::Alg);
        }

        let key = decode(item, FIELD_KEY)
            .and_then(|bytes| AttachmentKey::from_slice(&bytes).ok())
            .ok_or(DescriptorError::Key)?;
        let digest = decode(item, FIELD_DIGEST)
            .and_then(|bytes| BlobDigest::from_slice(&bytes).ok())
            .ok_or(DescriptorError::Digest)?;

        let size = item
            .get(FIELD_SIZE)
            .and_then(Value::as_u64)
            .ok_or(DescriptorError::Size)?;
        let padded_size = item
            .get(FIELD_PADDED_SIZE)
            .and_then(Value::as_u64)
            .filter(|padded_size| *padded_size <= MAX_PADDED_SIZE)
            .ok_or(DescriptorError::PaddedSize)?;
        let layout = BlobLayout::new(size, padded_size).map_err(|_| DescriptorError::Size)?;

        Ok(Self {
            blob_id,
            key,
            digest,
            layout,
        })
    }

    /// Writes these members into `item`, replacing any of the same names.
    pub fn write_members(&self, item: &mut Map<String, Value>) {
        item.insert(FIELD_BLOB.to_owned(), Value::from(self.blob_id.as_str()));
        item.insert(FIELD_ALG.to_owned(), Value::from(ALG));
        item.insert(
            FIELD_KEY.to_owned(),
            Value::from(URL_SAFE_NO_PAD.encode(self.key.as_bytes())),
        );
        item.insert(
            FIELD_DIGEST.to_owned(),
            Value::from(URL_SAFE_NO_PAD.encode(self.digest.as_bytes())),
        );
        item.insert(FIELD_SIZE.to_owned(), Value::from(self.layout.size()));
        item.insert(
            FIELD_PADDED_SIZE.to_owned(),
            Value::from(self.layout.padded_size()),
        );
    }

    /// The mediator-minted id of the object.
    #[must_use]
    pub fn blob_id(&self) -> &BlobId {
        &self.blob_id
    }

    /// `K`.
    #[must_use]
    pub fn key(&self) -> &AttachmentKey {
        &self.key
    }

    /// SHA-256 of the whole object.
    #[must_use]
    pub fn digest(&self) -> BlobDigest {
        self.digest
    }

    /// `size` and `padded_size`.
    #[must_use]
    pub fn layout(&self) -> BlobLayout {
        self.layout
    }

    /// The exact object length, `72 + padded_size + 16 · max(1, ⌈padded_size / 65 536⌉)`.
    #[must_use]
    pub fn ciphertext_size(&self) -> u64 {
        self.layout.ciphertext_size()
    }
}

impl fmt::Debug for BlobDescriptor {
    /// The sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobDescriptor")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

/// The bytes of the member `name`, when it is a string of canonical unpadded
/// base64url. Wiped when dropped: one of these is a key.
fn decode(item: &Map<String, Value>, name: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = item.get(name)?.as_str()?;
    // URL_SAFE_NO_PAD refuses padding, characters outside the URL-safe
    // alphabet and non-zero unused bits, so only the canonical spelling
    // decodes.
    URL_SAFE_NO_PAD.decode(text).ok().map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BLOB: &str = "0m2JeFP9JgrI1NtrYYWwSg";
    const KEY: &str = "IbGtcPcjVvHvyEq8xfIIUx4tg0igtWQRKUkVQk8K1Cc";
    const DIGEST: &str = "0EzqLI0KSMAXuh09IQHD1nDfY5H7837mUxm8pQ0jLzc";

    /// A valid image item.
    fn item() -> Value {
        json!({
            "kind": "image",
            "media_type": "image/jpeg",
            "blob": BLOB,
            "alg": "nyx-blob-1",
            "key": KEY,
            "digest": DIGEST,
            "size": 482_113,
            "padded_size": 483_328,
            "width": 1920,
            "height": 1440,
        })
    }

    fn with(name: &str, value: Value) -> Value {
        let mut item = item();
        item[name] = value;
        item
    }

    fn without(name: &str) -> Value {
        let mut item = item();
        item.as_object_mut().expect("an object").remove(name);
        item
    }

    fn parse(item: &Value) -> Result<(), DescriptorError> {
        BlobDescriptor::from_item(item).map(|_| ())
    }

    #[test]
    fn a_complete_item_parses() {
        let descriptor = BlobDescriptor::from_item(&item()).expect("valid");

        assert_eq!(descriptor.blob_id().as_str(), BLOB);
        assert_eq!(URL_SAFE_NO_PAD.encode(descriptor.key().as_bytes()), KEY);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(descriptor.digest().as_bytes()),
            DIGEST
        );
        assert_eq!(
            descriptor.layout(),
            BlobLayout::new(482_113, 483_328).expect("valid")
        );
        // 72 + 483 328 + 16 · 8
        assert_eq!(descriptor.ciphertext_size(), 483_528);
    }

    #[test]
    fn members_written_back_parse_to_the_same_values() {
        let descriptor = BlobDescriptor::from_item(&item()).expect("valid");
        let mut members = Map::new();

        descriptor.write_members(&mut members);
        let again = BlobDescriptor::from_item(&Value::Object(members.clone())).expect("valid");

        assert_eq!(members.len(), 6);
        for name in ["blob", "alg", "key", "digest", "size", "padded_size"] {
            assert_eq!(members[name], item()[name], "{name}");
        }
        assert_eq!(again.blob_id(), descriptor.blob_id());
        assert_eq!(again.key().as_bytes(), descriptor.key().as_bytes());
        assert_eq!(again.digest(), descriptor.digest());
        assert_eq!(again.layout(), descriptor.layout());
    }

    #[test]
    fn a_new_descriptor_writes_what_it_was_given() {
        let descriptor = BlobDescriptor::new(
            BlobId::parse(BLOB).expect("valid"),
            AttachmentKey::from_bytes([7; 32]),
            BlobDigest::from_bytes([9; 32]),
            BlobLayout::new(0, 0).expect("valid"),
        );
        let mut members = Map::new();

        descriptor.write_members(&mut members);

        let parsed = BlobDescriptor::from_item(&Value::Object(members)).expect("valid");
        assert_eq!(parsed.key().as_bytes(), &[7; 32]);
        assert_eq!(parsed.digest(), BlobDigest::from_bytes([9; 32]));
        assert_eq!(parsed.ciphertext_size(), 88);
    }

    #[test]
    fn an_item_that_is_not_an_object_is_refused() {
        for item in [json!([]), json!("item"), json!(null), json!(1)] {
            assert_eq!(parse(&item), Err(DescriptorError::Item), "{item}");
        }
    }

    #[test]
    fn every_member_is_required_and_null_fails_like_a_missing_one() {
        let cases = [
            ("blob", DescriptorError::Blob),
            ("alg", DescriptorError::Alg),
            ("key", DescriptorError::Key),
            ("digest", DescriptorError::Digest),
            ("size", DescriptorError::Size),
            ("padded_size", DescriptorError::PaddedSize),
        ];
        for (name, error) in cases {
            assert_eq!(parse(&without(name)), Err(error), "{name} missing");
            assert_eq!(parse(&with(name, Value::Null)), Err(error), "{name} null");
        }
    }

    #[test]
    fn the_first_failing_member_names_the_error() {
        let mut item = item();
        item["key"] = json!("short");
        item["size"] = json!(-1);

        assert_eq!(parse(&item), Err(DescriptorError::Key));
    }

    #[test]
    fn a_blob_id_must_be_twenty_two_characters_of_canonical_base64url() {
        for blob in [
            "0m2JeFP9JgrI1NtrYYWwS",       // 21
            "0m2JeFP9JgrI1NtrYYWwSgA",     // 23
            "0m2JeFP9JgrI1NtrYYWwS+",      // standard alphabet
            "0m2JeFP9JgrI1NtrYYWw==",      // padding
            "0m2JeFP9JgrI1NtrYYWwSh",      // non-zero unused bits
            "0m2JeFP9JgrI1NtrYYWwS\u{e9}", // non-ASCII
        ] {
            assert_eq!(
                parse(&with("blob", json!(blob))),
                Err(DescriptorError::Blob),
                "{blob}"
            );
        }
        assert_eq!(parse(&with("blob", json!(42))), Err(DescriptorError::Blob));
        assert!(BlobId::parse("AAAAAAAAAAAAAAAAAAAAAA").is_some());
        assert!(BlobId::parse("_-_-_-_-_-_-_-_-_-_-_w").is_some());
    }

    #[test]
    fn only_nyx_blob_1_is_an_alg() {
        for alg in [
            json!("nyx-blob-2"),
            json!("NYX-BLOB-1"),
            json!(""),
            json!(1),
        ] {
            assert_eq!(
                parse(&with("alg", alg.clone())),
                Err(DescriptorError::Alg),
                "{alg}"
            );
        }
    }

    #[test]
    fn a_key_or_digest_must_be_thirty_two_bytes_of_canonical_base64url() {
        let not_canonical = format!("{}D", &KEY[..42]); // last character keeps a low bit set
        let cases = [
            json!(&KEY[..42]),
            json!(format!("{KEY}A")),
            json!(format!("{KEY}=")),
            json!(format!("+{}", &KEY[1..])), // the standard alphabet
            json!(not_canonical),
            json!(""),
            json!(["IbGt"]),
        ];
        for value in cases {
            assert_eq!(
                parse(&with("key", value.clone())),
                Err(DescriptorError::Key),
                "key {value}"
            );
            assert_eq!(
                parse(&with("digest", value.clone())),
                Err(DescriptorError::Digest),
                "digest {value}"
            );
        }
    }

    #[test]
    fn sizes_must_be_non_negative_json_integers() {
        for value in [
            json!(-1),
            json!(1.0),
            json!(1e3),
            json!("1"),
            json!(true),
            json!(18_446_744_073_709_551_616.0_f64),
        ] {
            assert_eq!(
                parse(&with("size", value.clone())),
                Err(DescriptorError::Size),
                "size {value}"
            );
            assert_eq!(
                parse(&with("padded_size", value.clone())),
                Err(DescriptorError::PaddedSize),
                "padded_size {value}"
            );
        }
        let beyond_u64: Value =
            serde_json::from_str(r#"{"n": 18446744073709551616}"#).expect("valid JSON");
        assert_eq!(
            parse(&with("size", beyond_u64["n"].clone())),
            Err(DescriptorError::Size)
        );
    }

    #[test]
    fn sizes_the_format_cannot_hold_are_refused() {
        let mut item = item();
        item["size"] = json!(1_025);
        item["padded_size"] = json!(1_024);
        assert_eq!(parse(&item), Err(DescriptorError::Size));

        item["size"] = json!(1);
        item["padded_size"] = json!(104_857_601);
        assert_eq!(parse(&item), Err(DescriptorError::PaddedSize));

        item["size"] = json!(104_857_600);
        item["padded_size"] = json!(104_857_600);
        assert_eq!(parse(&item), Ok(()));

        item["size"] = json!(0);
        item["padded_size"] = json!(0);
        assert_eq!(parse(&item), Ok(()));
    }

    #[test]
    fn debug_never_prints_the_blob_id_the_key_or_the_digest() {
        let descriptor = BlobDescriptor::from_item(&item()).expect("valid");

        let rendered = format!(
            "{descriptor:?} {:?} {:?}",
            descriptor.blob_id(),
            descriptor.key()
        );

        for secret in [BLOB, KEY, DIGEST] {
            assert!(!rendered.contains(secret), "{rendered}");
        }
        assert!(rendered.contains("482113"));
    }

    #[test]
    fn errors_name_the_member_only() {
        let mut item = item();
        item["key"] = json!("secret-looking-value");

        let error = BlobDescriptor::from_item(&item)
            .map(|_| ())
            .expect_err("refused");

        assert_eq!(error.to_string(), "key is missing or malformed");
    }
}
