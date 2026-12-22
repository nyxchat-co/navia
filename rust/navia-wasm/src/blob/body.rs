//! The body of `navia-media/1.0/attachment` as the gateway receives it in a
//! whistle thread.
//!
//! The readings are those of the app's `AttachmentDescriptorCodec`, member for
//! member:
//!
//! - The body is measured, not parsed, for its size: the UTF-8 length of the
//!   body as serde_json writes it compactly, every number as the sender wrote
//!   it ([`body_size`]), at most 65 536 bytes.
//! - A member that is JSON `null` is read as absent: an optional one is then
//!   missing, a required one fails.
//! - Integers are JSON integers: `1.0`, `1e3`, strings and booleans fail, and
//!   so does an integer beyond `u64`.
//! - Members that mean nothing for an item's kind (a `thumb` on a voice note, a
//!   `filename` on an image) are ignored without being checked, like unknown
//!   members.
//! - The caption counts Unicode scalar values, at most 16 000 in a whistle
//!   thread, and holds no U+0000; an empty caption is no caption.
//! - A thumbnail is a baseline JPEG of at most 2 048 bytes whose frame header
//!   says at most 128 px on either side, read from its header alone. The
//!   bytes that pass are kept with the item, which the inbound arm seals.
//! - `filename` is kept only on a `file`, sanitised.
//!
//! One item that fails drops the whole message. The [`Refusal`] names the
//! rule and the item, never a value.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::descriptor::{BlobDescriptor, DescriptorError};
use super::policy::AttachmentKind;
use super::{animated, filename, sniff};

/// The largest body a receiver accepts, in bytes.
pub const MAX_BODY_BYTES: usize = 65_536;

/// Items in one descriptor, at most.
pub const MAX_ITEMS: usize = 10;

/// The longest caption in a whistle thread, in characters.
pub const MAX_CAPTION_CHARS: usize = 16_000;

/// The largest width or height an `image` or `video` may state.
pub const MAX_DIMENSION: u64 = 16_384;

/// The longest voice note, in milliseconds.
pub const MAX_VOICE_DURATION_MS: u64 = 1_800_000;

/// The longest video, in milliseconds.
pub const MAX_VIDEO_DURATION_MS: u64 = 10_800_000;

/// The largest thumbnail, in bytes.
pub const MAX_THUMBNAIL_BYTES: usize = 2_048;

/// The largest side of a thumbnail, in pixels.
pub const MAX_THUMBNAIL_SIDE: u16 = 128;

/// The longest waveform, in bytes.
pub const MAX_WAVEFORM_BYTES: usize = 100;

/// The longest `media_type` of a `file`.
pub const MAX_FILE_MEDIA_TYPE_CHARS: usize = 127;

/// The rule a descriptor broke. It names a member, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// The body is over 65 536 bytes.
    BodyTooLarge,
    /// `v` is not the integer 1.
    Version,
    /// `text` is not a string, holds U+0000, or is over 16 000 characters.
    Text,
    /// `items` is missing, not an array, or holds no item or more than ten.
    Items,
    /// An entry of `items` is not an object.
    Item,
    /// `kind` is missing or not one of the four.
    Kind,
    /// `media_type` is missing or not allowed for the kind.
    MediaType,
    /// `blob` is missing or malformed.
    Blob,
    /// `alg` is missing or not `nyx-blob-1`.
    Alg,
    /// `key` is missing or malformed.
    Key,
    /// `digest` is missing or malformed.
    Digest,
    /// `size` is missing, malformed or above `padded_size`.
    Size,
    /// `padded_size` is missing, malformed or above 100 MiB.
    PaddedSize,
    /// `width` or `height` is missing or out of range for an image or video.
    Dimensions,
    /// `duration_ms` is missing or out of range for a voice note or video.
    Duration,
    /// `thumb` is not a small baseline JPEG.
    Thumbnail,
    /// `waveform` is not 1 to 100 bytes.
    Waveform,
    /// `filename` is not a string.
    Filename,
}

impl Rejection {
    /// A fixed code for a log line.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::BodyTooLarge => "body_too_large",
            Self::Version => "version",
            Self::Text => "text",
            Self::Items => "items",
            Self::Item => "item",
            Self::Kind => "kind",
            Self::MediaType => "media_type",
            Self::Blob => "blob",
            Self::Alg => "alg",
            Self::Key => "key",
            Self::Digest => "digest",
            Self::Size => "size",
            Self::PaddedSize => "padded_size",
            Self::Dimensions => "dimensions",
            Self::Duration => "duration",
            Self::Thumbnail => "thumbnail",
            Self::Waveform => "waveform",
            Self::Filename => "filename",
        }
    }
}

/// Why a descriptor is dropped: the rule, and the item for an item rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub struct Refusal {
    /// The rule.
    pub rule: Rejection,
    /// The index of the item that broke it, for an item rule.
    pub item: Option<usize>,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.item {
            Some(index) => write!(f, "{} at item {index}", self.rule.code()),
            None => f.write_str(self.rule.code()),
        }
    }
}

/// One validated item: what the gateway stores of it.
///
/// `Debug` shows the kind and the sizes: never the blob id, the key, the
/// digest, the thumbnail or the filename.
#[derive(Clone)]
pub struct Item {
    /// Its kind.
    pub kind: AttachmentKind,
    /// The claimed `media_type`.
    pub media_type: String,
    /// The blob members.
    pub blob: BlobDescriptor,
    /// The sanitised filename, on a `file` only.
    pub filename: Option<String>,
    /// The thumbnail's bytes, on an `image` or a `video` that carried one:
    /// a baseline JPEG of at most 2 048 bytes and 128 px. Wiped when dropped.
    pub thumb: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("kind", &self.kind)
            .field("blob", &self.blob)
            .finish_non_exhaustive()
    }
}

/// A validated descriptor.
#[derive(Clone)]
pub struct Descriptor {
    /// The caption; `None` when there is none or it is empty.
    pub text: Option<String>,
    /// The items, in order, 1 to 10.
    pub items: Vec<Item>,
}

impl fmt::Debug for Descriptor {
    /// The items only; never the caption.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Descriptor")
            .field("items", &self.items)
            .finish_non_exhaustive()
    }
}

/// The size held to [`MAX_BODY_BYTES`]: the UTF-8 length of
/// `body` as serde_json writes it compactly. serde_json keeps every number as
/// the sender wrote it in this build (`arbitrary_precision`, which navia's
/// crates turn on), so this is the length of the body text that arrived.
#[must_use]
pub fn body_size(body: &Value) -> usize {
    // Writing a `Value` fails only for a map key that is not a string, which
    // a `Value` cannot hold; a failure reads as too large all the same.
    serde_json::to_vec(body).map_or(usize::MAX, |text| text.len())
}

/// Checks a body of `body_bytes` bytes ([`body_size`]).
///
/// # Errors
///
/// The first rule that fails, as a [`Refusal`].
pub fn parse(body: &Value, body_bytes: usize) -> Result<Descriptor, Refusal> {
    let whole = |rule| Refusal { rule, item: None };
    if body_bytes > MAX_BODY_BYTES {
        return Err(whole(Rejection::BodyTooLarge));
    }
    let body = body.as_object().ok_or(whole(Rejection::Version))?;
    if integer(body, "v") != Some(1) {
        return Err(whole(Rejection::Version));
    }
    let items = optional(body, "items")
        .and_then(Value::as_array)
        .filter(|items| (1..=MAX_ITEMS).contains(&items.len()))
        .ok_or(whole(Rejection::Items))?;
    let text = match optional(body, "text") {
        None => None,
        Some(Value::String(text)) => Some(text),
        Some(_) => return Err(whole(Rejection::Text)),
    };
    if let Some(text) = text {
        if text.contains('\0') || text.chars().count() > MAX_CAPTION_CHARS {
            return Err(whole(Rejection::Text));
        }
    }

    let items = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            parse_item(item).map_err(|rule| Refusal {
                rule,
                item: Some(index),
            })
        })
        .collect::<Result<Vec<Item>, Refusal>>()?;
    Ok(Descriptor {
        text: text.filter(|text| !text.is_empty()).cloned(),
        items,
    })
}

/// One item against the member table, in table order.
fn parse_item(item: &Value) -> Result<Item, Rejection> {
    let fields = item.as_object().ok_or(Rejection::Item)?;
    let kind = optional(fields, "kind")
        .and_then(Value::as_str)
        .and_then(AttachmentKind::parse)
        .ok_or(Rejection::Kind)?;
    let media_type = optional(fields, "media_type")
        .and_then(Value::as_str)
        .filter(|media_type| is_allowed_media_type(kind, media_type))
        .ok_or(Rejection::MediaType)?;
    let blob = BlobDescriptor::from_item(item).map_err(|error| match error {
        DescriptorError::Item => Rejection::Item,
        DescriptorError::Blob => Rejection::Blob,
        DescriptorError::Alg => Rejection::Alg,
        DescriptorError::Key => Rejection::Key,
        DescriptorError::Digest => Rejection::Digest,
        DescriptorError::Size => Rejection::Size,
        DescriptorError::PaddedSize => Rejection::PaddedSize,
    })?;

    let animated = animated::Format::from_media_type(media_type).is_some();
    if animated
        && integer(fields, "size").is_some_and(|size| size > animated::MAX_ANIMATED_BYTES as u64)
    {
        return Err(Rejection::Size);
    }
    let has_frame = matches!(kind, AttachmentKind::Image | AttachmentKind::Video);
    if has_frame {
        let mut pixels = 1;
        for side in ["width", "height"] {
            pixels *= integer(fields, side)
                .filter(|side| (1..=MAX_DIMENSION).contains(side))
                .ok_or(Rejection::Dimensions)?;
        }
        if animated && pixels > animated::MAX_PIXELS {
            return Err(Rejection::Dimensions);
        }
    }
    let longest = match kind {
        AttachmentKind::Voice => Some(MAX_VOICE_DURATION_MS),
        AttachmentKind::Video => Some(MAX_VIDEO_DURATION_MS),
        AttachmentKind::Image | AttachmentKind::File => None,
    };
    if let Some(longest) = longest {
        integer(fields, "duration_ms")
            .filter(|duration| (1..=longest).contains(duration))
            .ok_or(Rejection::Duration)?;
    }
    let thumb = match optional(fields, "thumb") {
        Some(thumb) if has_frame => Some(check_thumbnail(thumb)?),
        _ => None,
    };
    if kind == AttachmentKind::Voice {
        if let Some(waveform) = optional(fields, "waveform") {
            let bytes = waveform
                .as_str()
                .and_then(decode)
                .ok_or(Rejection::Waveform)?;
            if !(1..=MAX_WAVEFORM_BYTES).contains(&bytes.len()) {
                return Err(Rejection::Waveform);
            }
        }
    }
    let filename = match (kind, optional(fields, "filename")) {
        (AttachmentKind::File, Some(name)) => Some(filename::sanitize(
            name.as_str().ok_or(Rejection::Filename)?,
        )),
        _ => None,
    };

    Ok(Item {
        kind,
        media_type: media_type.to_string(),
        blob,
        filename,
        thumb,
    })
}

/// A baseline JPEG of at most 2 048 bytes, starting `FF D8 FF`, whose frame
/// header says at most 128 px on either side: its bytes.
fn check_thumbnail(thumb: &Value) -> Result<Zeroizing<Vec<u8>>, Rejection> {
    thumb
        .as_str()
        .and_then(thumbnail)
        .ok_or(Rejection::Thumbnail)
}

/// The thumbnail `text` encodes, as canonical unpadded base64url, when it is
/// one ([`is_thumbnail`]). Text longer than 2 048 bytes encode to is refused
/// before it is decoded.
#[must_use]
pub fn thumbnail(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    if text.len() > (MAX_THUMBNAIL_BYTES * 4).div_ceil(3) {
        return None;
    }
    decode(text).filter(|bytes| is_thumbnail(bytes))
}

/// Whether `bytes` is a thumbnail: a baseline JPEG of at most
/// 2 048 bytes, starting `FF D8 FF`, whose frame header says at most 128 px
/// on either side. Only the header is read; no pixel is decoded. The inbound
/// arm holds a source's `thumb` to it, and the upload route an operator's.
#[must_use]
pub fn is_thumbnail(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_THUMBNAIL_BYTES || !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return false;
    }
    let sides = 1..=MAX_THUMBNAIL_SIDE;
    sniff::jpeg_frame(bytes).is_some_and(|frame| {
        frame.baseline && sides.contains(&frame.width) && sides.contains(&frame.height)
    })
}

/// Whether a `kind` item may claim `media_type`: exactly
/// the allowlisted types for the three media kinds, and for a `file` any
/// lowercase `type/subtype` of RFC 6838's restricted-name characters, at most
/// 127 characters, with no parameters.
fn is_allowed_media_type(kind: AttachmentKind, media_type: &str) -> bool {
    match kind {
        AttachmentKind::Image => matches!(
            media_type,
            "image/jpeg" | "image/png" | "image/gif" | "image/webp" | "image/apng"
        ),
        AttachmentKind::Video => media_type == "video/mp4",
        AttachmentKind::Voice => media_type == "audio/mp4",
        AttachmentKind::File => is_file_media_type(media_type),
    }
}

fn is_file_media_type(media_type: &str) -> bool {
    let restricted_name = |name: &str| {
        let mut bytes = name.bytes();
        bytes
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(
                        byte,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    media_type.len() <= MAX_FILE_MEDIA_TYPE_CHARS
        && media_type
            .split_once('/')
            .is_some_and(|(type_, subtype)| restricted_name(type_) && restricted_name(subtype))
}

/// The member `name`, with JSON `null` read as absent.
fn optional<'a>(fields: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    fields.get(name).filter(|value| !value.is_null())
}

/// The member `name` when it is a JSON integer from 0 to `u64::MAX`.
fn integer(fields: &Map<String, Value>, name: &str) -> Option<u64> {
    optional(fields, name).and_then(Value::as_u64)
}

/// The bytes of canonical unpadded base64url. Wiped when dropped.
fn decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    URL_SAFE_NO_PAD.decode(text).ok().map(Zeroizing::new)
}

#[cfg(test)]
mod tests;
