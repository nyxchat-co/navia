//! The attachment calls as plain Rust: JSON strings and numbers in, `Result<_, crate::Error>` out.
//!
//! The wasm layer ([`super::wasm`]) is a thin wrapper over these, so the native tests exercise
//! the same code the browser runs (`JsError` cannot be built off wasm).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::body::{self, Descriptor};
use super::digest::BlobDigest;
use super::format::{BlobLayout, MAX_PADDED_SIZE};
use super::outbound;
use super::policy::{AttachmentKind, AttachmentPolicy};
use super::sniff::HEAD_SIZE;
use super::verify::{self, Verifier};
use crate::error::{Error, Result};

/// The most bytes of a descriptor body this module reads (receivers accept 64 KiB); a
/// longer one is refused before it is parsed.
const MAX_BODY_TEXT: usize = body::MAX_BODY_BYTES * 2;

/// A whole number of bytes from 0 to 100 MiB, from a JS number.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for anything else: NaN, infinity, a fraction, a negative number or
/// one past 100 MiB. (A `u32` parameter would wrap 4 GiB + 100 to 100 without a word.)
pub fn size_from(value: f64, what: &str) -> Result<u64> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= MAX_PADDED_SIZE as f64
    {
        // Exact: a whole number in 0..=104 857 600.
        Ok(value as u64)
    } else {
        Err(Error::invalid(format!(
            "{what} must be a whole number of bytes from 0 to {MAX_PADDED_SIZE}"
        )))
    }
}

fn parse_json(text: &str) -> Result<Value> {
    if text.len() > MAX_BODY_TEXT {
        return Err(Error::invalid("descriptor body is too long"));
    }
    serde_json::from_str(text).map_err(|_| Error::malformed("not JSON"))
}

/// The `index`th item of a descriptor body, as JSON.
///
/// # Errors
///
/// [`Error::Malformed`] for a body that is not JSON, [`Error::InvalidArgument`] for no such item.
pub fn item_value(body_json: &str, index: u32) -> Result<Value> {
    let body = parse_json(body_json)?;
    body.get("items")
        .and_then(Value::as_array)
        .and_then(|items| items.get(index as usize))
        .cloned()
        .ok_or_else(|| Error::invalid("no such item"))
}

/// One validated item, without its key.
#[derive(Serialize)]
struct ItemSummary<'a> {
    kind: &'static str,
    media_type: &'a str,
    blob: &'a str,
    digest: String,
    size: u64,
    padded_size: u64,
    ct_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    filename: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thumb: Option<String>,
}

#[derive(Serialize)]
struct DescriptorSummary<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<&'a str>,
    items: Vec<ItemSummary<'a>>,
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Checks the body of a `navia-media/1.0/attachment` message (at most 64 KiB, `v` 1, 1 to 10 items,
/// every item's members and ranges, the caption, the thumbnail, the filename sanitised) and returns
/// the validated items as JSON without their keys:
/// `{ "text"?, "items": [{ kind, media_type, blob, digest, size, padded_size, ct_size,
/// filename?, thumb? }] }` (`digest` and `thumb` base64url).
///
/// The body's size is measured as serde_json writes it compactly, as the gateway did.
///
/// # Errors
///
/// [`Error::Descriptor`] naming the rule and the item that broke it; one item that fails refuses
/// the whole body.
pub fn parse_attachment_body(body_json: &str) -> Result<String> {
    let value = parse_json(body_json)?;
    let descriptor: Descriptor = body::parse(&value, body::body_size(&value))?;
    let items = descriptor
        .items
        .iter()
        .map(|item| ItemSummary {
            kind: item.kind.as_str(),
            media_type: &item.media_type,
            blob: item.blob.blob_id().as_str(),
            digest: base64_url(item.blob.digest().as_bytes()),
            size: item.blob.layout().size(),
            padded_size: item.blob.layout().padded_size(),
            ct_size: item.blob.ciphertext_size(),
            filename: item.filename.as_deref(),
            thumb: item.thumb.as_ref().map(|thumb| base64_url(thumb)),
        })
        .collect();
    serde_json::to_string(&DescriptorSummary {
        text: descriptor.text.as_deref(),
        items,
    })
    .map_err(|_| Error::malformed("summary does not serialise"))
}

/// What the first bytes of an item are and whether that fits its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffReport {
    /// Whether the sniffed type fits the item's `kind`.
    pub fits: bool,
    /// The sniffed media type.
    pub media_type: &'static str,
    /// The extension a saved file takes, or `None` for a type saved as `.bin`.
    pub extension: Option<&'static str>,
}

/// Names the first bytes of an item (up to 4 096 are read) and checks them against `kind`.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a kind that is not `image`, `video`, `voice` or `file`.
pub fn sniff_head(kind: &str, head: &[u8]) -> Result<SniffReport> {
    let kind = parse_kind(kind)?;
    let (fits, sniffed) = match verify::check_head(kind, None, &head[..head.len().min(HEAD_SIZE)]) {
        Ok(sniffed) => (true, sniffed),
        Err(sniffed) => (false, sniffed),
    };
    Ok(SniffReport {
        fits,
        media_type: sniffed.media_type(),
        extension: sniffed.extension(),
    })
}

/// The kind an item declares (`image`, `video`, `voice` or `file`).
///
/// # Errors
///
/// [`Error::InvalidArgument`] for any other string.
pub fn parse_kind(kind: &str) -> Result<AttachmentKind> {
    AttachmentKind::parse(kind).ok_or_else(|| Error::invalid("unknown kind"))
}

/// The layout and digest of an object from the numbers and bytes a page passes: the same checks
/// for every decryptor constructor.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a size that is not a whole number of bytes in range, and
/// `blob_invalid_parameters` for sizes the format cannot hold or a digest that is not 32 bytes.
pub fn object_params(
    size: f64,
    padded_size: f64,
    digest: &[u8],
) -> Result<(BlobLayout, BlobDigest)> {
    let layout = BlobLayout::new(
        size_from(size, "size")?,
        size_from(padded_size, "padded_size")?,
    )
    .map_err(Error::from)?;
    let digest = BlobDigest::from_slice(digest).map_err(Error::from)?;
    Ok((layout, digest))
}

/// A [`Verifier`] that also holds the first bytes of content to the item's kind before any
/// content is handed on. Once a check fails, every later call returns the same error.
///
/// With no kind (a decryptor made from a key, sizes and digest alone) no such check runs.
pub struct GatedVerifier {
    verifier: Verifier,
    kind: Option<AttachmentKind>,
    /// The item's `media_type`, which an image's sniffed bytes must match.
    claimed: Option<String>,
    /// Whether the kind check has run (it runs once, when the first chunk opens).
    checked: bool,
    /// The type the first bytes named when they did not fit the kind.
    refused: Option<&'static str>,
}

impl GatedVerifier {
    /// Wraps `verifier`; with `Some(kind)`, the first chunk's bytes are checked against it.
    #[must_use]
    pub fn new(verifier: Verifier, kind: Option<AttachmentKind>) -> Self {
        Self {
            verifier,
            kind,
            claimed: None,
            checked: kind.is_none(),
            refused: None,
        }
    }

    /// Holds an image's first bytes to the `media_type` the descriptor claims for it, not only to
    /// the kind.
    #[must_use]
    pub fn claiming(mut self, media_type: &str) -> Self {
        self.claimed = Some(media_type.to_owned());
        self
    }

    /// Takes the next bytes of the object and returns the content of the chunks that opened.
    ///
    /// # Errors
    ///
    /// `blob_*` for the first check that fails, and [`Error::Refused`] naming the sniffed type when
    /// the first chunk is not of the declared kind; no content is returned with either.
    pub fn push(&mut self, piece: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(sniffed) = self.refused {
            return Err(Error::Refused { sniffed });
        }
        let mut content = Zeroizing::new(Vec::new());
        self.verifier
            .feed(piece, |opened| content.extend_from_slice(opened))
            .map_err(Error::from)?;
        // The kind check runs before anything is returned: content that the first chunk's bytes
        // show to be of another kind is wiped here (with the rest of this call's chunks).
        if let (false, true, Some(kind)) = (self.checked, self.verifier.head_ready(), self.kind) {
            self.checked = true;
            if let Err(sniffed) =
                verify::check_head(kind, self.claimed.as_deref(), self.verifier.head())
            {
                let sniffed = sniffed.media_type();
                self.refused = Some(sniffed);
                return Err(Error::Refused { sniffed });
            }
        }
        Ok(content)
    }

    /// Whether the first chunk has opened and was not refused.
    #[must_use]
    pub fn head_ready(&self) -> bool {
        self.refused.is_none() && self.verifier.head_ready()
    }

    /// The first bytes of content; empty once refused.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        if self.refused.is_some() {
            &[]
        } else {
            self.verifier.head()
        }
    }

    /// Object bytes still expected.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.verifier.remaining()
    }

    /// The whole-object checks: length, digest and zero padding.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] after a refusal, otherwise the `blob_*` check that failed.
    pub fn finish(&mut self) -> Result<()> {
        if let Some(sniffed) = self.refused {
            return Err(Error::Refused { sniffed });
        }
        self.verifier.finish().map_err(Error::from)
    }
}

/// The policy as the page keeps it: `{ "receive": [kinds], "send": [kinds], "max_bytes": n }`. A
/// missing member takes its default; a kind name the policy does not know is dropped, as
/// the gateway did.
#[derive(Deserialize)]
struct PolicyJson {
    receive: Option<Vec<String>>,
    send: Option<Vec<String>>,
    max_bytes: Option<u64>,
}

/// The policy `json` describes.
///
/// # Errors
///
/// [`Error::Malformed`] for JSON that is not an object of that shape.
pub fn policy_from(json: &str) -> Result<AttachmentPolicy> {
    let parsed: PolicyJson =
        serde_json::from_str(json).map_err(|_| Error::malformed("policy is not a JSON object"))?;
    let kinds = |names: Vec<String>| -> Vec<AttachmentKind> {
        names
            .iter()
            .filter_map(|name| AttachmentKind::parse(name))
            .collect()
    };
    let default = AttachmentPolicy::default();
    Ok(AttachmentPolicy {
        receive: parsed.receive.map_or(default.receive, kinds),
        send: parsed.send.map_or(default.send, kinds),
        max_bytes: parsed.max_bytes.unwrap_or(default.max_bytes),
    })
}

/// Whether an item of `kind` and `padded_size` is inside the organisation's policy
/// ([`AttachmentPolicy::admits`]). A `padded_size` that is not a whole number of bytes is not
/// admitted.
///
/// # Errors
///
/// [`Error::Malformed`] for a policy that does not read, [`Error::InvalidArgument`] for an unknown
/// kind.
pub fn policy_admits(policy_json: &str, kind: &str, padded_size: f64) -> Result<bool> {
    let policy = policy_from(policy_json)?;
    let kind = AttachmentKind::parse(kind).ok_or_else(|| Error::invalid("unknown kind"))?;
    if !(padded_size.is_finite() && padded_size >= 0.0 && padded_size.fract() == 0.0) {
        return Ok(false);
    }
    // Exact for every value a policy can admit (at most 100 MiB); a larger one saturates and the
    // comparison refuses it.
    Ok(policy.admits(kind, padded_size as u64))
}

/// Whether the source's `features` body says it receives an organisation image. False for
/// anything that does not read.
#[must_use]
pub fn source_receives_image(features_json: &str) -> bool {
    serde_json::from_str::<Value>(features_json)
        .is_ok_and(|value| outbound::source_receives_image(Some(&value)))
}
