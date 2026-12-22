//! The wasm-bindgen surface of the attachment code (`--target web`). See `API.md`.
//!
//! The key is a handle ([`AttachmentKey`]): `K` is wiped when the handle is freed, and no getter
//! returns its bytes. It reaches JS in exactly one form that is not sealed:
//! [`BlobEncryptor::descriptor_members`] returns the members of the item's descriptor, `key`
//! (base64url of `K`) among them, because the source needs it. That is a JS string, which cannot be
//! wiped: the page puts it into the message body, packs the message at once and drops it. Otherwise
//! `K` leaves sealed under the content key ([`crate::wasm::ContentKey::seal_attachment_key`]).
//!
//! Sizes cross as JS numbers (`f64`) and are validated (a whole number from 0 to 100 MiB): a
//! `u32` parameter would wrap a size of 4 GiB + 100 to 100 without a word.
//!
//! Streaming: the page feeds the ciphertext through [`BlobDecryptor::push`] in pieces of any size
//! and gets back the plaintext of each chunk that opened; the whole-object checks (digest, zero
//! padding) are [`BlobDecryptor::finish`], and nothing it returned counts until `finish` has
//! returned. The encryptor is the same shape the other way.

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::animated;
use super::api;
use super::buckets;
use super::descriptor::BlobDescriptor;
use super::digest::BlobDigest;
use super::filename;
use super::format::{
    AttachmentKey as CoreKey, BlobEncryptor as CoreEncryptor, BlobLayout, MAX_PADDED_SIZE,
};
use super::outbound::{self, ImageRefusal};
use super::policy::AttachmentKind;
use super::verify::Verifier;
use crate::error::Error;
use crate::wasm::js_err;

/// The bytes of `plaintext` as a `Uint8Array`, wiped on the Rust side.
fn out(plaintext: Zeroizing<Vec<u8>>) -> Uint8Array {
    Uint8Array::from(&plaintext[..])
}

/// `K`, an attachment's 32-byte key, as a handle. It has no getter for its bytes.
#[wasm_bindgen]
pub struct AttachmentKey(pub(crate) CoreKey);

#[wasm_bindgen]
impl AttachmentKey {
    /// A fresh random key, for an item the operator uploads (an organisation image). One per blob.
    pub fn generate() -> Result<AttachmentKey, JsError> {
        CoreKey::generate()
            .map(AttachmentKey)
            .map_err(|err| js_err(err.into()))
    }

    /// The key of item `index` in a descriptor body (`body_json`, the `body` of a
    /// `navia-media/1.0/attachment` message), after the body passed [`parse_attachment_body`].
    pub fn from_descriptor_item(body_json: &str, index: u32) -> Result<AttachmentKey, JsError> {
        let item = api::item_value(body_json, index).map_err(js_err)?;
        BlobDescriptor::from_item(&item)
            .map(|descriptor| AttachmentKey(descriptor.key().clone()))
            .map_err(|err| js_err(err.into()))
    }
}

// Encrypt

/// Encrypts one `nyx-blob-1` object as the content arrives. The object is [`header`] followed by
/// the output of every [`push`] and then [`finish`], in order.
///
/// [`header`]: BlobEncryptor::header
/// [`push`]: BlobEncryptor::push
/// [`finish`]: BlobEncryptor::finish
#[wasm_bindgen]
pub struct BlobEncryptor {
    inner: Option<CoreEncryptor>,
    key: CoreKey,
    layout: BlobLayout,
    header: [u8; super::format::HEADER_SIZE],
    done: Option<BlobDigest>,
}

#[wasm_bindgen]
impl BlobEncryptor {
    /// Starts an object for `size` bytes of content, padded to its size class, under `key`, with a
    /// fresh salt. `size` is exactly the content's length; the descriptor states it.
    #[wasm_bindgen(constructor)]
    pub fn new(key: &AttachmentKey, size: f64) -> Result<BlobEncryptor, JsError> {
        let layout = BlobLayout::bucketed(api::size_from(size, "size").map_err(js_err)?)
            .map_err(|err| js_err(Error::from(err)))?;
        Self::start(key, layout)
    }

    /// Starts an organisation image for a source: padded to exactly 2 097 152 bytes, the one size
    /// class, whatever the image's size. Run [`check_organisation_image`] first.
    pub fn for_organisation_image(
        key: &AttachmentKey,
        size: f64,
    ) -> Result<BlobEncryptor, JsError> {
        let layout = outbound::layout(api::size_from(size, "size").map_err(js_err)?)
            .map_err(|err| js_err(Error::from(err)))?;
        Self::start(key, layout)
    }

    fn start(key: &AttachmentKey, layout: BlobLayout) -> Result<BlobEncryptor, JsError> {
        let inner = CoreEncryptor::new(&key.0, layout).map_err(|err| js_err(err.into()))?;
        let header = *inner.header();
        Ok(BlobEncryptor {
            inner: Some(inner),
            key: key.0.clone(),
            layout,
            header,
            done: None,
        })
    }

    /// The 72-byte header, which goes first.
    pub fn header(&self) -> Uint8Array {
        Uint8Array::from(&self.header[..])
    }

    /// Takes the next content bytes, of any size, and returns the sealed chunks they completed
    /// (possibly none, possibly several). Throws `[blob_content_size]` for content beyond `size`.
    pub fn push(&mut self, content: &[u8]) -> Result<Uint8Array, JsError> {
        let encryptor = self
            .inner
            .as_mut()
            .ok_or_else(|| js_err(Error::invalid("the object is finished")))?;
        let mut sealed = Vec::new();
        let mut rest = content;
        loop {
            match encryptor.seal_next(&mut rest) {
                Ok(Some(chunk)) => sealed.extend_from_slice(chunk),
                Ok(None) => return Ok(Uint8Array::from(&sealed[..])),
                Err(err) => {
                    // A failed push leaves the stream at an unknown place: the object cannot be
                    // finished, so `finish` and `push` refuse from here on.
                    self.inner = None;
                    return Err(js_err(err.into()));
                }
            }
        }
    }

    /// Seals what is left (the chunks of padding only) and returns it. Throws
    /// `[blob_content_size]` when less than `size` bytes were pushed. After it, the digest and
    /// [`descriptor_members`](Self::descriptor_members) are available.
    pub fn finish(&mut self) -> Result<Uint8Array, JsError> {
        let mut encryptor = self
            .inner
            .take()
            .ok_or_else(|| js_err(Error::invalid("the object is finished")))?;
        let mut sealed = Vec::new();
        let mut nothing: &[u8] = &[];
        while let Some(chunk) = encryptor
            .seal_next(&mut nothing)
            .map_err(|err| js_err(err.into()))?
        {
            sealed.extend_from_slice(chunk);
        }
        let blob = encryptor.finish().map_err(|err| js_err(err.into()))?;
        self.done = Some(blob.digest);
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// The content length the object was started for.
    pub fn size(&self) -> f64 {
        self.layout.size() as f64
    }

    /// `padded_size`.
    pub fn padded_size(&self) -> f64 {
        self.layout.padded_size() as f64
    }

    /// `ct_size`: the exact length of the object, which the upload grant is asked for.
    pub fn ct_size(&self) -> f64 {
        self.layout.ciphertext_size() as f64
    }

    /// The SHA-256 of the whole object, 32 bytes, once [`finish`](Self::finish) has run.
    pub fn digest(&self) -> Result<Uint8Array, JsError> {
        let digest = self
            .done
            .ok_or_else(|| js_err(Error::invalid("the object is not finished")))?;
        Ok(Uint8Array::from(&digest.as_bytes()[..]))
    }

    /// The blob members of the descriptor item (`blob`, `alg`, `key`, `digest`, `size`,
    /// `padded_size`) as a JSON object, to merge with the item's `kind`, `media_type` and the rest.
    /// `blob_id` is the id the mediator minted for the upload. This is the one place `K` leaves
    /// wasm in the clear: it goes into a DIDComm message that is packed straight after.
    pub fn descriptor_members(&self, blob_id: &str) -> Result<String, JsError> {
        let digest = self
            .done
            .ok_or_else(|| js_err(Error::invalid("the object is not finished")))?;
        let blob_id = super::descriptor::BlobId::parse(blob_id)
            .ok_or_else(|| js_err(Error::invalid("blob id is not 22 characters of base64url")))?;
        let descriptor = BlobDescriptor::new(blob_id, self.key.clone(), digest, self.layout);
        let mut members = serde_json::Map::new();
        descriptor.write_members(&mut members);
        serde_json::to_string(&members)
            .map_err(|_| js_err(Error::malformed("members do not serialise")))
    }
}

// Decrypt

/// Verifies and decrypts one object as its bytes arrive: the length, the header and its
/// commitment, every chunk under its index and final flag, then at [`finish`] the digest and the
/// zero padding. Once a check fails, every later call throws the same error.
///
/// [`finish`]: BlobDecryptor::finish
#[wasm_bindgen]
pub struct BlobDecryptor {
    gate: api::GatedVerifier,
}

impl BlobDecryptor {
    /// The one place a decryptor is made: the verifier, and the kind its first bytes are held to
    /// (when it has one).
    fn gated(verifier: Verifier, kind: Option<AttachmentKind>) -> BlobDecryptor {
        BlobDecryptor {
            gate: api::GatedVerifier::new(verifier, kind),
        }
    }
}

#[wasm_bindgen]
impl BlobDecryptor {
    /// Starts checking an object of `size` content bytes padded to `padded_size`, against the
    /// descriptor's `digest` (32 bytes), under `key`. No kind is enforced: use `sniff_head`, or
    /// [`for_attachment_key`](Self::for_attachment_key).
    #[wasm_bindgen(constructor)]
    pub fn new(
        key: &AttachmentKey,
        size: f64,
        padded_size: f64,
        digest: &[u8],
    ) -> Result<BlobDecryptor, JsError> {
        let (layout, digest) = api::object_params(size, padded_size, digest).map_err(js_err)?;
        Ok(Self::gated(
            Verifier::for_object(&key.0, layout, digest),
            None,
        ))
    }

    /// Starts checking an object under a key handle, with its `kind` (`image`, `video`, `voice`
    /// or `file`) enforced inside wasm exactly as in
    /// [`for_descriptor_item`](Self::for_descriptor_item): `K` stays in the handle, and a first
    /// chunk of a type the kind does not allow makes that `push` throw `[refused]` with none of
    /// the content returned. The sizes and digest are validated as in `new`. Throws
    /// `[invalid_argument]` for a kind that is not one of the four.
    pub fn for_attachment_key(
        key: &AttachmentKey,
        kind: &str,
        size: f64,
        padded_size: f64,
        digest: &[u8],
    ) -> Result<BlobDecryptor, JsError> {
        let kind = api::parse_kind(kind).map_err(js_err)?;
        let (layout, digest) = api::object_params(size, padded_size, digest).map_err(js_err)?;
        Ok(Self::gated(
            Verifier::for_object(&key.0, layout, digest),
            Some(kind),
        ))
    }

    /// Starts checking the object item `index` of a descriptor body names (its `key`, sizes and
    /// `digest`), after the body passed [`parse_attachment_body`].
    ///
    /// The item's `kind` is enforced here: when the first chunk opens, its first bytes are
    /// sniffed, and a type the kind does not allow (an image that is not JPEG, PNG, GIF or WebP, or whose type does not match its `media_type`, a video that
    /// is not MP4, ...) makes that `push` throw `[refused]` with none of the content returned, and
    /// every later call throw it too. [`head`](Self::head) then stays empty.
    pub fn for_descriptor_item(body_json: &str, index: u32) -> Result<BlobDecryptor, JsError> {
        let item = api::item_value(body_json, index).map_err(js_err)?;
        let descriptor = BlobDescriptor::from_item(&item).map_err(|err| js_err(err.into()))?;
        let kind = item
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .and_then(AttachmentKind::parse)
            .ok_or_else(|| js_err(Error::invalid("the item has no kind this module knows")))?;
        let media_type = item
            .get("media_type")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| js_err(Error::invalid("the item has no media_type")))?;
        let mut decryptor = Self::gated(Verifier::new(&descriptor), Some(kind));
        decryptor.gate = decryptor.gate.claiming(media_type);
        Ok(decryptor)
    }

    /// Takes the next bytes of the object, of any size, and returns the content of every chunk
    /// that opened in them, in order (empty when none did yet). Throws `[blob_*]` at the first
    /// check that fails, among them `[blob_trailing_data]` for a piece that would take the object
    /// past `ct_size`. What it returned is not good until [`finish`](Self::finish) returns.
    pub fn push(&mut self, piece: &[u8]) -> Result<Uint8Array, JsError> {
        self.gate.push(piece).map(out).map_err(js_err)
    }

    /// Whether the first chunk has opened, so [`head`](Self::head) holds the first bytes of
    /// content (up to 4 096) for [`sniff_head`].
    pub fn head_ready(&self) -> bool {
        self.gate.head_ready()
    }

    /// The first 4 096 bytes of content, or fewer while the first chunk is still to open or when
    /// the content is shorter. Empty once refused.
    pub fn head(&self) -> Uint8Array {
        Uint8Array::from(self.gate.head())
    }

    /// Object bytes still expected.
    pub fn remaining(&self) -> f64 {
        self.gate.remaining() as f64
    }

    /// The checks that need the whole object: it arrived complete (`[blob_truncated]`), its
    /// digest is the descriptor's (`[blob_digest_mismatch]`) and its padding is zero
    /// (`[blob_non_zero_padding]`). Until it returns, the item is not available.
    pub fn finish(&mut self) -> Result<(), JsError> {
        self.gate.finish().map_err(js_err)
    }
}

// Checks the server can no longer make

/// Checks the body of a `navia-media/1.0/attachment` message (at most 64 KiB, `v` 1, 1 to 10
/// items, every item's members and ranges, the caption, the thumbnail, the filename sanitised) and
/// returns the validated items as JSON without their keys:
/// `{ "text"?, "items": [{ kind, media_type, blob, digest, size, padded_size, ct_size,
/// filename?, thumb? }] }` (`digest` and `thumb` base64url). One item that fails refuses the whole
/// body (`[descriptor]`, naming the rule and the item). `width`, `height`, `duration_ms` and
/// `waveform` are validated here and read by the page from its own copy of the body.
#[wasm_bindgen]
pub fn parse_attachment_body(body_json: &str) -> Result<String, JsError> {
    api::parse_attachment_body(body_json).map_err(js_err)
}

/// What the first bytes of an item are and whether that fits its kind.
#[wasm_bindgen(getter_with_clone)]
pub struct SniffResult {
    /// Whether the sniffed type fits the item's `kind`. When false the item is refused: never
    /// opened, never shown.
    pub fits: bool,
    /// The sniffed media type: what the page records and shows, whatever the descriptor claims.
    pub media_type: String,
    /// The extension a saved file takes (`jpg`, `pdf`, `zip`, ...), or `undefined` for a type that
    /// is saved as `.bin`.
    pub extension: Option<String>,
}

/// Names the first bytes of an item (up to 4 096 are read) and checks them against `kind`
/// (`image`, `video`, `voice` or `file`): an image only as JPEG, PNG, GIF or WebP, a voice note only as MP4
/// or its audio-only brand, a video only as MP4, a file as anything.
#[wasm_bindgen]
pub fn sniff_head(kind: &str, head: &[u8]) -> Result<SniffResult, JsError> {
    let report = api::sniff_head(kind, head).map_err(js_err)?;
    Ok(SniffResult {
        fits: report.fits,
        media_type: report.media_type.to_owned(),
        extension: report.extension.map(str::to_owned),
    })
}

/// Whether an item of `kind` and `padded_size` is inside the organisation's policy
/// (`{ "receive": [...], "send": [...], "max_bytes": n }`): a kind whistles offer (no video) that
/// the policy receives, no larger than its `max_bytes`.
#[wasm_bindgen]
pub fn policy_admits(policy_json: &str, kind: &str, padded_size: f64) -> Result<bool, JsError> {
    api::policy_admits(policy_json, kind, padded_size).map_err(js_err)
}

/// Whether the organisation sends images to sources under this policy ("Images to sources").
#[wasm_bindgen]
pub fn policy_sends_images(policy_json: &str) -> Result<bool, JsError> {
    Ok(api::policy_from(policy_json)
        .map_err(js_err)?
        .sends_images())
}

/// The image's size from its JPEG frame header or its animated canvas, and its `media_type`, from
/// [`check_organisation_image`].
#[wasm_bindgen(getter_with_clone)]
pub struct ImageSize {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// `image/jpeg`, `image/gif`, `image/webp` or `image/apng`.
    pub media_type: String,
}

/// Checks an organisation image before it is encrypted: 1 byte to 2 MiB, and either a JPEG with a
/// frame header (after any EXIF) with sides from 1 to 16 384, or a GIF, WebP or APNG that
/// [`sanitize_animated`] leaves unchanged, with a canvas of at most 16 384 px a side and 50 MP.
/// Only headers and structure are read; no pixel is decoded. Throws `[image_refused]` with the
/// operator's message.
#[wasm_bindgen]
pub fn check_organisation_image(bytes: &[u8]) -> Result<ImageSize, JsError> {
    let (dimensions, media_type) =
        outbound::check_any_image(bytes).map_err(|err| js_err(err.into()))?;
    Ok(ImageSize {
        width: u32::from(dimensions.width),
        height: u32::from(dimensions.height),
        media_type: media_type.to_string(),
    })
}

/// Rewrites an animated image of `media_type` (`image/gif`, `image/webp` or `image/apng`, at most
/// 10 MiB) to the parts its format keeps, without decoding it. Returns `undefined` for a PNG
/// without an `acTL` chunk (a still image); throws `[image_refused]` for a type or bytes that do
/// not match, a structure that breaks off, a frame outside the canvas, or a canvas over 16 384 px
/// a side or 50 MP.
#[wasm_bindgen]
pub fn sanitize_animated(bytes: &[u8], media_type: &str) -> Result<Option<Uint8Array>, JsError> {
    match animated::sanitize(bytes, media_type) {
        Ok(sanitized) => Ok(Some(out(sanitized.bytes))),
        Err(ImageRefusal::Still) => Ok(None),
        Err(err) => Err(js_err(err.into())),
    }
}

/// Checks a descriptor thumbnail (unpadded base64url of a baseline JPEG of at most 2 048 bytes
/// and 128 px on each side). Throws `[image_refused]`.
#[wasm_bindgen]
pub fn check_thumbnail(thumb_b64url: &str) -> Result<(), JsError> {
    outbound::check_thumbnail(thumb_b64url)
        .map(|_| ())
        .map_err(|err| js_err(err.into()))
}

/// Whether the source's `features` body says it receives an organisation image (`attachments/1`,
/// `image` in `receive`, `max_bytes` at least 2 097 152). False for anything that does not read.
#[wasm_bindgen]
pub fn source_receives_image(features_json: &str) -> bool {
    api::source_receives_image(features_json)
}

/// A descriptor's `filename` sanitised: never empty, never a path, never invisible.
#[wasm_bindgen]
pub fn sanitize_filename(name: &str) -> String {
    filename::sanitize(name)
}

/// The padded size a sender gives a file of `size` bytes: the size class that holds it,
/// 64 KiB at least. Throws for a size above 100 MiB.
#[wasm_bindgen]
pub fn padded_size(size: f64) -> Result<f64, JsError> {
    let padded = buckets::padded_size(api::size_from(size, "size").map_err(js_err)?)
        .filter(|padded| *padded <= MAX_PADDED_SIZE)
        .ok_or_else(|| js_err(Error::invalid("size is above 100 MiB")))?;
    Ok(padded as f64)
}

/// `ct_size` for a `padded_size`: `72 + padded_size + 16 * max(1, ceil(padded_size / 65536))`,
/// the length the server counts against its quotas.
#[wasm_bindgen]
pub fn ciphertext_size(padded_size: f64) -> Result<f64, JsError> {
    let padded = api::size_from(padded_size, "padded_size").map_err(js_err)?;
    let layout = BlobLayout::new(0, padded).map_err(|err| js_err(err.into()))?;
    Ok(layout.ciphertext_size() as f64)
}
