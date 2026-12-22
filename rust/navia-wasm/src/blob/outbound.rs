//! Organisation to source images: the checks the gateway ran on an operator's image before it
//! encrypted and sent it, now run in the browser before it does.
//!
//! The image itself is re-encoded to a JPEG in the page (canvas strips the EXIF), and the
//! thumbnail is made there too; only the checks and the encryption are here. What depends on the
//! server's state (the store, the relay, the open thread) stays on the gateway.
//!
//! **One size class.** Every organisation image is encrypted to `padded_size` exactly
//! [`ORG_IMAGE_PADDED_SIZE`], not to Padmé, so every one has the same length on the wire
//! ([`ORG_IMAGE_CT_SIZE`]): an organisation, or whoever controls its gateway, cannot pick a size
//! that would show as a download of that length at the source. The source app refuses an
//! organisation item of any other padded size.

use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::animated::{self, Format};
use super::body::{self, MAX_DIMENSION};
use super::format::BlobLayout;
use super::sniff;

/// The `padded_size` of every organisation image: 2 MiB.
pub const ORG_IMAGE_PADDED_SIZE: u64 = 2_097_152;

/// The largest organisation image, in bytes: the size class itself.
pub const MAX_ORG_IMAGE_BYTES: u64 = ORG_IMAGE_PADDED_SIZE;

/// The object length of every organisation image: `72 + 2 097 152 + 16 · 32`.
pub const ORG_IMAGE_CT_SIZE: u64 = 2_097_736;

/// An image's size in pixels, from its frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dimensions {
    /// Width in pixels, 1 to 16 384.
    pub width: u16,
    /// Height in pixels, 1 to 16 384.
    pub height: u16,
}

/// Why an image or its thumbnail is refused. The message is the operator's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ImageRefusal {
    /// No bytes at all.
    #[error("The image is empty.")]
    Empty,
    /// More than [`MAX_ORG_IMAGE_BYTES`].
    #[error("The image is larger than 2 MiB.")]
    TooLarge,
    /// An animated image of more than 10 MiB.
    #[error("The animated image is larger than 10 MiB.")]
    TooLargeAnimated,
    /// The bytes do not start `FF D8 FF`.
    #[error("The image is not a JPEG.")]
    NotJpeg,
    /// The marker segments end, break or reach a scan before any frame header.
    #[error("The image's header does not say its size.")]
    NoFrame,
    /// A side of 0, or of more than 16 384 px.
    #[error("The image must be between 1 and 16384 pixels on each side.")]
    Dimensions,
    /// Not a JPEG, a GIF, a WebP or an animated PNG.
    #[error("The image is not a JPEG, GIF, WebP or animated PNG.")]
    NotAnimated,
    /// The animated image breaks off or is not built as its format says.
    #[error("The animated image is damaged or cut off.")]
    Structure,
    /// A PNG without an `acTL` chunk: a still image, not an animation.
    #[error("The PNG is not animated.")]
    Still,
    /// A frame of an animated image reaches outside its canvas.
    #[error("A frame of the animated image lies outside its canvas.")]
    Frame,
    /// An animated image's canvas is over 16 384 pixels a side or 50 megapixels.
    #[error("The image canvas must be at most 16384 pixels on a side and 50 megapixels.")]
    Canvas,
    /// An animated image still holds parts its format's keep list leaves out.
    #[error("The animated image must be sanitized first.")]
    NotSanitized,
    /// The thumbnail is not a baseline JPEG of at most 2 048 bytes and 128 px, or not canonical
    /// unpadded base64url.
    #[error("The thumbnail must be a baseline JPEG of at most 2048 bytes and 128 pixels.")]
    Thumbnail,
}

/// The dimensions of the organisation image `bytes`, when it is one: at least one byte and at most
/// [`MAX_ORG_IMAGE_BYTES`], the JPEG magic `FF D8 FF`, and a frame header (any SOFn: baseline,
/// progressive or other, after any APPn segments such as EXIF) whose sides are from 1 to 16 384.
/// Only the marker segments before the frame header are read.
///
/// # Errors
///
/// The first rule `bytes` breaks, in that order.
pub fn check_image(bytes: &[u8]) -> Result<Dimensions, ImageRefusal> {
    if bytes.is_empty() {
        return Err(ImageRefusal::Empty);
    }
    if bytes.len() as u64 > MAX_ORG_IMAGE_BYTES {
        return Err(ImageRefusal::TooLarge);
    }
    if !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Err(ImageRefusal::NotJpeg);
    }
    let frame = sniff::jpeg_frame(bytes).ok_or(ImageRefusal::NoFrame)?;
    let sides = 1..=MAX_DIMENSION;
    if !sides.contains(&u64::from(frame.width)) || !sides.contains(&u64::from(frame.height)) {
        return Err(ImageRefusal::Dimensions);
    }
    Ok(Dimensions {
        width: frame.width,
        height: frame.height,
    })
}

/// The dimensions of the organisation image `bytes` when it is a GIF, a WebP or an APNG of at most
/// [`MAX_ORG_IMAGE_BYTES`] that [`animated::sanitize`] leaves as it is, with its format.
///
/// # Errors
///
/// The first rule `bytes` breaks.
pub fn check_animated(bytes: &[u8]) -> Result<(Format, Dimensions), ImageRefusal> {
    if bytes.len() as u64 > MAX_ORG_IMAGE_BYTES {
        return Err(ImageRefusal::TooLarge);
    }
    let format = Format::detect(bytes).ok_or(ImageRefusal::NotAnimated)?;
    let sanitized = animated::sanitize_as(bytes, format).map_err(|refusal| match refusal {
        ImageRefusal::Still => ImageRefusal::NotAnimated,
        other => other,
    })?;
    if sanitized.bytes[..] != *bytes {
        return Err(ImageRefusal::NotSanitized);
    }
    let side = |pixels| u16::try_from(pixels).map_err(|_| ImageRefusal::Canvas);
    Ok((
        format,
        Dimensions {
            width: side(sanitized.width)?,
            height: side(sanitized.height)?,
        },
    ))
}

/// The dimensions and `media_type` of an organisation image that is a JPEG ([`check_image`]) or
/// an animated one ([`check_animated`]).
///
/// # Errors
///
/// The first rule `bytes` breaks.
pub fn check_any_image(bytes: &[u8]) -> Result<(Dimensions, &'static str), ImageRefusal> {
    if bytes.is_empty() || bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return check_image(bytes).map(|dimensions| (dimensions, "image/jpeg"));
    }
    check_animated(bytes).map(|(format, dimensions)| (dimensions, format.media_type()))
}

/// The thumbnail `text` encodes as unpadded base64url, when it is one a descriptor may carry
/// ([`body::is_thumbnail`]).
///
/// # Errors
///
/// [`ImageRefusal::Thumbnail`].
pub fn check_thumbnail(text: &str) -> Result<Zeroizing<Vec<u8>>, ImageRefusal> {
    body::thumbnail(text).ok_or(ImageRefusal::Thumbnail)
}

/// The layout of an organisation image of `size` bytes: padded to exactly
/// [`ORG_IMAGE_PADDED_SIZE`].
///
/// # Errors
///
/// [`ImageRefusal::TooLarge`] for more than [`MAX_ORG_IMAGE_BYTES`].
pub fn layout(size: u64) -> Result<BlobLayout, ImageRefusal> {
    BlobLayout::new(size, ORG_IMAGE_PADDED_SIZE).map_err(|_| ImageRefusal::TooLarge)
}

/// The `features` body of a party as far as sending it an image needs.
#[derive(Deserialize)]
struct Features {
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    attachments: Option<Capability>,
}

#[derive(Deserialize)]
struct Capability {
    /// Required, as on the gateway: a body without `send` is not a
    /// features body this side understands, and receives nothing.
    #[allow(dead_code)] // read by serde only: its presence is the check
    send: Vec<String>,
    receive: Vec<String>,
    max_bytes: u64,
}

/// Whether the source's own `features` body says it receives an organisation image:
/// `attachments/1`, `image` in its `receive`, and a `max_bytes` of at least
/// [`ORG_IMAGE_PADDED_SIZE`]. A source that has sent none, or a
/// value that does not read, receives nothing.
#[must_use]
pub fn source_receives_image(source_features: Option<&Value>) -> bool {
    let Some(features) =
        source_features.and_then(|value| serde_json::from_value::<Features>(value.clone()).ok())
    else {
        return false;
    };
    features.features.iter().any(|name| name == "attachments/1")
        && features.attachments.is_some_and(|capability| {
            capability.receive.iter().any(|kind| kind == "image")
                && capability.max_bytes >= ORG_IMAGE_PADDED_SIZE
        })
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use serde_json::json;

    use super::*;
    /// SOI, then `segments`, then a frame header `marker` of `width` by
    /// `height`, then a scan header and EOI: what a header-only reader sees
    /// of a JPEG.
    fn jpeg_with(segments: &[u8], marker: u8, width: u16, height: u16) -> Vec<u8> {
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(segments);
        jpeg.extend_from_slice(&[0xFF, marker, 0x00, 0x11, 0x08]);
        jpeg.extend_from_slice(&height.to_be_bytes());
        jpeg.extend_from_slice(&width.to_be_bytes());
        jpeg.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        jpeg.extend_from_slice(&[0x12, 0x34, 0x56]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    /// A JFIF APP0 segment.
    const APP0: &[u8] = &[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0,
    ];

    /// An EXIF APP1 segment of `len` bytes of payload after its header.
    fn app1_exif(len: usize) -> Vec<u8> {
        let length = u16::try_from(len + 8).expect("fits");
        let mut segment = vec![0xFF, 0xE1];
        segment.extend_from_slice(&length.to_be_bytes());
        segment.extend_from_slice(b"Exif\0\0");
        // Filler with 0xFF bytes inside it, which a reader that does not skip
        // by the segment's length would take for markers.
        segment.extend((0..len).map(|i| if i % 7 == 0 { 0xFF } else { 0xC0 }));
        segment
    }

    #[test]
    fn a_baseline_jpeg_gives_its_frame_size() {
        assert_eq!(
            check_image(&jpeg_with(APP0, 0xC0, 2_560, 1_920)),
            Ok(Dimensions {
                width: 2_560,
                height: 1_920
            })
        );
    }

    #[test]
    fn a_progressive_jpeg_gives_its_frame_size_too() {
        assert_eq!(
            check_image(&jpeg_with(APP0, 0xC2, 1_440, 2_560)),
            Ok(Dimensions {
                width: 1_440,
                height: 2_560
            })
        );
    }

    #[test]
    fn an_exif_segment_before_the_frame_is_skipped_by_its_length() {
        let mut segments = APP0.to_vec();
        segments.extend(app1_exif(4_000));
        assert_eq!(
            check_image(&jpeg_with(&segments, 0xC0, 800, 600)),
            Ok(Dimensions {
                width: 800,
                height: 600
            })
        );
        // Without APP0 too, and with fill bytes before a marker.
        let mut segments = app1_exif(100);
        segments.extend_from_slice(&[0xFF, 0xFF]);
        assert_eq!(
            check_image(&jpeg_with(&segments, 0xC1, 64, 48)),
            Ok(Dimensions {
                width: 64,
                height: 48
            })
        );
    }

    #[test]
    fn an_image_that_is_no_jpeg_or_has_no_frame_is_refused() {
        assert_eq!(check_image(&[]), Err(ImageRefusal::Empty));
        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        assert_eq!(check_image(&png), Err(ImageRefusal::NotJpeg));
        assert_eq!(check_image(b"GIF89a"), Err(ImageRefusal::NotJpeg));
        // SOI and EOI only.
        assert_eq!(
            check_image(&[0xFF, 0xD8, 0xFF, 0xD9]),
            Err(ImageRefusal::NoFrame)
        );
        // A scan before any frame.
        let mut scan_first = vec![0xFF, 0xD8];
        scan_first.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        assert_eq!(check_image(&scan_first), Err(ImageRefusal::NoFrame));
        // A segment whose length runs past the end.
        let mut cut = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x40, 0x00];
        cut.extend_from_slice(b"Exif\0\0");
        assert_eq!(check_image(&cut), Err(ImageRefusal::NoFrame));
        // A frame header cut short.
        let whole = jpeg_with(APP0, 0xC0, 640, 480);
        assert_eq!(
            check_image(&whole[..APP0.len() + 2 + 6]),
            Err(ImageRefusal::NoFrame)
        );
    }

    #[test]
    fn a_side_of_zero_or_past_the_descriptors_limit_is_refused() {
        for (width, height) in [(0, 480), (640, 0), (16_385, 480), (640, 65_535)] {
            assert_eq!(
                check_image(&jpeg_with(APP0, 0xC0, width, height)),
                Err(ImageRefusal::Dimensions),
                "{width}x{height}"
            );
        }
        assert!(check_image(&jpeg_with(APP0, 0xC0, 16_384, 1)).is_ok());
    }

    /// A GIF of `width` by `height` with one frame.
    fn gif(width: u16, height: u16) -> Vec<u8> {
        let mut bytes = b"GIF89a".to_vec();
        bytes.extend_from_slice(&width.to_le_bytes());
        bytes.extend_from_slice(&height.to_le_bytes());
        bytes.extend_from_slice(&[0x00, 0, 0]);
        bytes.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3B]);
        bytes
    }

    #[test]
    fn an_organisation_image_may_be_a_clean_animation_of_two_mebibytes_at_most() {
        let (dimensions, media_type) = check_any_image(&gif(640, 480)).expect("a gif");
        assert_eq!((dimensions.width, dimensions.height), (640, 480));
        assert_eq!(media_type, "image/gif");

        let mut padded = gif(640, 480);
        padded.pop();
        padded.extend_from_slice(b"\x21\xFE\x02hi\0\x3B");
        assert_eq!(check_any_image(&padded), Err(ImageRefusal::NotSanitized));

        let mut at_limit = gif(8, 8);
        at_limit.resize(2_097_152, 0);
        assert_eq!(check_any_image(&at_limit), Err(ImageRefusal::NotSanitized));
        at_limit.push(0);
        assert_eq!(check_any_image(&at_limit), Err(ImageRefusal::TooLarge));

        assert_eq!(check_any_image(&gif(16_385, 1)), Err(ImageRefusal::Canvas));
        assert_eq!(
            check_any_image(&gif(640, 480)[..20]),
            Err(ImageRefusal::Structure)
        );
        assert_eq!(check_any_image(b"%PDF-1.7"), Err(ImageRefusal::NotAnimated));
        assert_eq!(check_any_image(&[]), Err(ImageRefusal::Empty));
        let (_, jpeg_type) = check_any_image(&jpeg_with(APP0, 0xC0, 8, 8)).expect("a jpeg");
        assert_eq!(jpeg_type, "image/jpeg");
    }

    #[test]
    fn an_image_over_two_mebibytes_is_refused_and_one_at_it_passes() {
        let mut at_limit = jpeg_with(APP0, 0xC0, 640, 480);
        at_limit.resize(2_097_152, 0);
        assert!(check_image(&at_limit).is_ok());
        at_limit.push(0);
        assert_eq!(check_image(&at_limit), Err(ImageRefusal::TooLarge));
    }

    /// A baseline JPEG header of `width` by `height`.
    fn thumbnail(width: u16, height: u16, marker: u8) -> Vec<u8> {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, marker, 0x00, 0x11, 0x08];
        jpeg.extend_from_slice(&height.to_be_bytes());
        jpeg.extend_from_slice(&width.to_be_bytes());
        jpeg.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    #[test]
    fn a_thumbnail_is_a_small_baseline_jpeg_in_unpadded_base64url() {
        let good = thumbnail(128, 96, 0xC0);
        assert_eq!(
            check_thumbnail(&URL_SAFE_NO_PAD.encode(&good)).map(|bytes| bytes.to_vec()),
            Ok(good.clone())
        );
        let mut at_limit = good.clone();
        at_limit.resize(2_048, 0);
        assert!(check_thumbnail(&URL_SAFE_NO_PAD.encode(&at_limit)).is_ok());

        let mut over = good.clone();
        over.resize(2_049, 0);
        for (case, text) in [
            ("over 2 KiB", URL_SAFE_NO_PAD.encode(&over)),
            (
                "129 px wide",
                URL_SAFE_NO_PAD.encode(thumbnail(129, 96, 0xC0)),
            ),
            (
                "129 px tall",
                URL_SAFE_NO_PAD.encode(thumbnail(96, 129, 0xC0)),
            ),
            (
                "progressive",
                URL_SAFE_NO_PAD.encode(thumbnail(64, 64, 0xC2)),
            ),
            ("no JPEG", URL_SAFE_NO_PAD.encode(b"\x89PNG\r\n\x1a\nrest")),
            (
                "padded",
                format!("{}=", URL_SAFE_NO_PAD.encode(thumbnail(64, 64, 0xC0))),
            ),
            ("not base64url", "not base64 !!".to_string()),
            ("empty", String::new()),
        ] {
            assert_eq!(
                check_thumbnail(&text),
                Err(ImageRefusal::Thumbnail),
                "{case}"
            );
        }
    }

    #[test]
    fn every_organisation_image_has_the_one_size_class() {
        assert_eq!(ORG_IMAGE_PADDED_SIZE, 2_097_152);
        for size in [1, 1_000, 482_113, 2_097_151, 2_097_152] {
            let layout = layout(size).expect("a layout");
            assert_eq!(layout.padded_size(), ORG_IMAGE_PADDED_SIZE, "{size}");
            assert_eq!(layout.ciphertext_size(), ORG_IMAGE_CT_SIZE, "{size}");
        }
        assert_eq!(
            ORG_IMAGE_CT_SIZE,
            72 + 2_097_152 + 16 * 32,
            "72 + padded_size + 16 · ⌈padded_size / 65 536⌉"
        );
        assert_eq!(layout(2_097_153), Err(ImageRefusal::TooLarge));
    }

    #[test]
    fn a_source_receives_an_image_only_when_its_features_say_so() {
        let features = |body: Value| source_receives_image(Some(&body));
        let good = json!({
            "features": ["attachments/1"],
            "attachments": { "send": ["image", "voice", "file"], "receive": ["image"], "max_bytes": 2_097_152 },
            "later": { "a": 1 }
        });
        assert!(features(good));
        assert!(!source_receives_image(None));
        assert!(!features(json!({ "features": [] })));
        // The capability member means nothing without the feature name.
        assert!(!features(json!({
            "features": ["something/2"],
            "attachments": { "send": [], "receive": ["image"], "max_bytes": 2_097_152 }
        })));
        // No image in `receive`, or too small a `max_bytes`.
        assert!(!features(json!({
            "features": ["attachments/1"],
            "attachments": { "send": [], "receive": ["file", "voice"], "max_bytes": 2_097_152 }
        })));
        assert!(!features(json!({
            "features": ["attachments/1"],
            "attachments": { "send": [], "receive": ["image"], "max_bytes": 2_097_151 }
        })));
        // A value that does not read.
        assert!(!features(json!({
            "features": ["attachments/1"],
            "attachments": { "send": "nonsense" }
        })));
        assert!(!features(json!(["attachments/1"])));
    }
}
