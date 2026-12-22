//! What the first bytes of a decrypted attachment are, whatever its descriptor claims.
//!
//! The descriptor's `media_type` is a claim only. The fetch worker keeps the
//! first [`HEAD_SIZE`] bytes of plaintext of every item it verifies, and this
//! module names them:
//!
//! - **The allowlist.** JPEG (`FF D8 FF`), PNG, GIF and WebP for an `image`
//!   (the last three also carry the animated types), MP4 (`ftyp` at offset 4
//!   with an MP4 brand) for a `video`, MP4 or its audio-only brand for a
//!   `voice` note ([`fits`]). HEIF and AVIF are named but fit no kind; SVG and
//!   HTML are never images.
//! - **ZIP containers** are named by the local file headers in the head, and
//!   nothing is inflated: an app's entries make it an app, whatever else is
//!   there; otherwise a first entry `mimetype` decides alone (an ODF document
//!   or an EPUB when it is stored and names exactly one of them, a ZIP archive
//!   otherwise); otherwise a `META-INF/` entry makes it a Java archive, and OPC
//!   entries an OOXML document, narrowed by its one part folder. Anything else
//!   is a ZIP archive. The sender chooses the entry names, so this tells honest
//!   documents from archives and is no defence.
//!
//! This is the classification of the Android app's `MediaSniffer`, rule for rule, and both are
//! held to `tests/vectors/sniff_fixture.json`, which the app and the gateway commit byte for byte.
//! So the extension the gateway gives a download and what the app shows for the same bytes agree.
//!
//! Nothing here reads past [`HEAD_SIZE`] bytes, allocates in proportion to
//! them, or logs.

use super::policy::AttachmentKind;

/// How many plaintext bytes the sniffer looks at.
pub const HEAD_SIZE: usize = 4_096;

/// What a head is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SniffedType {
    /// `FF D8 FF`.
    Jpeg,
    /// The PNG signature.
    Png,
    /// `GIF87a` or `GIF89a`.
    Gif,
    /// `RIFF` and `WEBP`.
    Webp,
    /// HEIF, HEIC included: writers lead with either brand.
    Heif,
    /// An AVIF brand.
    Avif,
    /// An ISO base media file with an MP4 brand: Nyx's own video and voice
    /// notes, and audio-only MP4 from writers that lead with `mp42` or `isom`.
    Mp4,
    /// An MP4 whose brand says audio only (`M4A `, `M4B `).
    M4a,
    /// A QuickTime brand.
    Quicktime,
    /// `%PDF-`.
    Pdf,
    /// A ZIP archive that none of the container types below describes.
    Zip,
    /// An OPC package whose parts sit under `word/`.
    Docx,
    /// An OPC package whose parts sit under `xl/`.
    Xlsx,
    /// An OPC package whose parts sit under `ppt/`.
    Pptx,
    /// An OPC package whose head names no `word/`, `xl/` or `ppt/` part.
    Ooxml,
    /// An ODF text document.
    Odt,
    /// An ODF spreadsheet.
    Ods,
    /// An ODF presentation.
    Odp,
    /// An ODF drawing.
    Odg,
    /// An EPUB book.
    Epub,
    /// An Android app.
    Apk,
    /// A Java archive.
    Jar,
    /// HTML.
    Html,
    /// SVG.
    Svg,
    /// Other XML.
    Xml,
    /// Text without the bytes plain text never holds.
    Text,
    /// Nothing recognisable. It confirms no claim.
    Unknown,
}

impl SniffedType {
    /// Every type, in the order of the Android app's `SniffedType`.
    pub const ALL: [Self; 27] = [
        Self::Jpeg,
        Self::Png,
        Self::Gif,
        Self::Webp,
        Self::Heif,
        Self::Avif,
        Self::Mp4,
        Self::M4a,
        Self::Quicktime,
        Self::Pdf,
        Self::Zip,
        Self::Docx,
        Self::Xlsx,
        Self::Pptx,
        Self::Ooxml,
        Self::Odt,
        Self::Ods,
        Self::Odp,
        Self::Odg,
        Self::Epub,
        Self::Apk,
        Self::Jar,
        Self::Html,
        Self::Svg,
        Self::Xml,
        Self::Text,
        Self::Unknown,
    ];

    /// The media type it stands for: the `media_type_sniffed` column.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Heif => "image/heif",
            Self::Avif => "image/avif",
            Self::Mp4 => "video/mp4",
            Self::M4a => "audio/mp4",
            Self::Quicktime => "video/quicktime",
            Self::Pdf => "application/pdf",
            Self::Zip => "application/zip",
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            Self::Ooxml => "application/vnd.openxmlformats-officedocument",
            Self::Odt => "application/vnd.oasis.opendocument.text",
            Self::Ods => "application/vnd.oasis.opendocument.spreadsheet",
            Self::Odp => "application/vnd.oasis.opendocument.presentation",
            Self::Odg => "application/vnd.oasis.opendocument.graphics",
            Self::Epub => "application/epub+zip",
            Self::Apk => "application/vnd.android.package-archive",
            Self::Jar => "application/java-archive",
            Self::Html => "text/html",
            Self::Svg => "image/svg+xml",
            Self::Xml => "application/xml",
            Self::Text => "text/plain",
            Self::Unknown => "application/octet-stream",
        }
    }

    /// The type a `media_type_sniffed` column value names: the inverse of
    /// [`SniffedType::media_type`], `None` for anything it does not give.
    #[must_use]
    pub fn from_media_type(media_type: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|sniffed| sniffed.media_type() == media_type)
    }

    /// The extension a download of this type is saved with, when the type is
    /// on the gateway's known-document list; `None` saves it as `.bin`.
    ///
    /// The list is the types Nyx senders produce and the ordinary office,
    /// archive and text documents. Left off: the types whose extension would
    /// hand the bytes to a script engine or an installer on the operator's
    /// machine (HTML, SVG, XML, APK, JAR), the image and video formats no Nyx
    /// sender produces and that file managers decode for a preview unasked
    /// (GIF, WebP, HEIF, AVIF, QuickTime), and the types that have no single
    /// extension (an OOXML package without its part folder, unknown bytes).
    #[must_use]
    pub const fn extension(self) -> Option<&'static str> {
        match self {
            Self::Jpeg => Some("jpg"),
            Self::Png => Some("png"),
            Self::Mp4 => Some("mp4"),
            Self::M4a => Some("m4a"),
            Self::Pdf => Some("pdf"),
            Self::Zip => Some("zip"),
            Self::Docx => Some("docx"),
            Self::Xlsx => Some("xlsx"),
            Self::Pptx => Some("pptx"),
            Self::Odt => Some("odt"),
            Self::Ods => Some("ods"),
            Self::Odp => Some("odp"),
            Self::Odg => Some("odg"),
            Self::Epub => Some("epub"),
            Self::Text => Some("txt"),
            Self::Gif
            | Self::Webp
            | Self::Heif
            | Self::Avif
            | Self::Quicktime
            | Self::Ooxml
            | Self::Apk
            | Self::Jar
            | Self::Html
            | Self::Svg
            | Self::Xml
            | Self::Unknown => None,
        }
    }
}

/// The PNG signature.
const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

/// ISO base media brands that make an MP4.
const MP4_BRANDS: [&[u8; 4]; 11] = [
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1", b"M4V ",
    b"dash",
];

/// Brands of an audio-only MP4.
const M4A_BRANDS: [&[u8; 4]; 2] = [b"M4A ", b"M4B "];

/// HEIF brands, HEIC's among them.
const HEIF_BRANDS: [&[u8; 4]; 10] = [
    b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs", b"mif1", b"msf1",
];

/// AVIF brands.
const AVIF_BRANDS: [&[u8; 4]; 2] = [b"avif", b"avis"];

/// The QuickTime brand.
const QUICKTIME_BRAND: &[u8; 4] = b"qt  ";

/// Tags that make a document HTML when one opens it, after leading whitespace
/// (the WHATWG MIME Sniffing "HTML" patterns), upper case. Each must be
/// followed by a space or `>`.
const HTML_TAGS: [&[u8]; 17] = [
    b"<!DOCTYPE HTML",
    b"<HTML",
    b"<HEAD",
    b"<SCRIPT",
    b"<IFRAME",
    b"<H1",
    b"<DIV",
    b"<FONT",
    b"<TABLE",
    b"<A",
    b"<STYLE",
    b"<TITLE",
    b"<B",
    b"<BODY",
    b"<BR",
    b"<P",
    b"<!--",
];

/// What `head` is, from its first [`HEAD_SIZE`] bytes at most.
#[must_use]
pub fn sniff(head: &[u8]) -> SniffedType {
    let bytes = &head[..head.len().min(HEAD_SIZE)];
    if bytes.is_empty() {
        return SniffedType::Unknown;
    }
    if let Some(binary) = binary_type(bytes) {
        return binary;
    }
    // UTF-16 and UTF-32 text is not guessed at: nothing in Nyx needs it, and
    // HTML hides well there.
    if bytes.starts_with(&[0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE]) {
        return SniffedType::Unknown;
    }
    if let Some(markup) = markup_type(bytes) {
        return markup;
    }
    if bytes.iter().any(|byte| is_binary_byte(*byte)) {
        SniffedType::Unknown
    } else {
        SniffedType::Text
    }
}

/// Whether bytes sniffed as `sniffed` fit an item of `kind`: an `image` only
/// as JPEG, PNG, GIF or WebP, a `video` only as MP4, a `voice` note only as MP4 or its
/// audio-only brand. A `file` is a file whatever it holds; its sniffed type is
/// recorded all the same.
///
/// The claimed `media_type` plays no part: the descriptor's validation already
/// holds it to the kind, and the sniffed type is what is recorded.
#[must_use]
pub fn fits(kind: AttachmentKind, sniffed: SniffedType) -> bool {
    match kind {
        AttachmentKind::Image => matches!(
            sniffed,
            SniffedType::Jpeg | SniffedType::Png | SniffedType::Gif | SniffedType::Webp
        ),
        AttachmentKind::Video => sniffed == SniffedType::Mp4,
        AttachmentKind::Voice => matches!(sniffed, SniffedType::Mp4 | SniffedType::M4a),
        AttachmentKind::File => true,
    }
}

/// Whether bytes sniffed as `sniffed` are the image type `media_type` claims: JPEG, PNG (also for
/// `image/apng`), GIF or WebP. Any other claim is not an image type and matches nothing.
#[must_use]
pub fn matches_claim(sniffed: SniffedType, media_type: &str) -> bool {
    match media_type {
        "image/jpeg" => sniffed == SniffedType::Jpeg,
        "image/png" | "image/apng" => sniffed == SniffedType::Png,
        "image/gif" => sniffed == SniffedType::Gif,
        "image/webp" => sniffed == SniffedType::Webp,
        _ => false,
    }
}

/// A format told by its magic bytes, or `None` for markup and text.
fn binary_type(bytes: &[u8]) -> Option<SniffedType> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(SniffedType::Jpeg)
    } else if bytes.starts_with(&PNG_SIGNATURE) {
        Some(SniffedType::Png)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(SniffedType::Gif)
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some(SniffedType::Webp)
    } else if bytes.get(4..8) == Some(b"ftyp") {
        Some(iso_brand_type(bytes.get(8..12)))
    } else if bytes.starts_with(b"%PDF-") {
        Some(SniffedType::Pdf)
    } else if is_zip_local_header(bytes, 0) {
        Some(zip_type(bytes))
    } else if bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06]) {
        Some(SniffedType::Zip)
    } else {
        None
    }
}

/// An ISO base media file by its major brand; an unknown brand, or one the
/// head cuts off, is [`SniffedType::Unknown`].
fn iso_brand_type(brand: Option<&[u8]>) -> SniffedType {
    let Some(brand) = brand else {
        return SniffedType::Unknown;
    };
    let is = |brands: &[&[u8; 4]]| brands.iter().any(|known| known.as_slice() == brand);
    if is(&MP4_BRANDS) {
        SniffedType::Mp4
    } else if is(&M4A_BRANDS) {
        SniffedType::M4a
    } else if is(&HEIF_BRANDS) {
        SniffedType::Heif
    } else if is(&AVIF_BRANDS) {
        SniffedType::Avif
    } else if brand == QUICKTIME_BRAND {
        SniffedType::Quicktime
    } else {
        SniffedType::Unknown
    }
}

/// HTML, SVG or other XML, read case-insensitively after a UTF-8 BOM and
/// whitespace.
fn markup_type(bytes: &[u8]) -> Option<SniffedType> {
    let mut start = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    while start < bytes.len() && is_whitespace_byte(bytes[start]) {
        start += 1;
    }
    if bytes.get(start) != Some(&b'<') {
        return None;
    }
    // Upper-cased ASCII only: every pattern is ASCII, and no other byte
    // upper-cases into one.
    let text: Vec<u8> = bytes[start..].iter().map(u8::to_ascii_uppercase).collect();

    if text.starts_with(b"<SVG") && is_tag_end(&text, 4) {
        return Some(SniffedType::Svg);
    }
    if text.starts_with(b"<!DOCTYPE SVG") {
        return Some(SniffedType::Svg);
    }
    if HTML_TAGS
        .iter()
        .any(|tag| text.starts_with(tag) && is_tag_end(&text, tag.len()))
    {
        return Some(SniffedType::Html);
    }
    if text.starts_with(b"<?XML") {
        return Some(if has_svg_element(&text) {
            SniffedType::Svg
        } else {
            SniffedType::Xml
        });
    }
    None
}

/// Whether `text` holds `<SVG` followed by whitespace, `>` or `/` anywhere:
/// an `<svg` element in an XML document's head.
fn has_svg_element(text: &[u8]) -> bool {
    text.windows(5).any(|window| {
        window.starts_with(b"<SVG")
            && matches!(
                window[4],
                b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b'>' | b'/'
            )
    })
}

/// Whether the byte at `index` ends a tag name.
fn is_tag_end(text: &[u8], index: usize) -> bool {
    matches!(
        text.get(index),
        Some(b' ' | b'>' | b'\t' | b'\n' | b'\r' | b'/')
    )
}

/// WHATWG MIME Sniffing "binary data bytes": controls that plain text never
/// holds.
fn is_binary_byte(byte: u8) -> bool {
    matches!(byte, 0x00..=0x08 | 0x0B | 0x0E..=0x1A | 0x1C..=0x1F)
}

fn is_whitespace_byte(byte: u8) -> bool {
    matches!(byte, 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

/// The fixed part of a ZIP local file header (APPNOTE 4.3.7) and the fields
/// read from it.
const ZIP_HEADER_SIZE: usize = 30;
const ZIP_FLAGS: usize = 6;
const ZIP_METHOD: usize = 8;
const ZIP_COMPRESSED_SIZE: usize = 18;
const ZIP_NAME_LEN_OFFSET: usize = 26;
const ZIP_EXTRA_LEN_OFFSET: usize = 28;

/// General-purpose bit 3: the sizes follow the data, and the header holds
/// zeros.
const ZIP_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_STORED: u16 = 0;

/// A size that is really in the ZIP64 extra field.
const ZIP64_SIZE: u64 = 0xFFFF_FFFF;

const MIMETYPE_ENTRY: &[u8] = b"mimetype";

/// The types a stored first entry `mimetype` may name.
const MIMETYPE_TYPES: [SniffedType; 5] = [
    SniffedType::Odt,
    SniffedType::Ods,
    SniffedType::Odp,
    SniffedType::Odg,
    SniffedType::Epub,
];

/// OPC package entries (ECMA-376 Part 2) other than the document parts.
const CONTENT_TYPES_ENTRY: &[u8] = b"[Content_Types].xml";
const OPC_FOLDERS: [&[u8]; 3] = [b"_rels/", b"docProps/", b"customXml/"];

const SEEN_APP: u8 = 1;
const SEEN_JAVA: u8 = 2;
const SEEN_OPC: u8 = 4;
const SEEN_WORD: u8 = 8;
const SEEN_SHEET: u8 = 16;
const SEEN_SLIDES: u8 = 32;
const SEEN_PARTS: u8 = SEEN_WORD | SEEN_SHEET | SEEN_SLIDES;

/// A ZIP archive by the local file headers in its head. Nothing is inflated.
fn zip_type(bytes: &[u8]) -> SniffedType {
    let seen = zip_entries_seen(bytes);
    if seen & SEEN_APP != 0 {
        SniffedType::Apk
    } else if zip_entry_name_is(bytes, 0, MIMETYPE_ENTRY) {
        mimetype_entry_type(bytes)
    } else {
        container_type(seen)
    }
}

/// What the entry names in the head show, as `SEEN_` bits.
///
/// The walk follows each entry's compressed size, and scans for the next
/// header when the size is in a data descriptor or a ZIP64 field. It stops at
/// a header that does not fit the head.
fn zip_entries_seen(bytes: &[u8]) -> u8 {
    let mut seen = 0;
    let mut offset = 0;
    while offset + ZIP_HEADER_SIZE <= bytes.len() && is_zip_local_header(bytes, offset) {
        let name_start = offset + ZIP_HEADER_SIZE;
        let name_length = usize::from(le16(bytes, offset + ZIP_NAME_LEN_OFFSET));
        let Some(name) = bytes.get(name_start..name_start + name_length) else {
            break;
        };
        seen |= entry_seen(name);

        let data_start =
            name_start + name_length + usize::from(le16(bytes, offset + ZIP_EXTRA_LEN_OFFSET));
        let compressed_size = le32(bytes, offset + ZIP_COMPRESSED_SIZE);
        let size_known = le16(bytes, offset + ZIP_FLAGS) & ZIP_DATA_DESCRIPTOR == 0
            && compressed_size != ZIP64_SIZE;
        offset = if size_known {
            // At most the head's length, so the cast back is lossless.
            (data_start as u64)
                .saturating_add(compressed_size)
                .min(bytes.len() as u64) as usize
        } else {
            next_zip_local_header(bytes, data_start)
        };
    }
    seen
}

/// The type the stored first entry `mimetype` names, or [`SniffedType::Zip`].
fn mimetype_entry_type(bytes: &[u8]) -> SniffedType {
    if le16(bytes, ZIP_METHOD) != ZIP_STORED {
        return SniffedType::Zip;
    }
    let start =
        ZIP_HEADER_SIZE + MIMETYPE_ENTRY.len() + usize::from(le16(bytes, ZIP_EXTRA_LEN_OFFSET));
    let length = le32(bytes, ZIP_COMPRESSED_SIZE);
    MIMETYPE_TYPES
        .into_iter()
        .find(|candidate| {
            let media_type = candidate.media_type().as_bytes();
            length == media_type.len() as u64
                && bytes.get(start..start + media_type.len()) == Some(media_type)
        })
        .unwrap_or(SniffedType::Zip)
}

/// What one entry name shows.
fn entry_seen(name: &[u8]) -> u8 {
    if name == b"AndroidManifest.xml" || is_dex_name(name) {
        SEEN_APP
    } else if name.starts_with(b"META-INF/") {
        SEEN_JAVA
    } else if name == CONTENT_TYPES_ENTRY
        || OPC_FOLDERS.iter().any(|folder| name.starts_with(folder))
    {
        SEEN_OPC
    } else if name.starts_with(b"word/") {
        SEEN_WORD
    } else if name.starts_with(b"xl/") {
        SEEN_SHEET
    } else if name.starts_with(b"ppt/") {
        SEEN_SLIDES
    } else {
        0
    }
}

/// A container with nothing of an app and no first entry `mimetype`, by the
/// entries `seen`.
fn container_type(seen: u8) -> SniffedType {
    if seen & SEEN_JAVA != 0 {
        return SniffedType::Jar;
    }
    if seen & SEEN_OPC == 0 {
        return SniffedType::Zip;
    }
    match seen & SEEN_PARTS {
        0 => SniffedType::Ooxml,
        SEEN_WORD => SniffedType::Docx,
        SEEN_SHEET => SniffedType::Xlsx,
        SEEN_SLIDES => SniffedType::Pptx,
        _ => SniffedType::Zip,
    }
}

/// The offset of the next local file header at or after `from`, or the end
/// of `bytes`.
fn next_zip_local_header(bytes: &[u8], from: usize) -> usize {
    let mut index = from;
    while index + 4 <= bytes.len() {
        if is_zip_local_header(bytes, index) {
            return index;
        }
        index += 1;
    }
    bytes.len()
}

/// `classes.dex`, `classes2.dex` and so on, at the root.
fn is_dex_name(name: &[u8]) -> bool {
    name.strip_prefix(b"classes")
        .and_then(|rest| rest.strip_suffix(b".dex"))
        .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
}

fn is_zip_local_header(bytes: &[u8], index: usize) -> bool {
    bytes.get(index..index + 4) == Some(&[0x50, 0x4B, 0x03, 0x04])
}

/// Whether the local file header at `offset` fits in the head and names
/// `name`.
fn zip_entry_name_is(bytes: &[u8], offset: usize, name: &[u8]) -> bool {
    if offset + ZIP_HEADER_SIZE > bytes.len() {
        return false;
    }
    let start = offset + ZIP_HEADER_SIZE;
    usize::from(le16(bytes, offset + ZIP_NAME_LEN_OFFSET)) == name.len()
        && bytes.get(start..start + name.len()) == Some(name)
}

/// The little-endian `u16` at `index`, which the caller has checked is in
/// the head.
fn le16(bytes: &[u8], index: usize) -> u16 {
    u16::from_le_bytes([bytes[index], bytes[index + 1]])
}

/// The little-endian `u32` at `index`, as a `u64`.
fn le32(bytes: &[u8], index: usize) -> u64 {
    u64::from(u32::from_le_bytes([
        bytes[index],
        bytes[index + 1],
        bytes[index + 2],
        bytes[index + 3],
    ]))
}

/// The frame header of a JPEG: its size, and whether it is baseline (SOF0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JpegFrame {
    /// Width in pixels.
    pub width: u16,
    /// Height in pixels.
    pub height: u16,
    /// Whether the frame is SOF0.
    pub baseline: bool,
}

/// The frame header of the JPEG in `bytes`, found by walking its marker
/// segments from SOI to the first SOF marker. `None` when `bytes` is not a
/// JPEG, ends first, reaches a scan or EOI before any frame, or carries a
/// malformed segment length. No pixel is decoded.
#[must_use]
pub fn jpeg_frame(bytes: &[u8]) -> Option<JpegFrame> {
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8]) {
        return None;
    }
    let mut position = 2;
    while position < bytes.len() {
        if bytes[position] != 0xFF {
            return None;
        }
        // A marker may be preceded by any number of 0xFF fill bytes.
        while position < bytes.len() && bytes[position] == 0xFF {
            position += 1;
        }
        let marker = *bytes.get(position)?;
        position += 1;
        match marker {
            // Markers without a length: TEM and the restart markers.
            0x01 | 0xD0..=0xD7 => continue,
            // A second SOI, EOI or the start of a scan, all before any frame.
            0xD8..=0xDA => return None,
            _ => {}
        }
        let length = usize::from(be16(bytes, position)?);
        if length < 2 || position + length > bytes.len() {
            return None;
        }
        if is_start_of_frame(marker) {
            if length < SOF_MIN_LEN {
                return None;
            }
            return Some(JpegFrame {
                width: be16(bytes, position + 5)?,
                height: be16(bytes, position + 3)?,
                baseline: marker == 0xC0,
            });
        }
        position += length;
    }
    None
}

/// SOF segment: length (2), precision (1), height (2), width (2), component
/// count (1).
const SOF_MIN_LEN: usize = 8;

/// SOF0 to SOF15, except DHT (C4), JPG (C8) and DAC (CC), which share the
/// range.
fn is_start_of_frame(marker: u8) -> bool {
    (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC)
}

/// The big-endian `u16` at `index`, when both bytes are there.
fn be16(bytes: &[u8], index: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *bytes.get(index)?,
        *bytes.get(index + 1)?,
    ]))
}

#[cfg(test)]
mod tests;
