//! Animated images (`image/gif`, `image/webp`, `image/apng`): the structural sanitizer the apps and
//! the operator's page run before an animation is sent and before one is decoded.
//!
//! Nothing is decoded: the container is walked, the parts on the keep list are copied and the rest
//! is left out, and the canvas is read from the header.
//!
//! - **GIF** keeps the header, the logical screen and its colour table, graphic control
//!   extensions, image descriptors with their colour tables and data, the `NETSCAPE2.0` loop
//!   extension and the trailer. Comment, plain-text and every other application extension go.
//! - **WebP** keeps `VP8X` (its ICC, EXIF and XMP flags cleared), `ANIM`, `ANMF` (reduced to its
//!   `ALPH`, `VP8 ` and `VP8L` parts), `ALPH`, `VP8 ` and `VP8L`. `EXIF`, `XMP ` and `ICCP` go.
//! - **APNG** keeps `IHDR`, `acTL`, `fcTL`, `fdAT`, `IDAT`, `PLTE`, `tRNS` and `IEND`.
//!
//! Every kept part is written in its canonical form (fixed-size blocks at their exact length, the
//! loop extension with one sub-block, reserved bits zero). A canvas over 16 384 px a side or 50 MP,
//! a frame that reaches outside its canvas, or a structure that breaks off, is refused. The result
//! is the same for bytes already sanitized, so a check can compare input and output.

use std::fmt;

use zeroize::Zeroizing;

use super::body::MAX_DIMENSION;
use super::outbound::ImageRefusal;

/// The largest animated image, in bytes.
pub const MAX_ANIMATED_BYTES: usize = 10 * 1024 * 1024;

/// The largest canvas, in pixels.
pub const MAX_PIXELS: u64 = 50_000_000;

const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

/// WebP `VP8X` flags that stay: alpha and animation.
const WEBP_KEPT_FLAGS: u8 = 0x12;

/// The three animated formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `image/gif`.
    Gif,
    /// `image/webp`.
    Webp,
    /// `image/apng`.
    Apng,
}

impl Format {
    /// The descriptor's `media_type`.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Apng => "image/apng",
        }
    }

    /// The format a descriptor's `media_type` names.
    #[must_use]
    pub fn from_media_type(media_type: &str) -> Option<Self> {
        [Self::Gif, Self::Webp, Self::Apng]
            .into_iter()
            .find(|format| format.media_type() == media_type)
    }

    /// The format the magic bytes of `bytes` say: GIF87a or GIF89a, `RIFF` and `WEBP`, or the PNG
    /// signature, which is APNG once [`sanitize`] finds its `acTL`.
    #[must_use]
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            Some(Self::Gif)
        } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
            Some(Self::Webp)
        } else if bytes.starts_with(&PNG_SIGNATURE) {
            Some(Self::Apng)
        } else {
            None
        }
    }
}

/// An animated image rewritten to its keep list. The bytes are wiped when it is dropped.
pub struct Sanitized {
    /// The bytes that stay.
    pub bytes: Zeroizing<Vec<u8>>,
    /// Canvas width in pixels, 1 to 16 384.
    pub width: u32,
    /// Canvas height in pixels, 1 to 16 384.
    pub height: u32,
}

impl fmt::Debug for Sanitized {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sanitized")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Sanitized {
    fn eq(&self, other: &Self) -> bool {
        self.bytes[..] == other.bytes[..]
            && self.width == other.width
            && self.height == other.height
    }
}

impl Eq for Sanitized {}

/// Rewrites `bytes` of `media_type` to its format's keep list.
///
/// # Errors
///
/// [`ImageRefusal::NotAnimated`] for a type that is not one of the three or bytes that do not
/// start as it says, [`ImageRefusal::Still`] for a PNG without an `acTL`,
/// [`ImageRefusal::Structure`] for a container that breaks off, [`ImageRefusal::Frame`] for a
/// frame outside the canvas and [`ImageRefusal::Canvas`] for a canvas past the limits.
pub fn sanitize(bytes: &[u8], media_type: &str) -> Result<Sanitized, ImageRefusal> {
    let format = Format::from_media_type(media_type).ok_or(ImageRefusal::NotAnimated)?;
    sanitize_as(bytes, format)
}

/// [`sanitize`] for a format already known.
///
/// # Errors
///
/// As [`sanitize`], and [`ImageRefusal::TooLargeAnimated`] for more than [`MAX_ANIMATED_BYTES`].
pub fn sanitize_as(bytes: &[u8], format: Format) -> Result<Sanitized, ImageRefusal> {
    if bytes.is_empty() {
        return Err(ImageRefusal::Empty);
    }
    if bytes.len() > MAX_ANIMATED_BYTES {
        return Err(ImageRefusal::TooLargeAnimated);
    }
    if Format::detect(bytes) != Some(format) {
        return Err(ImageRefusal::NotAnimated);
    }
    let (bytes, width, height) = match format {
        Format::Gif => gif(bytes)?,
        Format::Webp => webp(bytes)?,
        Format::Apng => apng(bytes)?,
    };
    let sides = 1..=MAX_DIMENSION;
    if !sides.contains(&u64::from(width))
        || !sides.contains(&u64::from(height))
        || u64::from(width) * u64::from(height) > MAX_PIXELS
    {
        return Err(ImageRefusal::Canvas);
    }
    Ok(Sanitized {
        bytes,
        width,
        height,
    })
}

type Rewritten = (Zeroizing<Vec<u8>>, u32, u32);

/// A cursor that refuses to read past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], ImageRefusal> {
        let end = self
            .position
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(ImageRefusal::Structure)?;
        let taken = &self.bytes[self.position..end];
        self.position = end;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, ImageRefusal> {
        Ok(self.take(1)?[0])
    }

    fn done(&self) -> bool {
        self.position == self.bytes.len()
    }
}

fn le16(bytes: &[u8]) -> u32 {
    u32::from(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le24(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0])
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Whether a frame of `size` at `offset` lies inside a canvas of `canvas`.
fn inside(offset: u32, size: u32, canvas: u32) -> bool {
    u64::from(offset) + u64::from(size) <= u64::from(canvas)
}

/// Bytes of a GIF colour table that a packed field announces.
fn colour_table_len(packed: u8) -> usize {
    if packed & 0x80 == 0 {
        0
    } else {
        3 << ((packed & 7) + 1)
    }
}

/// Reads a run of data sub-blocks up to their zero terminator, copying it when `keep`.
fn sub_blocks(reader: &mut Reader, out: &mut Vec<u8>, keep: bool) -> Result<(), ImageRefusal> {
    loop {
        let size = reader.byte()?;
        if keep {
            out.push(size);
        }
        if size == 0 {
            return Ok(());
        }
        let data = reader.take(usize::from(size))?;
        if keep {
            out.extend_from_slice(data);
        }
    }
}

/// The one data sub-block of an extension, when it is exactly `size` bytes and then the
/// terminator.
fn only_sub_block<'a>(reader: &mut Reader<'a>, size: u8) -> Result<&'a [u8], ImageRefusal> {
    let first = reader.byte()?;
    if first != size {
        return Err(ImageRefusal::Structure);
    }
    let data = reader.take(usize::from(size))?;
    if reader.byte()? != 0 {
        return Err(ImageRefusal::Structure);
    }
    Ok(data)
}

fn gif(bytes: &[u8]) -> Result<Rewritten, ImageRefusal> {
    const NETSCAPE: &[u8] = b"\x0BNETSCAPE2.0";
    let mut reader = Reader::new(bytes, 0);
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let screen = reader.take(13)?;
    let (width, height) = (le16(&screen[6..8]), le16(&screen[8..10]));
    out.extend_from_slice(screen);
    out.extend_from_slice(reader.take(colour_table_len(screen[10]))?);
    let mut frames = 0u32;
    loop {
        match reader.byte()? {
            0x3B => {
                out.push(0x3B);
                break;
            }
            0x2C => {
                let descriptor = reader.take(9)?;
                if !inside(le16(&descriptor[0..2]), le16(&descriptor[4..6]), width)
                    || !inside(le16(&descriptor[2..4]), le16(&descriptor[6..8]), height)
                {
                    return Err(ImageRefusal::Frame);
                }
                out.push(0x2C);
                out.extend_from_slice(descriptor);
                out.extend_from_slice(reader.take(colour_table_len(descriptor[8]))?);
                out.push(reader.byte()?);
                sub_blocks(&mut reader, &mut out, true)?;
                frames += 1;
            }
            0x21 => match reader.byte()? {
                0xF9 => {
                    let control = only_sub_block(&mut reader, 4)?;
                    out.extend_from_slice(&[0x21, 0xF9, 4, control[0] & 0x1F]);
                    out.extend_from_slice(&control[1..]);
                    out.push(0);
                }
                0xFF if reader.bytes[reader.position..].starts_with(NETSCAPE) => {
                    reader.take(NETSCAPE.len())?;
                    let first = reader.byte()?;
                    if first != 0 {
                        let block = reader.take(usize::from(first))?;
                        if first == 3 && block[0] == 1 {
                            out.extend_from_slice(&[0x21, 0xFF]);
                            out.extend_from_slice(NETSCAPE);
                            out.extend_from_slice(&[3, 1, block[1], block[2], 0]);
                        }
                        sub_blocks(&mut reader, &mut Vec::new(), false)?;
                    }
                }
                _ => sub_blocks(&mut reader, &mut Vec::new(), false)?,
            },
            _ => return Err(ImageRefusal::Structure),
        }
    }
    if frames == 0 {
        return Err(ImageRefusal::Structure);
    }
    Ok((out, width, height))
}

/// One RIFF chunk: its tag and data, past the pad byte of an odd size.
fn riff_chunk<'a>(reader: &mut Reader<'a>) -> Result<([u8; 4], &'a [u8]), ImageRefusal> {
    let mut tag = [0u8; 4];
    tag.copy_from_slice(reader.take(4)?);
    let size = usize::try_from(le32(reader.take(4)?)).map_err(|_| ImageRefusal::Structure)?;
    let data = reader.take(size)?;
    if size % 2 == 1 {
        reader.take(1)?;
    }
    Ok((tag, data))
}

fn push_riff_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(tag);
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
}

/// The size a lone `VP8 ` or `VP8L` chunk says, for a file without `VP8X`.
fn bitstream_size(tag: &[u8; 4], data: &[u8]) -> Option<(u32, u32)> {
    match tag {
        b"VP8 " if data.len() >= 10 && data[3..6] == [0x9D, 0x01, 0x2A] => {
            Some((le16(&data[6..8]) & 0x3FFF, le16(&data[8..10]) & 0x3FFF))
        }
        b"VP8L" if data.len() >= 5 && data[0] == 0x2F => {
            let bits = le32(&data[1..5]);
            Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        _ => None,
    }
}

/// An `ANMF` payload cut down to its 16-byte header and its `ALPH` and one `VP8 ` or `VP8L`
/// part, in a frame that lies inside `canvas`.
fn animation_frame(data: &[u8], canvas: (u32, u32)) -> Result<Zeroizing<Vec<u8>>, ImageRefusal> {
    if data.len() < 16 {
        return Err(ImageRefusal::Structure);
    }
    let (x, y) = (2 * le24(&data[0..3]), 2 * le24(&data[3..6]));
    let (width, height) = (le24(&data[6..9]) + 1, le24(&data[9..12]) + 1);
    if !inside(x, width, canvas.0) || !inside(y, height, canvas.1) {
        return Err(ImageRefusal::Frame);
    }
    let mut out = Zeroizing::new(data[..16].to_vec());
    out[15] &= 0x03;
    let mut reader = Reader::new(data, 16);
    let (mut bitstreams, mut alphas) = (0, 0);
    while !reader.done() {
        let (tag, part) = riff_chunk(&mut reader)?;
        match &tag {
            b"ALPH" => {
                alphas += 1;
                push_riff_chunk(&mut out, &tag, part);
            }
            b"VP8 " | b"VP8L" => {
                bitstreams += 1;
                push_riff_chunk(&mut out, &tag, part);
            }
            _ => {}
        }
    }
    if bitstreams != 1 || alphas > 1 {
        return Err(ImageRefusal::Structure);
    }
    Ok(out)
}

fn webp(bytes: &[u8]) -> Result<Rewritten, ImageRefusal> {
    let end = usize::try_from(le32(&bytes[4..8]))
        .ok()
        .and_then(|size| size.checked_add(8))
        .filter(|end| (12..=bytes.len()).contains(end))
        .ok_or(ImageRefusal::Structure)?;
    let mut reader = Reader::new(&bytes[..end], 12);
    let mut body = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut canvas = None;
    let (mut frames, mut stills, mut animation) = (0u32, 0u32, false);
    while !reader.done() {
        let (tag, data) = riff_chunk(&mut reader)?;
        match &tag {
            b"VP8X" => {
                if canvas.is_some() || !body.is_empty() || data.len() != 10 {
                    return Err(ImageRefusal::Structure);
                }
                canvas = Some((le24(&data[4..7]) + 1, le24(&data[7..10]) + 1));
                let mut header = Zeroizing::new(data.to_vec());
                header[0] &= WEBP_KEPT_FLAGS;
                header[1..4].fill(0);
                push_riff_chunk(&mut body, &tag, &header);
            }
            b"ANIM" => {
                if animation || canvas.is_none() || data.len() != 6 {
                    return Err(ImageRefusal::Structure);
                }
                animation = true;
                push_riff_chunk(&mut body, &tag, data);
            }
            b"ALPH" => push_riff_chunk(&mut body, &tag, data),
            b"ANMF" => {
                let canvas = canvas.ok_or(ImageRefusal::Structure)?;
                push_riff_chunk(&mut body, &tag, &animation_frame(data, canvas)?);
                frames += 1;
            }
            b"VP8 " | b"VP8L" => {
                if canvas.is_none() {
                    canvas = Some(bitstream_size(&tag, data).ok_or(ImageRefusal::Structure)?);
                }
                push_riff_chunk(&mut body, &tag, data);
                stills += 1;
            }
            _ => {}
        }
    }
    let (width, height) = canvas.ok_or(ImageRefusal::Structure)?;
    if stills > 1 || (stills == 1 && frames > 0) || (stills == 0 && frames == 0) {
        return Err(ImageRefusal::Structure);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() + 12));
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(
        &u32::try_from(body.len() + 4)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&body);
    Ok((out, width, height))
}

fn apng(bytes: &[u8]) -> Result<Rewritten, ImageRefusal> {
    let mut reader = Reader::new(bytes, PNG_SIGNATURE.len());
    let mut out = Zeroizing::new(PNG_SIGNATURE.to_vec());
    let mut canvas = None;
    let (mut control, mut data) = (false, false);
    loop {
        let start = reader.position;
        let length = be32(reader.take(4)?);
        let tag = reader.take(4)?;
        let body = reader.take(usize::try_from(length).map_err(|_| ImageRefusal::Structure)?)?;
        reader.take(4)?;
        if length > 0x7FFF_FFFF || (canvas.is_none() && tag != b"IHDR") {
            return Err(ImageRefusal::Structure);
        }
        let keep = match tag {
            b"IHDR" => {
                if canvas.is_some() || body.len() != 13 {
                    return Err(ImageRefusal::Structure);
                }
                canvas = Some((be32(&body[0..4]), be32(&body[4..8])));
                true
            }
            b"acTL" => {
                if data || control || body.len() != 8 {
                    return Err(ImageRefusal::Structure);
                }
                control = true;
                true
            }
            b"fcTL" => {
                let (width, height) = canvas.ok_or(ImageRefusal::Structure)?;
                if body.len() != 26 {
                    return Err(ImageRefusal::Structure);
                }
                if !inside(be32(&body[12..16]), be32(&body[4..8]), width)
                    || !inside(be32(&body[16..20]), be32(&body[8..12]), height)
                {
                    return Err(ImageRefusal::Frame);
                }
                true
            }
            b"IDAT" => {
                data = true;
                true
            }
            b"fdAT" | b"PLTE" | b"tRNS" => true,
            b"IEND" => {
                if !body.is_empty() {
                    return Err(ImageRefusal::Structure);
                }
                true
            }
            _ => false,
        };
        if keep {
            out.extend_from_slice(&bytes[start..reader.position]);
        }
        if tag == b"IEND" {
            break;
        }
    }
    if !control {
        return Err(ImageRefusal::Still);
    }
    if !data {
        return Err(ImageRefusal::Structure);
    }
    let (width, height) = canvas.ok_or(ImageRefusal::Structure)?;
    Ok((out, width, height))
}

#[cfg(test)]
mod tests;
