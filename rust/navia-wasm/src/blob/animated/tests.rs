use super::*;

fn gif(width: u16, height: u16, extras: &[u8]) -> Vec<u8> {
    let mut bytes = b"GIF89a".to_vec();
    bytes.extend_from_slice(&width.to_le_bytes());
    bytes.extend_from_slice(&height.to_le_bytes());
    bytes.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF]);
    bytes.extend_from_slice(extras);
    bytes.extend_from_slice(&[0x21, 0xF9, 4, 0, 10, 0, 0, 0]);
    bytes.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0]);
    bytes.push(0x3B);
    bytes
}

const NETSCAPE: &[u8] = b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\0\0\0";
const COMMENT: &[u8] = b"\x21\xFE\x05hello\0";
const XMP_APP: &[u8] = b"\x21\xFF\x0BXMP DataXMP\x02ab\0";
const PLAIN_TEXT: &[u8] = b"\x21\x01\x0C\0\0\0\0\x01\0\x01\0\0\0\0\0\x02hi\0";

fn chunk(tag: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(0);
    }
    out
}

fn riff(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = chunks.concat();
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32 + 4).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend(body);
    out
}

fn vp8x(flags: u8, width: u32, height: u32) -> Vec<u8> {
    let mut data = vec![flags, 0, 0, 0];
    data.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
    data.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
    chunk(b"VP8X", &data)
}

fn anmf(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut data = vec![0u8; 16];
    data.extend(parts.concat());
    chunk(b"ANMF", &data)
}

const VP8L_DATA: &[u8] = &[0x2F, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02];

fn webp(flags: u8, width: u32, height: u32, extras: &[Vec<u8>]) -> Vec<u8> {
    let mut chunks = vec![
        vp8x(flags, width, height),
        chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]),
    ];
    chunks.extend_from_slice(extras);
    chunks.push(anmf(&[
        chunk(b"ALPH", &[1, 2, 3]),
        chunk(b"VP8L", VP8L_DATA),
    ]));
    riff(&chunks)
}

fn png_chunk(tag: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0xC0, 0xFF, 0xEE, 0x00]);
    out
}

fn apng(width: u32, height: u32, extras: &[Vec<u8>], animated: bool) -> Vec<u8> {
    let mut ihdr = width.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut chunks = vec![png_chunk(b"IHDR", &ihdr)];
    chunks.extend_from_slice(extras);
    if animated {
        chunks.push(png_chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
    }
    chunks.push(png_chunk(b"fcTL", &[0; 26]));
    chunks.push(png_chunk(b"IDAT", &[1, 2, 3]));
    chunks.push(png_chunk(b"fcTL", &[0; 26]));
    chunks.push(png_chunk(b"fdAT", &[0, 0, 0, 2, 9]));
    chunks.push(png_chunk(b"IEND", &[]));
    let mut out = PNG_SIGNATURE.to_vec();
    out.extend(chunks.concat());
    out
}

fn sizes(result: Result<Sanitized, ImageRefusal>) -> Result<(u32, u32), ImageRefusal> {
    result.map(|sanitized| (sanitized.width, sanitized.height))
}

#[test]
fn a_clean_animation_of_each_type_passes_unchanged() {
    let cases = [
        ("image/gif", gif(320, 200, NETSCAPE), (320, 200)),
        ("image/webp", webp(0x12, 640, 480, &[]), (640, 480)),
        ("image/apng", apng(800, 600, &[], true), (800, 600)),
    ];
    for (media_type, bytes, dimensions) in cases {
        let sanitized = sanitize(&bytes, media_type).expect(media_type);
        assert_eq!(sanitized.bytes.to_vec(), bytes, "{media_type}");
        assert_eq!((sanitized.width, sanitized.height), dimensions);
        assert_eq!(sanitize(&sanitized.bytes, media_type), Ok(sanitized));
    }
}

#[test]
fn a_gif_keeps_its_loop_extension_and_loses_the_rest() {
    let dirty = gif(16, 16, &[COMMENT, XMP_APP, NETSCAPE, PLAIN_TEXT].concat());
    assert_eq!(
        sanitize(&dirty, "image/gif").unwrap().bytes.to_vec(),
        gif(16, 16, NETSCAPE)
    );
    let trailing = [gif(16, 16, &[]), b"junk after the trailer".to_vec()].concat();
    assert_eq!(
        sanitize(&trailing, "image/gif").unwrap().bytes.to_vec(),
        gif(16, 16, &[])
    );
}

#[test]
fn a_webp_loses_its_metadata_chunks_and_flags() {
    let dirty = webp(
        0x3E,
        64,
        64,
        &[
            chunk(b"ICCP", b"profile"),
            chunk(b"EXIF", b"Exif\0\0data"),
            chunk(b"XMP ", b"<x/>"),
            chunk(b"JUNK", b"abc"),
        ],
    );
    assert_eq!(
        sanitize(&dirty, "image/webp").unwrap().bytes.to_vec(),
        webp(0x12, 64, 64, &[])
    );
}

#[test]
fn a_webp_frame_keeps_only_its_picture_parts() {
    let frame = anmf(&[
        chunk(b"EXIF", b"nope"),
        chunk(b"ALPH", &[1, 2, 3]),
        chunk(b"VP8L", VP8L_DATA),
        chunk(b"UNKN", b"x"),
    ]);
    let dirty = riff(&[vp8x(0x12, 8, 8), chunk(b"ANIM", &[0; 6]), frame]);
    assert_eq!(
        sanitize(&dirty, "image/webp").unwrap().bytes.to_vec(),
        webp(0x12, 8, 8, &[])
    );
}

#[test]
fn a_simple_webp_gives_its_size_from_the_bitstream() {
    let lossless = riff(&[chunk(b"VP8L", &[0x2F, 0x3F, 0x40, 0x00, 0x00, 1])]);
    assert_eq!(sizes(sanitize(&lossless, "image/webp")), Ok((64, 2)));
    let mut lossy_data = vec![0, 0, 0, 0x9D, 0x01, 0x2A, 0x20, 0x00, 0x10, 0x00];
    lossy_data.extend_from_slice(&[0; 4]);
    let lossy = riff(&[chunk(b"VP8 ", &lossy_data)]);
    assert_eq!(sizes(sanitize(&lossy, "image/webp")), Ok((32, 16)));
}

#[test]
fn an_apng_keeps_its_allowed_chunks_only() {
    let dirty = apng(
        32,
        32,
        &[
            png_chunk(b"tEXt", b"Comment\0hello"),
            png_chunk(b"eXIf", b"MM\0*"),
            png_chunk(b"iCCP", b"p\0\0data"),
            png_chunk(b"PLTE", &[1, 2, 3]),
            png_chunk(b"tRNS", &[255]),
        ],
        true,
    );
    let clean = apng(
        32,
        32,
        &[png_chunk(b"PLTE", &[1, 2, 3]), png_chunk(b"tRNS", &[255])],
        true,
    );
    assert_eq!(
        sanitize(&dirty, "image/apng").unwrap().bytes.to_vec(),
        clean
    );
    let trailing = [clean.clone(), b"after IEND".to_vec()].concat();
    assert_eq!(
        sanitize(&trailing, "image/apng").unwrap().bytes.to_vec(),
        clean
    );
}

#[test]
fn a_type_that_is_not_animated_or_does_not_match_its_bytes_is_refused() {
    let png = apng(8, 8, &[], false);
    let cases: [(&str, &[u8], &str, ImageRefusal); 9] = [
        (
            "a still png as apng",
            &png[..],
            "image/apng",
            ImageRefusal::Still,
        ),
        (
            "jpeg type",
            &[0xFF, 0xD8, 0xFF, 0xD9],
            "image/jpeg",
            ImageRefusal::NotAnimated,
        ),
        ("png type", &png[..], "image/png", ImageRefusal::NotAnimated),
        (
            "gif bytes as webp",
            b"GIF89a\x01\0\x01\0",
            "image/webp",
            ImageRefusal::NotAnimated,
        ),
        (
            "webp bytes as gif",
            b"RIFF\x04\0\0\0WEBP",
            "image/gif",
            ImageRefusal::NotAnimated,
        ),
        (
            "html as gif",
            b"<html>",
            "image/gif",
            ImageRefusal::NotAnimated,
        ),
        ("empty", b"", "image/gif", ImageRefusal::Empty),
        (
            "gif signature only",
            b"GIF89a",
            "image/gif",
            ImageRefusal::Structure,
        ),
        (
            "riff only",
            b"RIFF\x04\0\0\0WEBP",
            "image/webp",
            ImageRefusal::Structure,
        ),
    ];
    for (case, bytes, media_type, refusal) in cases {
        assert_eq!(sanitize(bytes, media_type), Err(refusal), "{case}");
    }
}

#[test]
fn a_canvas_past_the_limits_is_refused() {
    let cases = [
        (
            "gif 16384 x 3051 is 50 MP",
            gif(16_384, 3_051, &[]),
            "image/gif",
            true,
        ),
        (
            "gif 16384 x 3053",
            gif(16_384, 3_053, &[]),
            "image/gif",
            false,
        ),
        ("gif 16385 wide", gif(16_385, 1, &[]), "image/gif", false),
        (
            "webp 16384 x 3051",
            webp(0x12, 16_384, 3_051, &[]),
            "image/webp",
            true,
        ),
        (
            "webp 16385 wide",
            webp(0x12, 16_385, 1, &[]),
            "image/webp",
            false,
        ),
        (
            "webp 8000 x 6251",
            webp(0x12, 8_000, 6_251, &[]),
            "image/webp",
            false,
        ),
        (
            "apng 16384 x 3051",
            apng(16_384, 3_051, &[], true),
            "image/apng",
            true,
        ),
        (
            "apng 16385 wide",
            apng(16_385, 1, &[], true),
            "image/apng",
            false,
        ),
        ("apng 0 tall", apng(10, 0, &[], true), "image/apng", false),
        (
            "apng 5 billion wide",
            apng(u32::MAX, 1, &[], true),
            "image/apng",
            false,
        ),
    ];
    for (case, bytes, media_type, accepted) in cases {
        let expected = if accepted {
            None
        } else {
            Some(ImageRefusal::Canvas)
        };
        assert_eq!(sanitize(&bytes, media_type).err(), expected, "{case}");
    }
}

#[test]
fn every_cut_of_an_animation_is_refused_and_none_panics() {
    let whole = [
        ("image/gif", gif(32, 32, &[COMMENT, NETSCAPE].concat())),
        ("image/webp", webp(0x12, 32, 32, &[chunk(b"EXIF", b"abc")])),
        (
            "image/apng",
            apng(32, 32, &[png_chunk(b"tEXt", b"a\0b")], true),
        ),
    ];
    for (media_type, bytes) in whole {
        assert!(sanitize(&bytes, media_type).is_ok(), "{media_type}");
        for length in 1..bytes.len() {
            assert!(
                sanitize(&bytes[..length], media_type).is_err(),
                "{media_type} cut to {length} of {}",
                bytes.len()
            );
        }
    }
}

#[test]
fn a_broken_structure_inside_the_container_is_refused() {
    let mut no_image = gif(8, 8, &[]);
    no_image.drain(no_image.len() - 16..no_image.len() - 1);
    let mut odd_block = gif(8, 8, &[]);
    let at = odd_block.len() - 1;
    odd_block.insert(at, 0x99);
    let animation_without_frame = riff(&[vp8x(0x12, 8, 8), chunk(b"ANIM", &[0; 6])]);
    let frame_without_bitstream = riff(&[vp8x(0x12, 8, 8), anmf(&[chunk(b"ALPH", &[1])])]);
    let late_vp8x = riff(&[chunk(b"ANIM", &[0; 6]), vp8x(0x12, 8, 8)]);
    let mut riff_too_long = webp(0x12, 8, 8, &[]);
    riff_too_long[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut no_header = apng(8, 8, &[], true);
    no_header.drain(8..8 + 25);
    let mut no_data = PNG_SIGNATURE.to_vec();
    no_data.extend(png_chunk(b"IHDR", &[0, 0, 0, 8, 0, 0, 0, 8, 8, 6, 0, 0, 0]));
    no_data.extend(png_chunk(b"acTL", &[0, 0, 0, 1, 0, 0, 0, 0]));
    no_data.extend(png_chunk(b"IEND", &[]));
    let cases = [
        ("gif with no image", no_image, "image/gif"),
        ("gif with an unknown block", odd_block, "image/gif"),
        ("webp with no frame", animation_without_frame, "image/webp"),
        (
            "webp frame with no bitstream",
            frame_without_bitstream,
            "image/webp",
        ),
        ("webp with a late VP8X", late_vp8x, "image/webp"),
        (
            "webp whose RIFF size runs past",
            riff_too_long,
            "image/webp",
        ),
        ("apng that does not start IHDR", no_header, "image/apng"),
        ("apng with no image data", no_data, "image/apng"),
    ];
    for (case, bytes, media_type) in cases {
        assert_eq!(
            sanitize(&bytes, media_type).err(),
            Some(ImageRefusal::Structure),
            "{case}"
        );
    }
}

#[test]
fn an_animation_over_ten_mebibytes_is_refused() {
    let mut bytes = gif(8, 8, &[]);
    bytes.resize(MAX_ANIMATED_BYTES, 0);
    assert!(sanitize(&bytes, "image/gif").is_ok());
    bytes.push(0);
    assert_eq!(
        sanitize(&bytes, "image/gif"),
        Err(ImageRefusal::TooLargeAnimated)
    );
}

/// A GIF whose one frame is `width` by `height` at the origin, on a screen of 1 by 1.
fn gif_frame_on_a_pixel(width: u16, height: u16) -> Vec<u8> {
    let mut bytes = b"GIF89a\x01\0\x01\0\0\0\0".to_vec();
    bytes.extend_from_slice(&[0x2C, 0, 0, 0, 0]);
    bytes.extend_from_slice(&width.to_le_bytes());
    bytes.extend_from_slice(&height.to_le_bytes());
    bytes.extend_from_slice(&[0, 2, 2, 0x44, 0x01, 0, 0x3B]);
    bytes
}

fn webp_frame_on_a_pixel(width: u32, height: u32) -> Vec<u8> {
    let mut header = vec![0u8; 6];
    header.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
    header.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
    header.extend_from_slice(&[0; 4]);
    header.extend(chunk(b"VP8L", VP8L_DATA));
    riff(&[
        vp8x(0x12, 1, 1),
        chunk(b"ANIM", &[0; 6]),
        chunk(b"ANMF", &header),
    ])
}

fn apng_frame_on_a_pixel(width: u32, height: u32, x: u32) -> Vec<u8> {
    let mut control = vec![0u8; 4];
    control.extend_from_slice(&width.to_be_bytes());
    control.extend_from_slice(&height.to_be_bytes());
    control.extend_from_slice(&x.to_be_bytes());
    control.extend_from_slice(&[0; 10]);
    let mut out = apng(1, 1, &[], true);
    let at = out.len() - 12;
    let frame = png_chunk(b"fcTL", &control);
    out.splice(at..at, frame);
    out
}

#[test]
fn a_frame_that_reaches_outside_its_canvas_is_refused() {
    let cases = [
        (
            "gif 1x1 in 1x1",
            gif_frame_on_a_pixel(1, 1),
            "image/gif",
            true,
        ),
        (
            "gif 20000x20000 in 1x1",
            gif_frame_on_a_pixel(20_000, 20_000),
            "image/gif",
            false,
        ),
        (
            "gif 2x1 in 1x1",
            gif_frame_on_a_pixel(2, 1),
            "image/gif",
            false,
        ),
        (
            "webp 1x1 in 1x1",
            webp_frame_on_a_pixel(1, 1),
            "image/webp",
            true,
        ),
        (
            "webp 20000x20000 in 1x1",
            webp_frame_on_a_pixel(20_000, 20_000),
            "image/webp",
            false,
        ),
        (
            "webp 1x2 in 1x1",
            webp_frame_on_a_pixel(1, 2),
            "image/webp",
            false,
        ),
        (
            "apng 1x1 in 1x1",
            apng_frame_on_a_pixel(1, 1, 0),
            "image/apng",
            true,
        ),
        (
            "apng 20000x20000 in 1x1",
            apng_frame_on_a_pixel(20_000, 20_000, 0),
            "image/apng",
            false,
        ),
        (
            "apng 1x1 at x 1",
            apng_frame_on_a_pixel(1, 1, 1),
            "image/apng",
            false,
        ),
    ];
    for (case, bytes, media_type, accepted) in cases {
        let expected = if accepted {
            None
        } else {
            Some(ImageRefusal::Frame)
        };
        assert_eq!(sanitize(&bytes, media_type).err(), expected, "{case}");
    }
}

#[test]
fn kept_parts_are_written_in_their_canonical_form() {
    let mut gif_bytes = b"GIF89a\x08\0\x08\0\0\0\0".to_vec();
    gif_bytes.extend_from_slice(&[0x21, 0xF9, 4, 0xE5, 10, 0, 1, 0]);
    gif_bytes.extend_from_slice(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x07\x00\x02ab\x01c\0");
    gif_bytes.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3B]);
    let mut expected = b"GIF89a\x08\0\x08\0\0\0\0".to_vec();
    expected.extend_from_slice(&[0x21, 0xF9, 4, 0x05, 10, 0, 1, 0]);
    expected.extend_from_slice(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x07\x00\0");
    expected.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3B]);
    assert_eq!(
        sanitize(&gif_bytes, "image/gif").unwrap().bytes.to_vec(),
        expected
    );

    let mut vp8x_data = vec![0xFF, 1, 2, 3];
    vp8x_data.extend_from_slice(&[7, 0, 0, 7, 0, 0]);
    let loose = riff(&[
        chunk(b"VP8X", &vp8x_data),
        chunk(b"ANIM", &[0; 6]),
        anmf(&[chunk(b"VP8L", VP8L_DATA)]),
    ]);
    let canonical = riff(&[
        vp8x(0x12, 8, 8),
        chunk(b"ANIM", &[0; 6]),
        anmf(&[chunk(b"VP8L", VP8L_DATA)]),
    ]);
    assert_eq!(
        sanitize(&loose, "image/webp").unwrap().bytes.to_vec(),
        canonical
    );

    let long_vp8x = riff(&[chunk(b"VP8X", &[0x12; 12]), chunk(b"ANIM", &[0; 6])]);
    let long_anim = riff(&[
        vp8x(0x12, 8, 8),
        chunk(b"ANIM", &[0; 8]),
        anmf(&[chunk(b"VP8L", VP8L_DATA)]),
    ]);
    let two_bitstreams = riff(&[
        vp8x(0x12, 8, 8),
        chunk(b"ANIM", &[0; 6]),
        anmf(&[chunk(b"VP8L", VP8L_DATA), chunk(b"VP8L", VP8L_DATA)]),
    ]);
    let fat_iend = {
        let mut bytes = apng(8, 8, &[], true);
        let at = bytes.len() - 12;
        bytes.splice(at..at, png_chunk(b"IEND", &[1]));
        bytes
    };
    for (case, bytes, media_type) in [
        ("VP8X of 12 bytes", long_vp8x, "image/webp"),
        ("ANIM of 8 bytes", long_anim, "image/webp"),
        ("two bitstreams in a frame", two_bitstreams, "image/webp"),
        ("IEND with data", fat_iend, "image/apng"),
    ] {
        assert_eq!(
            sanitize(&bytes, media_type).err(),
            Some(ImageRefusal::Structure),
            "{case}"
        );
    }
}
