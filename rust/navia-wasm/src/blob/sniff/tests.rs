use super::*;

/// `text` as bytes.
fn ascii(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

/// An ISO base media head: a box size, `ftyp`, then `brand`.
fn iso(brand: &str) -> Vec<u8> {
    let mut head = vec![0, 0, 0, 0x18];
    head.extend_from_slice(b"ftyp");
    head.extend_from_slice(brand.as_bytes());
    head.extend_from_slice(&[0, 0, 0, 0]);
    head
}

/// A JPEG head: SOI, an APP0 segment, then a frame segment `marker` of
/// `width` by `height`.
fn jpeg(marker: u8, width: u16, height: u16) -> Vec<u8> {
    let mut head = vec![0xFF, 0xD8];
    head.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
    head.extend_from_slice(b"JFIF\0");
    head.extend_from_slice(&[1, 1, 0, 0, 1, 0, 1, 0, 0]);
    head.extend_from_slice(&[0xFF, marker, 0x00, 0x11, 0x08]);
    head.extend_from_slice(&height.to_be_bytes());
    head.extend_from_slice(&width.to_be_bytes());
    head.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    head
}

#[test]
fn the_formats_outside_zip_are_named_by_their_magic() {
    let png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];
    let mut webp = ascii("RIFF");
    webp.extend_from_slice(&[0x24, 0, 0, 0]);
    webp.extend_from_slice(b"WEBPVP8 ");
    let cases: Vec<(&str, Vec<u8>, SniffedType)> = vec![
        ("jpeg", jpeg(0xC0, 640, 480), SniffedType::Jpeg),
        ("bare jpeg magic", vec![0xFF, 0xD8, 0xFF], SniffedType::Jpeg),
        ("png", png, SniffedType::Png),
        ("gif87a", ascii("GIF87a\x01\0"), SniffedType::Gif),
        ("gif89a", ascii("GIF89a\x01\0"), SniffedType::Gif),
        ("webp", webp, SniffedType::Webp),
        ("isom", iso("isom"), SniffedType::Mp4),
        ("mp42", iso("mp42"), SniffedType::Mp4),
        ("dash", iso("dash"), SniffedType::Mp4),
        ("m4v", iso("M4V "), SniffedType::Mp4),
        ("m4a", iso("M4A "), SniffedType::M4a),
        ("m4b", iso("M4B "), SniffedType::M4a),
        ("heic", iso("heic"), SniffedType::Heif),
        ("mif1", iso("mif1"), SniffedType::Heif),
        ("avif", iso("avif"), SniffedType::Avif),
        ("quicktime", iso("qt  "), SniffedType::Quicktime),
        ("unknown brand", iso("abcd"), SniffedType::Unknown),
        (
            "ftyp cut before its brand",
            ascii("\0\0\0\x18ftypis"),
            SniffedType::Unknown,
        ),
        ("pdf", ascii("%PDF-1.7\n%\u{e2}"), SniffedType::Pdf),
        (
            "empty zip",
            vec![0x50, 0x4B, 0x05, 0x06, 0, 0],
            SniffedType::Zip,
        ),
        ("html", ascii("<!DOCTYPE html><html>"), SniffedType::Html),
        (
            "html after a bom and space",
            ascii("\u{feff} \n<html>"),
            SniffedType::Html,
        ),
        (
            "a script",
            ascii("<script>alert(1)</script>"),
            SniffedType::Html,
        ),
        ("a comment", ascii("<!-- x -->"), SniffedType::Html),
        ("a bold tag", ascii("<b>hi</b>"), SniffedType::Html),
        (
            "svg",
            ascii("<svg xmlns=\"http://www.w3.org/2000/svg\">"),
            SniffedType::Svg,
        ),
        (
            "svg doctype",
            ascii("<!DOCTYPE svg PUBLIC>"),
            SniffedType::Svg,
        ),
        (
            "xml with an svg root",
            ascii("<?xml version=\"1.0\"?>\n<svg width=\"1\">"),
            SniffedType::Svg,
        ),
        (
            "xml",
            ascii("<?xml version=\"1.0\"?><note/>"),
            SniffedType::Xml,
        ),
        ("a tag that is no tag", ascii("<bogus>"), SniffedType::Text),
        ("a tag cut at its name", ascii("<html"), SniffedType::Text),
        (
            "text",
            ascii("Dear editor,\r\nplease find attached"),
            SniffedType::Text,
        ),
        (
            "text with a form feed",
            ascii("page one\x0cpage two"),
            SniffedType::Text,
        ),
        ("binary", vec![0x01, 0x02, 0x03, 0x41], SniffedType::Unknown),
        ("utf-16 be", vec![0xFE, 0xFF, 0, 0x3C], SniffedType::Unknown),
        ("utf-16 le", vec![0xFF, 0xFE, 0x3C, 0], SniffedType::Unknown),
        ("nothing", Vec::new(), SniffedType::Unknown),
    ];

    for (name, head, expected) in cases {
        assert_eq!(sniff(&head), expected, "{name}");
    }
}

#[test]
fn only_the_first_head_size_bytes_are_read() {
    let mut head = vec![b'a'; HEAD_SIZE];
    head.push(0x01);

    assert_eq!(sniff(&head), SniffedType::Text);
    assert_eq!(sniff(&head[..HEAD_SIZE - 1]), SniffedType::Text);
    head[HEAD_SIZE - 1] = 0x01;
    assert_eq!(sniff(&head), SniffedType::Unknown);
}

#[test]
fn the_kinds_table_lets_through_only_the_allowlist() {
    use AttachmentKind::{File, Image, Video, Voice};
    let allowed: [(AttachmentKind, &[SniffedType]); 3] = [
        (
            Image,
            &[
                SniffedType::Jpeg,
                SniffedType::Png,
                SniffedType::Gif,
                SniffedType::Webp,
            ],
        ),
        (Video, &[SniffedType::Mp4]),
        (Voice, &[SniffedType::Mp4, SniffedType::M4a]),
    ];

    for (kind, fitting) in allowed {
        for sniffed in SniffedType::ALL {
            assert_eq!(
                fits(kind, sniffed),
                fitting.contains(&sniffed),
                "{kind:?} as {sniffed:?}"
            );
        }
    }
    for sniffed in SniffedType::ALL {
        assert!(fits(File, sniffed), "a file as {sniffed:?}");
    }
}

#[test]
fn every_type_has_a_media_type_of_its_own() {
    let mut seen = std::collections::HashSet::new();
    for sniffed in SniffedType::ALL {
        assert!(seen.insert(sniffed.media_type()), "{sniffed:?}");
        assert!(sniffed.media_type().len() <= 127, "{sniffed:?}");
    }
}

#[test]
fn a_recorded_media_type_reads_back_as_its_type() {
    for sniffed in SniffedType::ALL {
        assert_eq!(
            SniffedType::from_media_type(sniffed.media_type()),
            Some(sniffed)
        );
    }
    for other in [
        "",
        "image/JPEG",
        "image/jpeg; q=1",
        "application/x-msdownload",
    ] {
        assert_eq!(SniffedType::from_media_type(other), None, "{other:?}");
    }
}

#[test]
fn a_download_keeps_the_extension_of_a_known_document_and_nothing_else() {
    use SniffedType::*;

    let table = [
        (Jpeg, Some("jpg")),
        (Png, Some("png")),
        (Gif, None),
        (Webp, None),
        (Heif, None),
        (Avif, None),
        (Mp4, Some("mp4")),
        (M4a, Some("m4a")),
        (Quicktime, None),
        (Pdf, Some("pdf")),
        (Zip, Some("zip")),
        (Docx, Some("docx")),
        (Xlsx, Some("xlsx")),
        (Pptx, Some("pptx")),
        (Ooxml, None),
        (Odt, Some("odt")),
        (Ods, Some("ods")),
        (Odp, Some("odp")),
        (Odg, Some("odg")),
        (Epub, Some("epub")),
        (Apk, None),
        (Jar, None),
        (Html, None),
        (Svg, None),
        (Xml, None),
        (Text, Some("txt")),
        (Unknown, None),
    ];

    assert_eq!(table.len(), SniffedType::ALL.len());
    for (sniffed, extension) in table {
        assert_eq!(sniffed.extension(), extension, "{sniffed:?}");
    }
}

#[test]
fn a_jpeg_frame_header_is_read_without_decoding() {
    assert_eq!(
        jpeg_frame(&jpeg(0xC0, 128, 96)),
        Some(JpegFrame {
            width: 128,
            height: 96,
            baseline: true
        })
    );
    assert_eq!(
        jpeg_frame(&jpeg(0xC2, 64, 64)),
        Some(JpegFrame {
            width: 64,
            height: 64,
            baseline: false
        })
    );
    // Fill bytes before a marker, and a restart marker without a length.
    let mut filled = vec![0xFF, 0xD8, 0xFF, 0xFF, 0xD0];
    filled.extend_from_slice(&jpeg(0xC0, 2, 3)[2..]);
    assert_eq!(
        jpeg_frame(&filled).map(|frame| (frame.width, frame.height)),
        Some((2, 3))
    );
}

#[test]
fn a_jpeg_without_a_usable_frame_header_has_none() {
    let mut cut = jpeg(0xC0, 128, 96);
    cut.truncate(cut.len() - 12);
    let mut scan_first = vec![0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02];
    scan_first.extend_from_slice(&jpeg(0xC0, 1, 1)[2..]);
    let mut short_segment = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01];
    short_segment.extend_from_slice(&[0; 8]);
    // DHT shares the SOF range and is no frame.
    let mut dht_only = vec![0xFF, 0xD8, 0xFF, 0xC4, 0x00, 0x04, 0, 0];

    for (name, bytes) in [
        ("png", vec![0x89, 0x50, 0x4E, 0x47, 0, 0, 0, 0]),
        ("too short", vec![0xFF, 0xD8, 0xFF]),
        ("cut inside the frame", cut),
        ("a scan before the frame", scan_first),
        ("a length below two", short_segment),
        ("no frame at all", {
            dht_only.extend_from_slice(&[0xFF, 0xD9]);
            dht_only
        }),
        ("not a marker", vec![0xFF, 0xD8, 0x00, 0xC0, 0, 17]),
    ] {
        assert_eq!(jpeg_frame(&bytes), None, "{name}");
    }
}

#[test]
fn an_images_claimed_type_must_match_its_sniffed_bytes() {
    use crate::blob::verify::check_head;

    let jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    let png = PNG_SIGNATURE.to_vec();
    let gif = ascii("GIF89a\x01\0");
    let mut webp = ascii("RIFF\0\0\0\0WEBP");
    webp.extend_from_slice(b"VP8 ");
    let heads = [
        ("jpeg", &jpeg),
        ("png", &png),
        ("gif", &gif),
        ("webp", &webp),
    ];
    let claims = [
        ("image/jpeg", "jpeg"),
        ("image/png", "png"),
        ("image/apng", "png"),
        ("image/gif", "gif"),
        ("image/webp", "webp"),
    ];
    for (media_type, expected) in claims {
        for (name, head) in heads {
            assert_eq!(
                check_head(AttachmentKind::Image, Some(media_type), head).is_ok(),
                name == expected,
                "{media_type} claimed, {name} sniffed"
            );
        }
    }
    assert!(check_head(AttachmentKind::Image, None, &gif).is_ok());
    assert!(check_head(AttachmentKind::Image, Some("image/gif"), b"%PDF-1.7").is_err());
    assert!(check_head(AttachmentKind::File, Some("image/gif"), &jpeg).is_ok());
}
