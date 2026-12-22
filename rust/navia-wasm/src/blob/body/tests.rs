use serde_json::json;

use super::*;

const BLOB: &str = "0m2JeFP9JgrI1NtrYYWwSg";
const KEY: &str = "IbGtcPcjVvHvyEq8xfIIUx4tg0igtWQRKUkVQk8K1Cc";
const DIGEST: &str = "0EzqLI0KSMAXuh09IQHD1nDfY5H7837mUxm8pQ0jLzc";

/// A baseline JPEG of `width` by `height`: SOI, then SOF0.
fn thumbnail(width: u16, height: u16, marker: u8) -> String {
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, marker, 0x00, 0x11, 0x08];
    jpeg.extend_from_slice(&height.to_be_bytes());
    jpeg.extend_from_slice(&width.to_be_bytes());
    jpeg.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    URL_SAFE_NO_PAD.encode(jpeg)
}

fn image() -> Value {
    json!({
        "kind": "image", "media_type": "image/jpeg", "blob": BLOB, "alg": "nyx-blob-1",
        "key": KEY, "digest": DIGEST, "size": 482_113, "padded_size": 483_328,
        "width": 1920, "height": 1440, "thumb": thumbnail(128, 96, 0xC0)
    })
}

fn file() -> Value {
    json!({
        "kind": "file", "media_type": "application/pdf", "filename": "Q3 report.pdf",
        "blob": BLOB, "alg": "nyx-blob-1", "key": KEY, "digest": DIGEST,
        "size": 30_000, "padded_size": 30_720
    })
}

fn voice() -> Value {
    json!({
        "kind": "voice", "media_type": "audio/mp4", "duration_ms": 7_400,
        "waveform": URL_SAFE_NO_PAD.encode([1u8, 2, 3]),
        "blob": BLOB, "alg": "nyx-blob-1", "key": KEY, "digest": DIGEST,
        "size": 30_000, "padded_size": 30_720
    })
}

fn video() -> Value {
    json!({
        "kind": "video", "media_type": "video/mp4", "duration_ms": 61_000,
        "width": 1280, "height": 720,
        "blob": BLOB, "alg": "nyx-blob-1", "key": KEY, "digest": DIGEST,
        "size": 3_000_000, "padded_size": 3_014_656
    })
}

fn body(items: Vec<Value>) -> Value {
    json!({ "v": 1, "text": "The second page is the one I meant.", "items": items })
}

fn check(body: &Value) -> Result<Descriptor, Refusal> {
    parse(body, body_size(body))
}

fn refused(rule: Rejection, item: Option<usize>) -> Result<(), Refusal> {
    Err(Refusal { rule, item })
}

fn outcome(body: &Value) -> Result<(), Refusal> {
    check(body).map(|_| ())
}

fn with(item: Value, name: &str, value: Value) -> Value {
    let mut item = item;
    item[name] = value;
    item
}

fn without(item: Value, name: &str) -> Value {
    let mut item = item;
    item.as_object_mut().expect("an object").remove(name);
    item
}

#[test]
fn a_body_of_every_kind_parses() {
    let descriptor = check(&body(vec![image(), file(), voice(), video()])).expect("valid");

    assert_eq!(
        descriptor.text.as_deref(),
        Some("The second page is the one I meant.")
    );
    let kinds: Vec<AttachmentKind> = descriptor.items.iter().map(|item| item.kind).collect();
    assert_eq!(
        kinds,
        vec![
            AttachmentKind::Image,
            AttachmentKind::File,
            AttachmentKind::Voice,
            AttachmentKind::Video
        ]
    );
    assert_eq!(descriptor.items[0].media_type, "image/jpeg");
    assert_eq!(descriptor.items[0].blob.ciphertext_size(), 483_528);
    assert_eq!(descriptor.items[0].filename, None);
    assert_eq!(
        descriptor.items[1].filename.as_deref(),
        Some("Q3 report.pdf")
    );
}

#[test]
fn the_body_is_measured_as_serde_json_writes_it_back() {
    let text = r#"{"v":1,"items":[],"n":0.000000000000000000000000000000000000001}"#;
    let body: Value = serde_json::from_str(text).expect("JSON");

    assert_eq!(body_size(&body), text.len());
}

#[test]
fn a_body_over_64_kib_is_dropped_whole() {
    let body = body(vec![file()]);

    assert_eq!(
        parse(&body, MAX_BODY_BYTES + 1).map(|_| ()),
        refused(Rejection::BodyTooLarge, None)
    );
    assert!(parse(&body, MAX_BODY_BYTES).is_ok());
}

#[test]
fn the_version_items_and_caption_are_checked_first() {
    let mut no_version = body(vec![file()]);
    no_version.as_object_mut().expect("object").remove("v");
    for (name, body, rule) in [
        ("no v", no_version, Rejection::Version),
        (
            "v 2",
            json!({"v": 2, "items": [file()]}),
            Rejection::Version,
        ),
        (
            "v 1.0",
            json!({"v": 1.0, "items": [file()]}),
            Rejection::Version,
        ),
        (
            "v \"1\"",
            json!({"v": "1", "items": [file()]}),
            Rejection::Version,
        ),
        ("no items", json!({"v": 1}), Rejection::Items),
        (
            "items null",
            json!({"v": 1, "items": null}),
            Rejection::Items,
        ),
        ("no item", json!({"v": 1, "items": []}), Rejection::Items),
        (
            "eleven items",
            json!({"v": 1, "items": vec![file(); 11]}),
            Rejection::Items,
        ),
        (
            "items an object",
            json!({"v": 1, "items": {}}),
            Rejection::Items,
        ),
        (
            "a caption that is a number",
            json!({"v": 1, "text": 1, "items": [file()]}),
            Rejection::Text,
        ),
        (
            "a caption with U+0000",
            json!({"v": 1, "text": "a\u{0}b", "items": [file()]}),
            Rejection::Text,
        ),
        (
            "a caption over 16 000 characters",
            json!({"v": 1, "text": "é".repeat(MAX_CAPTION_CHARS + 1), "items": [file()]}),
            Rejection::Text,
        ),
        ("not an object", json!([file()]), Rejection::Version),
    ] {
        assert_eq!(outcome(&body), refused(rule, None), "{name}");
    }
    assert!(outcome(&json!({"v": 1, "items": vec![file(); 10]})).is_ok());
    assert!(
        outcome(&json!({"v": 1, "text": "é".repeat(MAX_CAPTION_CHARS), "items": [file()]})).is_ok()
    );
}

#[test]
fn an_empty_or_null_caption_is_no_caption() {
    for text in [json!(""), json!(null)] {
        let descriptor = check(&json!({"v": 1, "text": text, "items": [file()]})).expect("valid");
        assert_eq!(descriptor.text, None);
    }
}

#[test]
fn one_failing_item_names_its_rule_and_its_index() {
    let cases = [
        ("not an object", json!("item"), Rejection::Item),
        ("no kind", without(file(), "kind"), Rejection::Kind),
        (
            "another kind",
            with(file(), "kind", json!("sticker")),
            Rejection::Kind,
        ),
        (
            "no media type",
            without(file(), "media_type"),
            Rejection::MediaType,
        ),
        (
            "an image claiming heic",
            with(image(), "media_type", json!("image/heic")),
            Rejection::MediaType,
        ),
        (
            "a video claiming quicktime",
            with(video(), "media_type", json!("video/quicktime")),
            Rejection::MediaType,
        ),
        (
            "a voice note claiming mpeg",
            with(voice(), "media_type", json!("audio/mpeg")),
            Rejection::MediaType,
        ),
        (
            "a file type in capitals",
            with(file(), "media_type", json!("Application/PDF")),
            Rejection::MediaType,
        ),
        (
            "a file type with parameters",
            with(file(), "media_type", json!("text/plain; charset=utf-8")),
            Rejection::MediaType,
        ),
        (
            "a file type of 128 characters",
            with(
                file(),
                "media_type",
                json!(format!("application/{}", "x".repeat(116))),
            ),
            Rejection::MediaType,
        ),
        ("no blob", without(file(), "blob"), Rejection::Blob),
        (
            "another alg",
            with(file(), "alg", json!("nyx-blob-2")),
            Rejection::Alg,
        ),
        (
            "a short key",
            with(file(), "key", json!("IbGt")),
            Rejection::Key,
        ),
        ("no digest", without(file(), "digest"), Rejection::Digest),
        (
            "a negative size",
            with(file(), "size", json!(-1)),
            Rejection::Size,
        ),
        (
            "a size above padded_size",
            with(file(), "size", json!(30_721)),
            Rejection::Size,
        ),
        (
            "a padded size above 100 MiB",
            with(file(), "padded_size", json!(104_857_601)),
            Rejection::PaddedSize,
        ),
        (
            "an image without width",
            without(image(), "width"),
            Rejection::Dimensions,
        ),
        (
            "a video of height 0",
            with(video(), "height", json!(0)),
            Rejection::Dimensions,
        ),
        (
            "an image too wide",
            with(image(), "width", json!(16_385)),
            Rejection::Dimensions,
        ),
        (
            "a voice note without duration",
            without(voice(), "duration_ms"),
            Rejection::Duration,
        ),
        (
            "a voice note over 30 minutes",
            with(voice(), "duration_ms", json!(1_800_001)),
            Rejection::Duration,
        ),
        (
            "a video over 3 hours",
            with(video(), "duration_ms", json!(10_800_001)),
            Rejection::Duration,
        ),
        (
            "a progressive thumbnail",
            with(image(), "thumb", json!(thumbnail(64, 64, 0xC2))),
            Rejection::Thumbnail,
        ),
        (
            "a thumbnail too large",
            with(image(), "thumb", json!(thumbnail(129, 64, 0xC0))),
            Rejection::Thumbnail,
        ),
        (
            "a thumbnail that is no JPEG",
            with(
                image(),
                "thumb",
                json!(URL_SAFE_NO_PAD.encode(b"\x89PNG\r\n\x1a\n")),
            ),
            Rejection::Thumbnail,
        ),
        (
            "a thumbnail over 2 KiB",
            with(
                image(),
                "thumb",
                json!(URL_SAFE_NO_PAD.encode(vec![0xFF; 2_049])),
            ),
            Rejection::Thumbnail,
        ),
        (
            "a thumbnail in padded base64",
            with(
                image(),
                "thumb",
                json!(format!("{}=", thumbnail(64, 64, 0xC0))),
            ),
            Rejection::Thumbnail,
        ),
        (
            "an empty waveform",
            with(voice(), "waveform", json!("")),
            Rejection::Waveform,
        ),
        (
            "a waveform of 101 bytes",
            with(
                voice(),
                "waveform",
                json!(URL_SAFE_NO_PAD.encode([7u8; 101])),
            ),
            Rejection::Waveform,
        ),
        (
            "a filename that is a number",
            with(file(), "filename", json!(7)),
            Rejection::Filename,
        ),
    ];

    for (name, bad, rule) in cases {
        assert_eq!(
            outcome(&body(vec![file(), bad])),
            refused(rule, Some(1)),
            "{name}"
        );
    }
}

#[test]
fn members_that_mean_nothing_for_the_kind_are_ignored() {
    let descriptor = check(&body(vec![
        with(image(), "filename", json!(7)),
        with(file(), "thumb", json!("not a jpeg")),
        with(voice(), "width", json!(-3)),
        with(file(), "unknown", json!({"deep": [1, 2]})),
        without(image(), "thumb"),
        with(image(), "thumb", Value::Null),
        without(voice(), "waveform"),
    ]))
    .expect("valid");

    assert_eq!(descriptor.items.len(), 7);
    assert_eq!(descriptor.items[0].filename, None);
}

#[test]
fn a_validated_thumbnail_is_kept_on_an_image_or_a_video_only() {
    let descriptor = check(&body(vec![
        image(),
        with(video(), "thumb", json!(thumbnail(64, 36, 0xC0))),
        without(image(), "thumb"),
        with(file(), "thumb", json!(thumbnail(64, 64, 0xC0))),
        with(voice(), "thumb", json!(thumbnail(64, 64, 0xC0))),
    ]))
    .expect("valid");

    let thumbs: Vec<Option<Vec<u8>>> = descriptor
        .items
        .iter()
        .map(|item| item.thumb.as_ref().map(|thumb| thumb.to_vec()))
        .collect();
    let decoded = |text: String| URL_SAFE_NO_PAD.decode(text).expect("base64url");
    assert_eq!(
        thumbs,
        vec![
            Some(decoded(thumbnail(128, 96, 0xC0))),
            Some(decoded(thumbnail(64, 36, 0xC0))),
            None,
            None,
            None,
        ]
    );
    assert!(
        !format!("{:?}", descriptor.items[0]).contains("255, 216"),
        "the thumbnail stays out of Debug"
    );
}

#[test]
fn a_filename_is_sanitised_and_kept_on_a_file_only() {
    let descriptor = check(&body(vec![with(
        file(),
        "filename",
        json!("invoice\u{202e}fdp.exe"),
    )]))
    .expect("valid");

    assert_eq!(
        descriptor.items[0].filename.as_deref(),
        Some("invoicefdp.exe")
    );
}

#[test]
fn a_refusal_prints_the_rule_and_the_item_only() {
    let refusal = check(&body(vec![
        file(),
        with(file(), "key", json!("secret-ish")),
    ]))
    .map(|_| ())
    .expect_err("refused");

    assert_eq!(refusal.to_string(), "key at item 1");
    let rendered = format!("{:?}", check(&body(vec![file()])).expect("valid"));
    for secret in [BLOB, KEY, DIGEST, "Q3 report", "second page"] {
        assert!(!rendered.contains(secret), "{rendered}");
    }
}

#[test]
fn an_image_may_claim_an_animated_type_within_the_canvas_limits() {
    let cases = [
        ("gif", "image/gif", 1920, 1080, true),
        ("webp", "image/webp", 1920, 1080, true),
        ("apng", "image/apng", 1920, 1080, true),
        ("png", "image/png", 1920, 1080, true),
        ("gif at 50 MP", "image/gif", 10_000, 5_000, true),
        ("gif over 50 MP", "image/gif", 10_001, 5_000, false),
        ("webp over 50 MP", "image/webp", 16_384, 16_384, false),
        ("apng over 50 MP", "image/apng", 8_000, 6_251, false),
        ("gif over a side", "image/gif", 16_385, 10, false),
        (
            "a still keeps its own limit",
            "image/jpeg",
            16_384,
            16_384,
            true,
        ),
    ];
    for (case, media_type, width, height, accepted) in cases {
        let item = with(
            with(
                with(image(), "media_type", json!(media_type)),
                "width",
                json!(width),
            ),
            "height",
            json!(height),
        );
        let expected = if accepted {
            Ok(())
        } else {
            Err(Refusal {
                rule: Rejection::Dimensions,
                item: Some(0),
            })
        };
        assert_eq!(outcome(&body(vec![item])), expected, "{case}");
    }
}

#[test]
fn an_animated_image_over_ten_mebibytes_is_refused() {
    for (media_type, size, accepted) in [
        ("image/gif", 10_485_760, true),
        ("image/gif", 10_485_761, false),
        ("image/webp", 10_485_761, false),
        ("image/apng", 10_485_761, false),
        ("image/jpeg", 10_485_761, true),
    ] {
        let item = with(
            with(image(), "media_type", json!(media_type)),
            "size",
            json!(size),
        );
        let item = with(item, "padded_size", json!(size + 1_000_000));
        let expected = if accepted {
            Ok(())
        } else {
            refused(Rejection::Size, Some(0))
        };
        assert_eq!(outcome(&body(vec![item])), expected, "{media_type} {size}");
    }
}
