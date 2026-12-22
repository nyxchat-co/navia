//! `tests/vectors/diag-v1.json` against the crate. The file was written by an independent Python
//! script, so a mistake in the Rust writer cannot hide in a vector made by the same code.

use navia_diag::codes::{Code, Key};
use navia_diag::line::{self, LineError};
use navia_diag::pow;
use navia_diag::seal::{self, Meta, CIPHERTEXT_LEN, REPORT_LEN};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Vectors {
    report_len: usize,
    ciphertext_len: usize,
    lines: Vec<Line>,
    refused: Vec<Refused>,
    pow: Vec<Pow>,
    seal: Seal,
}

#[derive(Deserialize)]
struct Line {
    code: String,
    fields: BTreeMap<String, u16>,
    frames: Vec<String>,
    n: u32,
    t_in: u64,
    since_prev_ms: u64,
    run: u32,
    line: String,
}

#[derive(Deserialize)]
struct Refused {
    line: String,
    why: String,
}

#[derive(Deserialize)]
struct Pow {
    nonce_hex: String,
    did: String,
    bits: u32,
    n_min: u64,
    digest_hex: String,
}

#[derive(Deserialize)]
struct Seal {
    meta: SealMeta,
    id: String,
    input: Vec<String>,
    events: u32,
    dropped: u32,
    plaintext_len: usize,
    plaintext_sha256: String,
    first_rows: String,
}

#[derive(Deserialize)]
struct SealMeta {
    platform: u8,
    build: u32,
    os: u16,
    level: u8,
    dropped: u32,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("vectors/diag-v1.json")).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_constants_are_the_vectors() {
    let v = vectors();
    assert_eq!(v.report_len, REPORT_LEN);
    assert_eq!(v.ciphertext_len, CIPHERTEXT_LEN);
}

#[test]
fn every_vector_line_is_written_and_read_back() {
    for v in vectors().lines {
        let code = Code::from_name(&v.code).unwrap();
        let fields: Vec<(Key, u16)> = v
            .fields
            .iter()
            .map(|(k, x)| (Key::from_name(k).unwrap(), *x))
            .collect();
        let frames: Vec<&str> = v.frames.iter().map(String::as_str).collect();
        let built =
            line::event(code, &fields, &frames, v.n, v.t_in, v.since_prev_ms, v.run).unwrap();
        assert_eq!(built, v.line);
        assert_eq!(line::parse(&v.line).unwrap().render().unwrap(), v.line);
    }
}

#[test]
fn every_refused_vector_is_refused() {
    for v in vectors().refused {
        assert!(line::parse(&v.line).is_err(), "{}", v.why);
    }
    assert_eq!(line::parse("free text"), Err(LineError::Syntax));
}

#[test]
fn the_pow_vectors() {
    for v in vectors().pow {
        let nonce: [u8; 16] = (0..16)
            .map(|i| u8::from_str_radix(&v.nonce_hex[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(
            pow::solve(&nonce, &v.did, v.bits, 1 << 24),
            Some(v.n_min),
            "{} bits",
            v.bits
        );
        assert!(pow::meets(&nonce, &v.did, v.bits, v.n_min));
        let mut h = Sha256::new();
        h.update(b"nyx-pow-1");
        h.update(nonce);
        h.update(v.did.as_bytes());
        h.update(v.n_min.to_le_bytes());
        assert_eq!(hex(&h.finalize()), v.digest_hex);
    }
}

#[test]
fn the_report_plaintext_vector() {
    let v = vectors().seal;
    let meta = Meta {
        platform: v.meta.platform,
        build: v.meta.build,
        os: v.meta.os,
        level: v.meta.level,
        dropped: v.meta.dropped,
    };
    let (plain, events, dropped) = seal::plaintext(&meta, &v.id, &v.input).unwrap();
    assert_eq!(
        (events, dropped, plain.len()),
        (v.events, v.dropped, v.plaintext_len)
    );
    // The header carries this build's navia version; the vector was made at the one below.
    let text = String::from_utf8(plain).unwrap().replace(
        &format!("\"navia\":\"{}\"", navia_diag::NAVIA_VERSION),
        "\"navia\":\"6.4.0\"",
    );
    assert!(text.starts_with(&v.first_rows));
    assert_eq!(hex(&Sha256::digest(text.as_bytes())), v.plaintext_sha256);
}
