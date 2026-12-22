//! The seal: header and lines, padded to one size, in an age file to the support keys.
//!
//! A report is the header line, the lines the grammar accepts, and spaces up to exactly
//! [`REPORT_LEN`] bytes, so what leaves the phone says nothing about how much the log held. That
//! plaintext is encrypted to the two recipients in [`RECIPIENTS`] (active and standby) as an age v1
//! file, so `age -d -i support.key` opens it, and its length is the constant [`CIPHERTEXT_LEN`].
//!
//! # Why the age file is written here
//!
//! The `age` crate adds a random "grease" stanza of 0 to 99 body bytes to every file it writes, so
//! its output has a different length each time. The length must not vary, so this module writes
//! the same format itself, from the same primitives (X25519, HKDF-SHA-256, HMAC-SHA-256,
//! ChaCha20-Poly1305) following the age specification, and the tests open every file with the `age`
//! crate, the reference implementation.

use std::fmt;

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::line::{self, VERSION};

/// The size of every plaintext report, in bytes: 128 KiB.
pub const REPORT_LEN: usize = 131_072;
/// The size of every sealed report, in bytes. The two stanzas, the MAC line, the stream nonce and
/// two sealed 64 KiB chunks have no part that varies.
pub const CIPHERTEXT_LEN: usize = 131_386;

/// The support recipients: the key in use, then the standby. The private halves are in the
/// operator's `secrets/diag-support.agekey.sops`; a report opens with either.
pub const RECIPIENTS: [&str; 2] = [
    "age1exm793yr85whtjhk2trneqzcg7vu2xmpw3hwewech5673m0wv4psgfrjnq",
    "age1rfdyqjvlpka3cjrrwlmndfemul8289gtfy9k2qklc9upwcugdfxsze7eps",
];

const CHUNK: usize = 64 * 1024;
const ID_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The length of a report id: 10 Crockford base32 characters, 50 bits.
pub const ID_LEN: usize = 10;

/// What went wrong. The text is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// A header value is out of its range (platform 0 to 4, level 0 to 2).
    Header,
    /// A recipient is not an age X25519 recipient, or is a low-order point.
    Recipient,
    /// The system has no randomness.
    Random,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::Header => "bad report header",
            SealError::Recipient => "bad age recipient",
            SealError::Random => "no randomness",
        })
    }
}

impl std::error::Error for SealError {}

/// The header values the platform knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// 0 to 4: the platform's ordinal in the app's table.
    pub platform: u8,
    /// The app's build number.
    pub build: u32,
    /// The OS major version only.
    pub os: u16,
    /// The privacy level, 0 to 2.
    pub level: u8,
    /// Events the store dropped before the seal (a ring that overflowed).
    pub dropped: u32,
}

/// A sealed report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The report id, 10 Crockford base32 characters. It is the only handle on the report.
    pub id: String,
    /// The age file, exactly [`CIPHERTEXT_LEN`] bytes.
    pub ciphertext: Vec<u8>,
    /// Lines in the report.
    pub events: u32,
    /// Events dropped, by the store and by the seal.
    pub dropped: u32,
}

/// `XXXXX-XXXXX`, the form the screen shows. The id in the header and in the URL has no dash.
#[must_use]
pub fn display_id(id: &str) -> String {
    match id.split_at_checked(5) {
        Some((a, b)) => format!("{a}-{b}"),
        None => id.to_owned(),
    }
}

/// Whether `id` is 10 characters of the id alphabet.
#[must_use]
pub fn id_ok(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| ID_ALPHABET.contains(&b))
}

/// A fresh random report id.
///
/// # Errors
/// [`SealError::Random`] without system randomness.
pub fn new_id() -> Result<String, SealError> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).map_err(|_| SealError::Random)?;
    let bits = u64::from_le_bytes(bytes) & ((1 << 50) - 1);
    Ok((0..ID_LEN)
        .rev()
        .map(|i| char::from(ID_ALPHABET[((bits >> (5 * i)) & 31) as usize]))
        .collect())
}

fn header_line(meta: &Meta, id: &str, events: u32, dropped: u32) -> String {
    format!(
        "{{\"v\":{VERSION},\"id\":\"{id}\",\"platform\":{},\"build\":{},\"navia\":\"{}\",\"os\":{},\"level\":{},\"events\":{events},\"dropped\":{dropped}}}",
        meta.platform,
        meta.build,
        env!("CARGO_PKG_VERSION"),
        meta.os,
        meta.level
    )
}

/// The report plaintext: the header, the lines that fit the grammar renumbered from 0 (`n`, and
/// `r` by first appearance), the newest that fit, and spaces to [`REPORT_LEN`]. Returns it with
/// the number of lines it holds and the number dropped.
///
/// The lines come oldest first. One that fails [`line::parse`] is dropped and counted; when the
/// rest are more than fit, the oldest go.
///
/// # Errors
/// [`SealError::Header`] for a platform above 4 or a level above 2, [`SealError::Header`] for an
/// id that is not [`id_ok`].
pub fn plaintext(
    meta: &Meta,
    id: &str,
    lines: &[impl AsRef<str>],
) -> Result<(Vec<u8>, u32, u32), SealError> {
    if meta.platform > 4 || meta.level > 2 || !id_ok(id) {
        return Err(SealError::Header);
    }
    let mut dropped = u64::from(meta.dropped);
    let mut events: Vec<line::Event> = Vec::with_capacity(lines.len());
    for l in lines {
        match line::parse(l.as_ref()) {
            Ok(e) => events.push(e),
            Err(_) => dropped += 1,
        }
    }
    // The newest lines that fit, with the header at the widest numbers it can hold so the count in
    // it cannot push a line out. A line is renumbered before it is measured, because stored
    // numbers need not rise (a restarted `n`), so the first guess is checked and the oldest line
    // goes while the renumbered rest is still too big.
    let budget = REPORT_LEN - header_line(meta, id, u32::MAX, u32::MAX).len() - 1;
    let mut keep = events.len();
    let mut used = 0usize;
    while keep > 0 {
        let Ok(text) = events[keep - 1].render() else {
            break;
        };
        if used + text.len() + 1 > budget {
            break;
        }
        used += text.len() + 1;
        keep -= 1;
    }
    let renumbered = |from: usize| -> Vec<String> {
        let mut runs: Vec<u32> = Vec::new();
        let mut out = Vec::with_capacity(events.len() - from);
        for (n, e) in events[from..].iter().enumerate() {
            let mut e = e.clone();
            let run = runs.iter().position(|r| *r == e.r).unwrap_or_else(|| {
                runs.push(e.r);
                runs.len() - 1
            });
            e.n = u32::try_from(n).unwrap_or(u32::MAX);
            e.r = u32::try_from(run).unwrap_or(u32::MAX);
            if let Ok(text) = e.render() {
                out.push(text);
            }
        }
        out
    };
    let mut kept = renumbered(keep);
    while kept.iter().map(|l| l.len() + 1).sum::<usize>() > budget {
        keep += 1;
        kept = renumbered(keep);
    }
    dropped += keep as u64 + (events.len() - keep - kept.len()) as u64;
    let kept = &kept[..];
    let events_count = u32::try_from(kept.len()).unwrap_or(u32::MAX);
    let dropped = u32::try_from(dropped).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(REPORT_LEN);
    out.extend_from_slice(header_line(meta, id, events_count, dropped).as_bytes());
    out.push(b'\n');
    for l in kept {
        out.extend_from_slice(l.as_bytes());
        out.push(b'\n');
    }
    out.resize(REPORT_LEN, b' ');
    Ok((out, events_count, dropped))
}

/// An age X25519 recipient, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recipient([u8; 32]);

impl Recipient {
    /// Reads an `age1...` string.
    ///
    /// # Errors
    /// [`SealError::Recipient`] for anything else.
    pub fn parse(text: &str) -> Result<Self, SealError> {
        let bytes = bech32_decode(text, "age").ok_or(SealError::Recipient)?;
        Ok(Self(bytes.try_into().map_err(|_| SealError::Recipient)?))
    }
}

const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Plain bech32 (not bech32m), lower case only, as age writes its keys.
fn bech32_decode(text: &str, hrp: &str) -> Option<Vec<u8>> {
    let (head, data) = text.rsplit_once('1')?;
    if head != hrp || data.len() < 6 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let values: Vec<u8> = data
        .bytes()
        .map(|b| BECH32.iter().position(|c| *c == b).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let expanded = hrp
        .bytes()
        .map(|b| b >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|b| b & 31))
        .chain(values.iter().copied());
    if polymod(expanded) != 1 {
        return None;
    }
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for v in &values[..values.len() - 6] {
        acc = (acc << 5) | u32::from(*v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Padding must be zero and shorter than a byte.
    if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below the HKDF-SHA-256 limit, so expand cannot fail.
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut *out)
        .expect("32 bytes");
    out
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, SealError> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::getrandom(&mut *out).map_err(|_| SealError::Random)?;
    Ok(out)
}

fn stanza(file_key: &[u8; 16], recipient: &Recipient) -> Result<String, SealError> {
    let ephemeral = StaticSecret::from(*random::<32>()?);
    let ephemeral_public = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&PublicKey::from(recipient.0));
    if !shared.was_contributory() {
        return Err(SealError::Recipient);
    }
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral_public.as_bytes());
    salt[32..].copy_from_slice(&recipient.0);
    let wrap_key = hkdf32(&salt, shared.as_bytes(), b"age-encryption.org/v1/X25519");
    let wrapped = ChaCha20Poly1305::new(Key::from_slice(&*wrap_key))
        .encrypt(Nonce::from_slice(&[0u8; 12]), &file_key[..])
        .map_err(|_| SealError::Random)?;
    Ok(format!(
        "-> X25519 {}\n{}\n",
        STANDARD_NO_PAD.encode(ephemeral_public.as_bytes()),
        STANDARD_NO_PAD.encode(wrapped)
    ))
}

/// Writes `plaintext` as an age v1 file for these recipients. No armor, no grease stanza: for a
/// plaintext of [`REPORT_LEN`] bytes and two recipients the length is [`CIPHERTEXT_LEN`].
///
/// # Errors
/// [`SealError::Recipient`] for no recipient or a bad one, [`SealError::Random`] without randomness.
pub fn encrypt(recipients: &[Recipient], plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
    if recipients.is_empty() {
        return Err(SealError::Recipient);
    }
    let file_key = random::<16>()?;
    let mut header = String::from("age-encryption.org/v1\n");
    for r in recipients {
        header.push_str(&stanza(&file_key, r)?);
    }
    header.push_str("---");
    let mac_key = hkdf32(&[], &*file_key, b"header");
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&*mac_key).map_err(|_| SealError::Random)?;
    mac.update(header.as_bytes());
    header.push(' ');
    header.push_str(&STANDARD_NO_PAD.encode(mac.finalize().into_bytes()));
    header.push('\n');

    let nonce = random::<16>()?;
    let payload_key = hkdf32(&*nonce, &*file_key, b"payload");
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*payload_key));
    let mut out = header.into_bytes();
    out.extend_from_slice(&*nonce);
    let chunks = plaintext.chunks(CHUNK).collect::<Vec<_>>();
    let chunks = if chunks.is_empty() {
        vec![&[][..]]
    } else {
        chunks
    };
    for (i, chunk) in chunks.iter().enumerate() {
        let mut chunk_nonce = [0u8; 12];
        chunk_nonce[3..11].copy_from_slice(&(i as u64).to_be_bytes());
        chunk_nonce[11] = u8::from(i + 1 == chunks.len());
        out.extend(
            cipher
                .encrypt(Nonce::from_slice(&chunk_nonce), *chunk)
                .map_err(|_| SealError::Random)?,
        );
    }
    Ok(out)
}

/// Seals a report to `recipients`. [`seal`] is this with the support keys.
///
/// # Errors
/// See [`plaintext`] and [`encrypt`].
pub fn seal_to(
    recipients: &[Recipient],
    meta: &Meta,
    lines: &[impl AsRef<str>],
) -> Result<Sealed, SealError> {
    let id = new_id()?;
    let (plain, events, dropped) = plaintext(meta, &id, lines)?;
    let plain = Zeroizing::new(plain);
    let ciphertext = encrypt(recipients, &plain)?;
    Ok(Sealed {
        id,
        ciphertext,
        events,
        dropped,
    })
}

/// Seals a report to the support keys, [`RECIPIENTS`].
///
/// # Errors
/// [`SealError::Header`] for a platform above 4 or a level above 2, [`SealError::Random`] without
/// randomness.
pub fn seal(meta: &Meta, lines: &[impl AsRef<str>]) -> Result<Sealed, SealError> {
    let recipients: Vec<Recipient> = RECIPIENTS
        .iter()
        .map(|r| Recipient::parse(r))
        .collect::<Result<_, _>>()?;
    seal_to(&recipients, meta, lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codes::{Code, Key as K};
    use std::io::Read;
    use std::str::FromStr;

    const META: Meta = Meta {
        platform: 1,
        build: 412,
        os: 15,
        level: 1,
        dropped: 0,
    };

    /// Opens a file with the age crate and one of the two test identities.
    fn open(file: &[u8], identity: &age::x25519::Identity) -> Vec<u8> {
        let decryptor = age::Decryptor::new_buffered(file).unwrap();
        let mut reader = decryptor
            .decrypt(std::iter::once(identity as &dyn age::Identity))
            .unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    fn pair() -> (age::x25519::Identity, Recipient) {
        let identity = age::x25519::Identity::generate();
        let recipient = Recipient::parse(&identity.to_public().to_string()).unwrap();
        (identity, recipient)
    }

    fn good(n: u32, r: u32) -> String {
        line::event(
            Code::WsClose,
            &[(K::Close, 1006), (K::By, 1)],
            &[],
            n,
            1_765_540_800,
            50,
            r,
        )
        .unwrap()
    }

    #[test]
    fn the_support_recipients_parse_and_differ() {
        let a = Recipient::parse(RECIPIENTS[0]).unwrap();
        let b = Recipient::parse(RECIPIENTS[1]).unwrap();
        assert_ne!(a, b);
        // The age crate agrees that they are recipients.
        for r in RECIPIENTS {
            age::x25519::Recipient::from_str(r).unwrap();
        }
        assert!(
            Recipient::parse("age1exm793yr85whtjhk2trneqzcg7vu2xmpw3hwewech5673m0wv4psgfrjnr")
                .is_err()
        );
        assert!(Recipient::parse("age1qqqqqqqq").is_err());
    }

    #[test]
    fn the_ciphertext_has_one_length_and_either_key_opens_it() {
        let (id_a, a) = pair();
        let (id_b, b) = pair();
        let mut lengths = std::collections::HashSet::new();
        for count in [0usize, 1, 40, 900] {
            let lines: Vec<String> = (0..count).map(|i| good(i as u32, 3)).collect();
            let sealed = seal_to(&[a, b], &META, &lines).unwrap();
            lengths.insert(sealed.ciphertext.len());
            let plain_a = open(&sealed.ciphertext, &id_a);
            assert_eq!(plain_a, open(&sealed.ciphertext, &id_b));
            assert_eq!(plain_a.len(), REPORT_LEN);
            assert_eq!(sealed.events as usize, count);
        }
        // Many runs of the same input: the age crate would give a different length each time.
        for _ in 0..200 {
            lengths.insert(
                seal_to(&[a, b], &META, &[good(0, 0)])
                    .unwrap()
                    .ciphertext
                    .len(),
            );
        }
        assert_eq!(lengths, std::collections::HashSet::from([CIPHERTEXT_LEN]));
    }

    #[test]
    fn the_report_text_is_header_lines_and_spaces() {
        let lines = [good(9, 41), good(10, 41), good(11, 99)];
        let (plain, events, dropped) = plaintext(&META, "ABCDE12345", &lines).unwrap();
        let text = String::from_utf8(plain).unwrap();
        let mut rows = text.split('\n');
        assert_eq!(
            rows.next().unwrap(),
            format!(
                r#"{{"v":1,"id":"ABCDE12345","platform":1,"build":412,"navia":"{}","os":15,"level":1,"events":3,"dropped":0}}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
        // Renumbered from 0, the runs by first appearance.
        let parsed: Vec<_> = rows
            .by_ref()
            .take(3)
            .map(|l| line::parse(l).unwrap())
            .collect();
        assert_eq!(
            parsed.iter().map(|e| (e.n, e.r)).collect::<Vec<_>>(),
            [(0, 0), (1, 0), (2, 1)]
        );
        assert!(rows.all(|r| r.bytes().all(|b| b == b' ')));
        assert_eq!((events, dropped), (3, 0));
    }

    #[test]
    fn an_unknown_code_and_a_stray_line_are_dropped_and_counted() {
        let lines = [
            good(0, 0),
            good(1, 0).replace("ws.close", "ws.closed"),
            "an exception message with a name in it".to_owned(),
            good(2, 0),
        ];
        let (plain, events, dropped) =
            plaintext(&Meta { dropped: 5, ..META }, "ABCDE12345", &lines).unwrap();
        assert_eq!((events, dropped), (2, 7));
        let text = String::from_utf8(plain).unwrap();
        assert!(!text.contains("ws.closed") && !text.contains("exception"));
        assert!(
            text.starts_with(r#"{"v":1,"id":"ABCDE12345""#)
                && text.contains(r#""events":2,"dropped":7}"#)
        );
    }

    #[test]
    fn too_many_lines_drop_the_oldest() {
        let lines: Vec<String> = (0..2000).map(|i| good(i, 0)).collect();
        let (plain, events, dropped) = plaintext(&META, "ABCDE12345", &lines).unwrap();
        assert_eq!(plain.len(), REPORT_LEN);
        assert!(events > 1000 && events < 2000);
        assert_eq!(events + dropped, 2000);
        let text = String::from_utf8(plain).unwrap();
        let first = line::parse(text.split('\n').nth(1).unwrap()).unwrap();
        assert_eq!(first.n, 0);
        let last = text.trim_end().rsplit('\n').next().unwrap();
        assert_eq!(line::parse(last).unwrap().n, events - 1);
    }

    #[test]
    fn lines_that_do_not_count_up_still_fit_whole() {
        let lines: Vec<String> = (0..2100)
            .map(|_| line::event(Code::WsOpen, &[], &[], 0, 1_765_540_800, 5, 0).unwrap())
            .collect();
        let (plain, events, dropped) = plaintext(&META, "ABCDE12345", &lines).unwrap();
        let text = String::from_utf8(plain).unwrap();
        let rows: Vec<&str> = text
            .split('\n')
            .skip(1)
            .filter(|r| !r.trim().is_empty())
            .collect();
        assert_eq!(rows.len() as u32, events);
        assert_eq!(events + dropped, 2100);
        assert!(rows.iter().all(|r| line::parse(r).is_ok()));
        assert!(text.contains(&format!("\"events\":{events},\"dropped\":{dropped}")));
    }

    #[test]
    fn a_bad_header_value_is_refused() {
        let no: [String; 0] = [];
        assert_eq!(
            plaintext(
                &Meta {
                    platform: 5,
                    ..META
                },
                "ABCDE12345",
                &no
            ),
            Err(SealError::Header)
        );
        assert_eq!(
            plaintext(&Meta { level: 3, ..META }, "ABCDE12345", &no),
            Err(SealError::Header)
        );
        assert_eq!(plaintext(&META, "abcde12345", &no), Err(SealError::Header));
        assert_eq!(plaintext(&META, "ABCDE1234", &no), Err(SealError::Header));
    }

    #[test]
    fn ids_are_ten_crockford_characters() {
        for _ in 0..50 {
            let id = new_id().unwrap();
            assert!(id_ok(&id), "{id}");
        }
        assert_ne!(new_id().unwrap(), new_id().unwrap());
        assert_eq!(display_id("ABCDE12345"), "ABCDE-12345");
    }
}
