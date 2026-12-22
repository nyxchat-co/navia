//! The browser-side age export: files `age` itself opens.
//!
//! Natively and in headless Chrome. The decrypting side is the `age` crate, the reference
//! implementation the gateway's export was tested with; a header check pins what the passphrase
//! file carries (one scrypt stanza at the requested work factor).

#[macro_use]
mod common;

use std::io::Read;

use age::secrecy::SecretString;
use navia_wasm::error::Error;
use navia_wasm::export::{
    log_n_from, AgeStream, DEFAULT_SCRYPT_LOG_N, MIN_PASSPHRASE_BYTES, MIN_SCRYPT_LOG_N,
    SCRYPT_LOG_N_RANGE,
};

/// A cheap deterministic payload.
fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 131 + 17) % 251) as u8).collect()
}

/// Streams `data` through `stream` in pieces of `piece` bytes, then finishes it.
fn write(mut stream: AgeStream, data: &[u8], piece: usize) -> Vec<u8> {
    let mut file = Vec::new();
    for part in data.chunks(piece) {
        file.extend(stream.push(part).expect("takes a piece"));
    }
    file.extend(stream.finish().expect("finishes"));
    file
}

fn passphrase(text: &str) -> SecretString {
    SecretString::from(text.to_owned())
}

both_targets! {
    async fn a_file_for_a_recipient_opens_with_its_identity() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        for (size, piece) in [(0usize, 1usize), (1, 1), (65_535, 1_000), (65_536, 65_536), (65_537, 65_537), (200_000, 7_001)] {
            let data = payload(size);
            let file = write(AgeStream::to_recipient(&recipient).expect("recipient"), &data, piece);
            assert!(file.starts_with(b"age-encryption.org/v1\n"), "size {size}");
            assert!(age::decrypt(&identity, &file).expect("opens") == data, "size {size}");
        }
    }

    async fn the_header_comes_with_the_first_push_and_chunks_as_they_fill() {
        let identity = age::x25519::Identity::generate();
        let mut stream = AgeStream::to_recipient(&identity.to_public().to_string()).expect("recipient");
        let first = stream.push(b"x").expect("takes");
        assert!(first.starts_with(b"age-encryption.org/v1\n"), "the header goes out at once");
        // 64 KiB of payload fills a chunk, which is sealed and handed on without waiting for finish.
        let second = stream.push(&payload(70_000)).expect("takes");
        assert!(second.len() >= 65_536, "{}", second.len());
        stream.finish().expect("finishes");
    }

    async fn a_passphrase_file_carries_one_scrypt_stanza_and_opens_with_the_passphrase() {
        let data = payload(100_000);
        let file = write(AgeStream::to_passphrase("correct horse battery", MIN_SCRYPT_LOG_N).expect("stream"), &data, 33_333);

        let header_end = file.windows(4).position(|w| w == b"\n---").expect("header") + 1;
        let header = std::str::from_utf8(&file[..header_end]).expect("a text header");
        let stanzas: Vec<&str> = header.lines().filter(|line| line.starts_with("-> ")).collect();
        assert_eq!(stanzas.len(), 1);
        assert!(stanzas[0].starts_with("-> scrypt "));
        assert!(stanzas[0].ends_with(" 15"), "the work factor the caller asked for: {}", stanzas[0]);

        let identity = age::scrypt::Identity::new(passphrase("correct horse battery"));
        assert!(age::decrypt(&identity, &file).expect("opens") == data);
        let wrong = age::scrypt::Identity::new(passphrase("wrong horse battery"));
        assert!(age::decrypt(&wrong, &file).is_err());
    }

    async fn a_file_is_not_opened_by_another_identity_cut_short_or_changed() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        let data = payload(150_000);
        let file = write(AgeStream::to_recipient(&recipient).expect("recipient"), &data, 50_000);

        assert!(age::decrypt(&age::x25519::Identity::generate(), &file).is_err());
        // Cut short, at the end and mid-stream.
        for length in [file.len() - 1, file.len() - 16, file.len() / 2, 100] {
            assert!(age::decrypt(&identity, &file[..length]).is_err(), "cut to {length}");
        }
        // A byte changed in the payload, and in the header's MAC.
        for offset in [file.len() - 5, file.len() / 2, 150] {
            let mut changed = file.clone();
            changed[offset] ^= 1;
            assert!(age::decrypt(&identity, &changed).is_err(), "byte {offset}");
        }
        // A stream that was never finished is truncated, and the decryptor says so.
        let mut unfinished = AgeStream::to_recipient(&recipient).expect("recipient");
        let mut partial = unfinished.push(&data[..70_000]).expect("takes");
        partial.extend(unfinished.push(&data[70_000..]).expect("takes"));
        let decryptor = age::Decryptor::new(&partial[..]).expect("a header");
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .expect("the key opens");
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err(), "no final chunk");
    }

    async fn what_age_cannot_take_is_an_error_not_a_panic() {
        for bad in ["", "age1", "not a recipient", "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", "AGE-SECRET-KEY-1QQQ"] {
            assert!(matches!(AgeStream::to_recipient(bad), Err(Error::InvalidArgument(_))), "{bad:?}");
        }
        assert!(matches!(AgeStream::to_passphrase(&"x".repeat(1025), 18), Err(Error::InvalidArgument(_))));
        for log_n in [0u32, 1, 9, 10, 14, 23, 63, 64, 255, 277, 278, u32::MAX] {
            assert!(matches!(AgeStream::to_passphrase("a passphrase of 12+", log_n), Err(Error::InvalidArgument(_))), "{log_n}");
        }
        // On a 32-bit target (the browser) 21 and 22 would need 2 and 4 GiB, where age panics:
        // they are refused up front. Natively they are in the gateway's range and not tried here.
        #[cfg(target_pointer_width = "32")]
        for log_n in [21u32, 22] {
            assert!(matches!(AgeStream::to_passphrase("pass", log_n), Err(Error::InvalidArgument(_))), "{log_n}");
        }
        assert!(SCRYPT_LOG_N_RANGE.contains(&20) && SCRYPT_LOG_N_RANGE.contains(&15));
        assert!(!SCRYPT_LOG_N_RANGE.contains(&14));
        assert!(SCRYPT_LOG_N_RANGE.contains(&DEFAULT_SCRYPT_LOG_N));

        let mut stream = AgeStream::to_passphrase("a passphrase of 12+", MIN_SCRYPT_LOG_N).expect("stream");
        stream.finish().expect("an empty file is a file");
        assert!(matches!(stream.push(b"more"), Err(Error::InvalidArgument(_))));
        assert!(matches!(stream.finish(), Err(Error::InvalidArgument(_))));
    }

    async fn a_work_factor_from_js_is_a_whole_number_before_it_is_anything_else() {
        assert_eq!(log_n_from(18.0).expect("whole"), 18);
        for value in [277.0, 278.0, 4_294_967_314.0, -1.0, 256.0, 18.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(log_n_from(value), Err(Error::InvalidArgument(_))), "{value}");
        }
        // 277 is 21 once truncated to a byte: it must be an error, not that.
        assert!(matches!(AgeStream::to_passphrase("a passphrase of 12+", log_n_from(255.0).expect("in a byte")), Err(Error::InvalidArgument(_))));
    }

    async fn an_export_below_the_floor_is_refused_and_the_floor_itself_is_taken() {
        // The floors: a passphrase of 12 bytes and a work factor of 15, and nothing under either.
        assert_eq!(MIN_PASSPHRASE_BYTES, 12);
        assert_eq!(MIN_SCRYPT_LOG_N, 15);
        for weak in ["", "x", "pass", "elevenbytes"] {
            assert!(weak.len() < MIN_PASSPHRASE_BYTES, "{weak:?}");
            assert!(matches!(AgeStream::to_passphrase(weak, 18), Err(Error::InvalidArgument(_))), "{weak:?}");
        }
        for log_n in [10u32, 11, 14] {
            assert!(matches!(AgeStream::to_passphrase("twelve bytes", log_n), Err(Error::InvalidArgument(_))), "{log_n}");
        }
        // A multi-byte passphrase counts bytes, not characters: four 3-byte characters are 12.
        assert!(AgeStream::to_passphrase("\u{20ac}\u{20ac}\u{20ac}\u{20ac}", 15).is_ok());
        // Exactly at both floors is taken, and the file opens with that passphrase.
        let mut stream = AgeStream::to_passphrase("twelve bytes", 15).expect("at the floor");
        let mut file = stream.push(b"hello").expect("takes");
        file.extend(stream.finish().expect("finishes"));
        let identity = age::scrypt::Identity::new(passphrase("twelve bytes"));
        assert!(age::decrypt(&identity, &file).expect("opens") == b"hello");
    }
}
