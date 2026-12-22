//! The browser-side export of a thread (`.zip.age`): an age v1 file made in the page from content
//! only the page can read.
//!
//! The page decrypts the thread, builds the zip in JS (a stored archive, no compression needed),
//! and streams it through [`AgeStream`], so the plaintext never reaches the server and the file is
//! the same one `age -d` opens:
//!
//! - **Passphrase**, as the gateway did: one scrypt stanza, work factor `N = 2^log_n` with
//!   `log_n` from [`MIN_SCRYPT_LOG_N`] (15, 32 MiB) up to the gateway's own top, 22, but only to 20
//!   on a 32-bit target: scrypt needs `128 * 8 * N` bytes, and 2^21 and 2^22 (2 and 4 GiB) cannot
//!   be allocated in a wasm32 instance (age panics on the failed allocation, and a panic there is
//!   a trap). The web app passes [`DEFAULT_SCRYPT_LOG_N`] (18, about a second on a laptop and
//!   256 MiB of memory). The passphrase is [`MIN_PASSPHRASE_BYTES`] (12) to
//!   [`MAX_PASSPHRASE_BYTES`] bytes: the file is only as strong as it, and the work factor cannot
//!   make up for a short one. There is no way to go below either floor, tests included.
//! - **Recipient**: an age X25519 public key (`age1...`), for an operator or auditor who holds the
//!   matching identity.
//!
//! `age` is built with no default features (`armor`, `async`, `cli-common`, `plugin`, `ssh` and
//! `web-sys` are off): the crate compiles for `wasm32-unknown-unknown` that way, and its scrypt
//! work-factor probe, which would read `performance.now()` through `web-sys`, falls back to a fixed
//! guess; the work factor is pinned here anyway.

use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;

use age::secrecy::SecretString;
use age::stream::StreamWriter;

use crate::error::{Error, Result};

/// The lowest work factor a passphrase export takes: `N = 2^15`, which is 32 MiB of scrypt memory.
/// The gateway's range started at 10 (1 MiB), which a GPU rig takes apart.
pub const MIN_SCRYPT_LOG_N: u32 = 15;

/// The work factors a passphrase export may take: [`MIN_SCRYPT_LOG_N`] to 22, cut to 20 on a
/// 32-bit target, where 21 and 22 cannot be allocated.
#[cfg(target_pointer_width = "32")]
pub const SCRYPT_LOG_N_RANGE: std::ops::RangeInclusive<u32> = MIN_SCRYPT_LOG_N..=20;

/// The work factors a passphrase export may take: [`MIN_SCRYPT_LOG_N`] to 22.
#[cfg(not(target_pointer_width = "32"))]
pub const SCRYPT_LOG_N_RANGE: std::ops::RangeInclusive<u32> = MIN_SCRYPT_LOG_N..=22;

/// The work factor the web app uses.
pub const DEFAULT_SCRYPT_LOG_N: u32 = 18;

/// A work factor from a JS number, as a whole number before any narrowing: `277` must not reach
/// age as `21` (`as u8`), nor `2^32 + 18` as `18` (`as u32`).
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a value that is not a whole number from 0 to 255.
pub fn log_n_from(value: f64) -> Result<u32> {
    if value.is_finite() && value.fract() == 0.0 && (0.0..=255.0).contains(&value) {
        // The value is a whole number in 0..=255, so the cast is exact.
        Ok(value as u32)
    } else {
        Err(Error::invalid(
            "the scrypt work factor must be a whole number",
        ))
    }
}

/// The fewest bytes a passphrase may have: the web app asks for 12 characters, and a character is
/// at least one byte.
pub const MIN_PASSPHRASE_BYTES: usize = 12;

/// The most bytes a passphrase may have.
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Where the age writer puts its output until [`AgeStream`] hands it on.
#[derive(Clone, Default)]
struct Sink(Rc<RefCell<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One age v1 file being written: the header first, then the payload in 64 KiB chunks, each
/// sealed as it fills.
///
/// Not `Send`: it is for one thread, which is all a wasm module has.
pub struct AgeStream {
    writer: Option<StreamWriter<Sink>>,
    sink: Sink,
}

impl AgeStream {
    fn start(encryptor: age::Encryptor) -> Result<Self> {
        let sink = Sink::default();
        let writer = encryptor
            .wrap_output(sink.clone())
            .map_err(|_| Error::invalid("age could not start the file"))?;
        Ok(Self {
            writer: Some(writer),
            sink,
        })
    }

    /// A file for the holder of the age X25519 identity matching `recipient` (`age1...`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for a recipient that does not parse.
    pub fn to_recipient(recipient: &str) -> Result<Self> {
        let recipient: age::x25519::Recipient = recipient
            .trim()
            .parse()
            .map_err(|_| Error::invalid("not an age X25519 recipient"))?;
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|_| Error::invalid("age refused the recipient"))?;
        Self::start(encryptor)
    }

    /// A file anyone with `passphrase` opens, with one scrypt stanza at `N = 2^log_n`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] for a passphrase under [`MIN_PASSPHRASE_BYTES`] or over
    /// [`MAX_PASSPHRASE_BYTES`], or a `log_n` outside [`SCRYPT_LOG_N_RANGE`] (checked here, before
    /// any narrowing, so age's panics on 0 or 64 and over, and on an allocation that does not fit
    /// in wasm32, are unreachable).
    pub fn to_passphrase(passphrase: &str, log_n: u32) -> Result<Self> {
        if !(MIN_PASSPHRASE_BYTES..=MAX_PASSPHRASE_BYTES).contains(&passphrase.len()) {
            return Err(Error::invalid(format!(
                "the passphrase must be {MIN_PASSPHRASE_BYTES} to {MAX_PASSPHRASE_BYTES} bytes"
            )));
        }
        if !SCRYPT_LOG_N_RANGE.contains(&log_n) {
            return Err(Error::invalid(format!(
                "the scrypt work factor must be from {} to {}",
                SCRYPT_LOG_N_RANGE.start(),
                SCRYPT_LOG_N_RANGE.end()
            )));
        }
        let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
        // In 15..=22 (checked above), so it fits a u8.
        recipient.set_work_factor(log_n as u8);
        Self::start(
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|_| Error::invalid("age refused the passphrase"))?,
        )
    }

    /// The file bytes written so far and not yet taken.
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.sink.0.borrow_mut())
    }

    /// Takes the next payload bytes and returns the file bytes they completed: the header with the
    /// first call, then whole sealed chunks.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] once the file is finished.
    pub fn push(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| Error::invalid("the file is finished"))?;
        writer
            .write_all(payload)
            .map_err(|_| Error::invalid("age could not take the payload"))?;
        Ok(self.take())
    }

    /// Seals the last chunk and returns the rest of the file. Without it the file is truncated
    /// and does not open.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] once the file is finished.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let writer = self
            .writer
            .take()
            .ok_or_else(|| Error::invalid("the file is finished"))?;
        writer
            .finish()
            .map_err(|_| Error::invalid("age could not finish the file"))?;
        Ok(self.take())
    }
}
