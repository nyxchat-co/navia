//! The `nyx-blob-1` object format.
//!
//! The gateway and the Android app (`NyxBlob.kt`, `BlobCipher.kt`) implement it as well; the three
//! are held to one fixture, `tests/vectors/blob_fixture.json` (committed byte for byte in each,
//! SHA-256 `6e5be171…b69b91`). Unlike the gateway's, this implementation has no `std::io` drivers
//! (`encrypt`, `decrypt`), takes entropy from `getrandom` (the browser's CSPRNG in wasm), and calls
//! the key [`AttachmentKey`].
//!
//! ```text
//! object = header (72 bytes) ‖ c_0 ‖ c_1 ‖ … ‖ c_(n−1)
//! header = "NYXB" ‖ 0x01 ‖ 0x10 ‖ 00 00 ‖ salt (32) ‖ commitment (32)
//! c_i    = AES-256-GCM(K_enc, 00 00 00 ‖ f_i ‖ u64_be(i), aad = header, chunk_i) = ct ‖ tag (16)
//! ```
//!
//! The padded plaintext (the content, then `padded_size − size` zero bytes) is
//! cut into 64 KiB chunks, `n = max(1, ⌈padded_size / 65 536⌉)`, so an empty
//! plaintext is one empty final chunk and an exact multiple of 64 KiB has no
//! extra chunk. `f_i` is `01` for the last chunk only, which is what makes
//! truncation, extension and reordering fail authentication. The keys come
//! from `K` and the header salt:
//!
//! ```text
//! PRK        = HKDF-Extract(salt = header.salt, IKM = K)        (HMAC-SHA256)
//! K_enc      = HKDF-Expand(PRK, info = "nyx-blob-1/enc",    L = 32)
//! commitment = HKDF-Expand(PRK, info = "nyx-blob-1/commit", L = 32)
//! ```
//!
//! The salt makes `K_enc` unique per encryption even if a sender reused `K`.
//! The commitment, checked against header bytes 40–71 before any chunk is
//! opened, means one (object, `K`) pair opens to at most one plaintext, which
//! AES-GCM alone does not promise.
//!
//! # Entry points
//!
//! - [`BlobEncryptor`] and [`BlobDecryptor`] are sans-I/O: they take bytes as
//!   they arrive and hand back one sealed or opened chunk at a time, so a
//!   transfer holds one 64 KiB chunk and never a whole object.
//! - [`BlobChunkReader`] opens single chunks of a stored object for ranged
//!   reads. Chunk `i` starts at `72 + i · 65 552`, so seeking needs no index.
//!
//! AES-GCM runs on [`Aes256Gcm`] directly with the nonce layout above, not
//! through `aead::stream`, whose layout has changed between crate versions.
//!
//! ```
//! use navia_wasm::blob::format::{AttachmentKey, BlobDecryptor, BlobEncryptor, BlobLayout};
//!
//! let key = AttachmentKey::generate()?;
//! let content = b"a voice note";
//! let layout = BlobLayout::bucketed(content.len() as u64)?;
//!
//! // The sender: the header, then each chunk as it is sealed.
//! let mut encryptor = BlobEncryptor::new(&key, layout)?;
//! let mut object = encryptor.header().to_vec();
//! let mut rest: &[u8] = content;
//! while let Some(sealed) = encryptor.seal_next(&mut rest)? {
//!     object.extend_from_slice(sealed);
//! }
//! let encrypted = encryptor.finish()?;
//!
//! // The receiver: bytes as they arrive, content once its chunk opened.
//! let mut decryptor = BlobDecryptor::new(&key, layout, encrypted.digest);
//! let mut opened = Vec::new();
//! let mut rest: &[u8] = &object;
//! while let Some(chunk) = decryptor.open_next(&mut rest)? {
//!     opened.extend_from_slice(chunk);
//! }
//! decryptor.finish()?;
//! assert_eq!(opened, content);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Errors
//!
//! [`BlobError`] names the check that failed, with the stable code
//! the shared vectors use ([`BlobError::code`]). Its rendering carries the code,
//! and the chunk index where a chunk failed, and nothing else: no byte of the
//! object, the key or the descriptor.
//!
//! # Concurrency
//!
//! Every type here is `Send + Sync` and uses no interior mutability. The
//! encryptor and the decryptor are driven through `&mut self`, by one task at
//! a time; a [`BlobChunkReader`] works through `&self` and may open chunks for
//! several ranged reads at once.

use std::fmt;
use std::ops::Range;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInPlace as _, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::buckets::padded_size;
use super::digest::BlobDigest;

/// The descriptor's `alg` for this format. Header byte 4 ([`VERSION`]) agrees
/// with it.
pub const ALG: &str = "nyx-blob-1";

/// Header byte 4.
pub const VERSION: u8 = 0x01;

/// Header byte 5: the chunk size as a power of two. Readers refuse any other
/// value.
pub const CHUNK_SIZE_EXPONENT: u8 = 0x10;

/// Plaintext bytes per chunk, `2^16`.
pub const CHUNK_SIZE: usize = 65_536;

/// The AES-GCM tag that ends every chunk.
pub const TAG_SIZE: usize = 16;

/// A full chunk on the wire: 64 KiB of ciphertext and its tag.
pub const SEALED_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;

/// The header in front of the first chunk.
pub const HEADER_SIZE: usize = 72;

/// The descriptor's `key`, `K`.
pub const KEY_SIZE: usize = 32;

/// Header bytes 8–39.
pub const SALT_SIZE: usize = 32;

/// Header bytes 40–71.
pub const COMMITMENT_SIZE: usize = 32;

/// The largest `padded_size` a descriptor may carry, 100 MiB.
pub const MAX_PADDED_SIZE: u64 = 104_857_600;

/// ASCII `NYXB`.
const MAGIC: [u8; 4] = *b"NYXB";

const SALT_OFFSET: usize = 8;
const COMMITMENT_OFFSET: usize = SALT_OFFSET + SALT_SIZE;

/// HKDF info strings: ASCII, no terminator.
const INFO_ENCRYPTION: &[u8] = b"nyx-blob-1/enc";
const INFO_COMMITMENT: &[u8] = b"nyx-blob-1/commit";

const NONCE_SIZE: usize = 12;
const FLAG_OFFSET: usize = 3;
const INDEX_OFFSET: usize = 4;

/// The same sizes as `u64`, for object offsets.
const CHUNK: u64 = CHUNK_SIZE as u64;
const SEALED_CHUNK: u64 = SEALED_CHUNK_SIZE as u64;
const HEADER: u64 = HEADER_SIZE as u64;
const TAG: u64 = TAG_SIZE as u64;

/// An object that is not a valid `nyx-blob-1` object for the descriptor it
/// arrived under, or descriptor values the format cannot hold.
///
/// The variants map one to one onto the codes of the shared vectors
/// (`blob_fixture.json`, `errors`), in the order a reader applies the checks.
/// The rendering is [`code`](Self::code), with the chunk index for
/// [`ChunkAuthentication`](Self::ChunkAuthentication): nothing from the
/// object, the key or the descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlobError {
    /// Descriptor values the format cannot hold: `size > padded_size`,
    /// `padded_size` above 100 MiB, or a key or digest that is not 32 bytes.
    /// Checked before any byte is read. A chunk index the object does not
    /// have, asked of a [`BlobChunkReader`], is refused with it too.
    #[error("invalid_parameters")]
    InvalidParameters,

    /// Step 1: the object is shorter than `ct_size`.
    #[error("truncated")]
    Truncated,

    /// Step 1: the object is longer than `ct_size`.
    #[error("trailing_data")]
    TrailingData,

    /// Step 2: bytes 0–3 are not `NYXB`.
    #[error("bad_magic")]
    BadMagic,

    /// Step 2: byte 4 is not `0x01`.
    #[error("unsupported_version")]
    UnsupportedVersion,

    /// Step 2: byte 5 is not `0x10`.
    #[error("unsupported_chunk_size")]
    UnsupportedChunkSize,

    /// Step 2: bytes 6–7 are not zero.
    #[error("reserved_not_zero")]
    ReservedNotZero,

    /// Step 2: the commitment recomputed from the key and the header salt
    /// differs from header bytes 40–71.
    #[error("commitment_mismatch")]
    CommitmentMismatch,

    /// Step 3: chunk `index` does not open under its index and its expected
    /// final flag. This is what a flipped bit, a reordered or duplicated chunk
    /// and a misplaced final flag look like.
    #[error("chunk_authentication at chunk {index}")]
    ChunkAuthentication {
        /// The chunk that failed.
        index: u32,
    },

    /// Step 4: the SHA-256 of the whole object differs from the descriptor's
    /// digest.
    #[error("digest_mismatch")]
    DigestMismatch,

    /// Step 5: a byte between `size` and `padded_size` is not zero.
    #[error("non_zero_padding")]
    NonZeroPadding,
}

impl BlobError {
    /// The stable code of the shared vectors (`blob_fixture.json`, `errors`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidParameters => "invalid_parameters",
            Self::Truncated => "truncated",
            Self::TrailingData => "trailing_data",
            Self::BadMagic => "bad_magic",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedChunkSize => "unsupported_chunk_size",
            Self::ReservedNotZero => "reserved_not_zero",
            Self::CommitmentMismatch => "commitment_mismatch",
            Self::ChunkAuthentication { .. } => "chunk_authentication",
            Self::DigestMismatch => "digest_mismatch",
            Self::NonZeroPadding => "non_zero_padding",
        }
    }

    /// The chunk that failed, for [`ChunkAuthentication`](Self::ChunkAuthentication).
    #[must_use]
    pub const fn chunk_index(self) -> Option<u32> {
        match self {
            Self::ChunkAuthentication { index } => Some(index),
            _ => None,
        }
    }
}

/// Why an object could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncryptError {
    /// The content handed over is shorter or longer than the layout's `size`.
    /// The size is part of the descriptor, so the object written so far is
    /// unusable and the caller discards it.
    #[error("content length differs from the declared size")]
    ContentSizeMismatch,

    /// HKDF or AES-GCM refused a length. The format's lengths (32-byte keys
    /// and outputs, chunks of at most 64 KiB, a 72-byte AAD) are fixed and far
    /// inside both limits, so this does not happen; it is an error rather
    /// than a panic so that no input can turn it into one.
    #[error("blob could not be encrypted")]
    Cipher,

    /// The platform has no entropy source for a key or a salt.
    #[error("no entropy source")]
    Entropy,
}

/// `K`, the descriptor's 32-byte `key`: fresh and random for every blob.
///
/// Wiped when it goes out of scope. `Debug` prints a placeholder and there is
/// no `Display`, so a key never reaches a log line or an error message.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentKey([u8; KEY_SIZE]);

impl AttachmentKey {
    /// A fresh random key, from the platform's generator (the browser's CSPRNG in wasm). A key is
    /// never used for a second blob.
    ///
    /// # Errors
    ///
    /// [`EncryptError::Entropy`] when the platform has no entropy source.
    pub fn generate() -> Result<Self, EncryptError> {
        let mut key = [0u8; KEY_SIZE];
        getrandom::getrandom(&mut key).map_err(|_| EncryptError::Entropy)?;
        Ok(Self(key))
    }

    /// A key from its 32 bytes. The caller wipes its own copy.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// A key from a descriptor's bytes. The caller wipes its own copy.
    ///
    /// # Errors
    ///
    /// [`BlobError::InvalidParameters`] unless `bytes` is exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, BlobError> {
        <[u8; KEY_SIZE]>::try_from(bytes)
            .map(Self)
            .map_err(|_| BlobError::InvalidParameters)
    }

    /// The 32 bytes, for a descriptor or for sealing at rest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }
}

impl fmt::Debug for AttachmentKey {
    /// Never prints key bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttachmentKey(<redacted>)")
    }
}

/// The sizes of one object, `0 ≤ size ≤ padded_size ≤ 104 857 600`, and the
/// lengths and offsets that follow from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLayout {
    size: u64,
    padded_size: u64,
    chunk_count: u32,
}

impl BlobLayout {
    /// The layout of a descriptor's `size` and `padded_size`.
    ///
    /// # Errors
    ///
    /// [`BlobError::InvalidParameters`] unless
    /// `size ≤ padded_size ≤ 104 857 600`.
    pub fn new(size: u64, padded_size: u64) -> Result<Self, BlobError> {
        if size > padded_size || padded_size > MAX_PADDED_SIZE {
            return Err(BlobError::InvalidParameters);
        }
        // n = max(1, ⌈padded_size / 65 536⌉), at most 1 600 here.
        let chunk_count = u32::try_from(padded_size.div_ceil(CHUNK).max(1))
            .map_err(|_| BlobError::InvalidParameters)?;
        Ok(Self {
            size,
            padded_size,
            chunk_count,
        })
    }

    /// The layout senders use: `padded_size` is the size class of `size` ([`padded_size`]).
    ///
    /// # Errors
    ///
    /// [`BlobError::InvalidParameters`] when `size` is above 100 MiB.
    pub fn bucketed(size: u64) -> Result<Self, BlobError> {
        Self::new(size, padded_size(size).ok_or(BlobError::InvalidParameters)?)
    }

    /// The true content length, the descriptor's `size`.
    #[must_use]
    pub const fn size(self) -> u64 {
        self.size
    }

    /// The descriptor's `padded_size`.
    #[must_use]
    pub const fn padded_size(self) -> u64 {
        self.padded_size
    }

    /// `n = max(1, ⌈padded_size / 65 536⌉)`. At 100 MiB that is 1 600.
    #[must_use]
    pub const fn chunk_count(self) -> u32 {
        self.chunk_count
    }

    /// `ct_size = 72 + padded_size + 16 · n`: the exact length of the object,
    /// which is what the mediator is asked to grant and what a download must
    /// arrive at.
    #[must_use]
    pub fn ciphertext_size(self) -> u64 {
        HEADER + self.padded_size + TAG * u64::from(self.chunk_count)
    }

    /// Where sealed chunk `index` lies in the object: from `72 + index · 65 552`
    /// to the end of its tag. `None` for an index the object does not have.
    #[must_use]
    pub fn sealed_chunk_range(self, index: u32) -> Option<Range<u64>> {
        if index >= self.chunk_count {
            return None;
        }
        let start = HEADER + u64::from(index) * SEALED_CHUNK;
        Some(start..start + self.chunk_plaintext_len(index) + TAG)
    }

    /// The chunk holding content byte `offset`: `⌊offset / 65 536⌋`. `None`
    /// for an offset at or past `size`.
    #[must_use]
    pub fn chunk_index_of(self, offset: u64) -> Option<u32> {
        if offset >= self.size {
            return None;
        }
        u32::try_from(offset / CHUNK).ok()
    }

    fn is_final(self, index: u32) -> bool {
        index + 1 == self.chunk_count
    }

    /// The padded plaintext length of chunk `index`, at most 65 536.
    fn chunk_plaintext_len(self, index: u32) -> u64 {
        self.padded_size
            .saturating_sub(u64::from(index) * CHUNK)
            .min(CHUNK)
    }

    /// [`chunk_plaintext_len`](Self::chunk_plaintext_len) as a buffer length.
    fn chunk_len(self, index: u32) -> usize {
        // At most 65 536, so the cast is lossless.
        self.chunk_plaintext_len(index) as usize
    }

    /// How many bytes of chunk `index` are content rather than padding.
    fn content_len(self, index: u32) -> usize {
        // At most the chunk's length, so at most 65 536.
        self.size
            .saturating_sub(u64::from(index) * CHUNK)
            .min(self.chunk_plaintext_len(index)) as usize
    }
}

/// What a finished encryption gives the descriptor: `size`, `padded_size`
/// and `digest`, and the object length the upload grant is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedBlob {
    /// The sizes the object was written for.
    pub layout: BlobLayout,
    /// SHA-256 of the whole object.
    pub digest: BlobDigest,
}

impl EncryptedBlob {
    /// `ct_size`, the length of the object.
    #[must_use]
    pub fn ciphertext_size(&self) -> u64 {
        self.layout.ciphertext_size()
    }
}

/// HKDF or AES refused a length; see [`EncryptError::Cipher`].
#[derive(Debug)]
struct DerivationFailed;

/// The per-object keys derived from `K` and the header salt.
struct ObjectKeys {
    cipher: Aes256Gcm,
    commitment: [u8; COMMITMENT_SIZE],
}

fn derive(key: &AttachmentKey, salt: &[u8]) -> Result<ObjectKeys, DerivationFailed> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), key.as_bytes());
    let mut encryption_key = Zeroizing::new([0u8; KEY_SIZE]);
    hkdf.expand(INFO_ENCRYPTION, encryption_key.as_mut_slice())
        .map_err(|_| DerivationFailed)?;
    let mut commitment = [0u8; COMMITMENT_SIZE];
    hkdf.expand(INFO_COMMITMENT, &mut commitment)
        .map_err(|_| DerivationFailed)?;
    let cipher =
        Aes256Gcm::new_from_slice(encryption_key.as_slice()).map_err(|_| DerivationFailed)?;
    Ok(ObjectKeys { cipher, commitment })
}

/// `00 00 00 ‖ f ‖ u64_be(index)`, with `f = 01` only for the last chunk.
fn nonce(index: u32, is_final: bool) -> Nonce<U12> {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[FLAG_OFFSET] = u8::from(is_final);
    nonce[INDEX_OFFSET..].copy_from_slice(&u64::from(index).to_be_bytes());
    Nonce::from(nonce)
}

/// The 72-byte header for `salt` and `commitment`.
fn header(salt: &[u8; SALT_SIZE], commitment: &[u8; COMMITMENT_SIZE]) -> [u8; HEADER_SIZE] {
    let mut header = [0u8; HEADER_SIZE];
    header[..MAGIC.len()].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = CHUNK_SIZE_EXPONENT;
    // bytes 6 and 7 stay zero (reserved)
    header[SALT_OFFSET..COMMITMENT_OFFSET].copy_from_slice(salt);
    header[COMMITMENT_OFFSET..].copy_from_slice(commitment);
    header
}

/// Checks the fixed fields in order (magic, version, chunk-size exponent, reserved bytes), then
/// the commitment, before any chunk is opened.
fn open_header(header: &[u8; HEADER_SIZE], key: &AttachmentKey) -> Result<Aes256Gcm, BlobError> {
    if header[..MAGIC.len()] != MAGIC {
        return Err(BlobError::BadMagic);
    }
    if header[4] != VERSION {
        return Err(BlobError::UnsupportedVersion);
    }
    if header[5] != CHUNK_SIZE_EXPONENT {
        return Err(BlobError::UnsupportedChunkSize);
    }
    if header[6..SALT_OFFSET] != [0, 0] {
        return Err(BlobError::ReservedNotZero);
    }
    // A derivation that fails cannot produce the commitment, so the object is
    // refused as one whose commitment does not match.
    let keys = derive(key, &header[SALT_OFFSET..COMMITMENT_OFFSET])
        .map_err(|DerivationFailed| BlobError::CommitmentMismatch)?;
    if !bool::from(keys.commitment.ct_eq(&header[COMMITMENT_OFFSET..])) {
        return Err(BlobError::CommitmentMismatch);
    }
    Ok(keys.cipher)
}

/// Opens sealed chunk `index` in place: `sealed` is its ciphertext and tag,
/// and on success its first `sealed.len() − 16` bytes are the plaintext. On
/// failure `sealed` is left as it was.
fn open_chunk_in_place(
    cipher: &Aes256Gcm,
    header: &[u8; HEADER_SIZE],
    layout: BlobLayout,
    index: u32,
    sealed: &mut [u8],
) -> Result<(), BlobError> {
    let failed = BlobError::ChunkAuthentication { index };
    let body_len = sealed.len().checked_sub(TAG_SIZE).ok_or(failed)?;
    let (body, tag) = sealed.split_at_mut(body_len);
    let tag = <[u8; TAG_SIZE]>::try_from(&*tag).map_err(|_| failed)?;
    cipher
        .decrypt_in_place_detached(
            &nonce(index, layout.is_final(index)),
            header,
            body,
            &Tag::from(tag),
        )
        .map_err(|_| failed)
}

/// Encrypts one object, chunk by chunk, as content arrives.
///
/// The header comes first ([`header`](Self::header)), then each chunk from
/// [`seal_next`](Self::seal_next) in order; [`finish`](Self::finish) gives the
/// digest of exactly those bytes. The content must be exactly the layout's
/// `size`: the descriptor states it.
pub struct BlobEncryptor {
    layout: BlobLayout,
    header: [u8; HEADER_SIZE],
    cipher: Aes256Gcm,
    digest: Sha256,
    /// The chunk being filled: its content, then its padding and, once
    /// sealed, its tag. Wiped when the encryptor is dropped.
    chunk: Zeroizing<Vec<u8>>,
    /// Content bytes of the current chunk taken so far.
    filled: usize,
    /// The chunk being filled; `chunk_count` once every chunk is sealed.
    index: u32,
    /// Content bytes taken over the whole object.
    taken: u64,
}

impl BlobEncryptor {
    /// Starts an object for `layout` under `key`, with a fresh random salt, so
    /// even a reused `key` gives a fresh `K_enc`.
    ///
    /// # Errors
    ///
    /// [`EncryptError::Cipher`]; see there. [`EncryptError::Entropy`] when the platform has no
    /// entropy source.
    pub fn new(key: &AttachmentKey, layout: BlobLayout) -> Result<Self, EncryptError> {
        let mut salt = [0u8; SALT_SIZE];
        getrandom::getrandom(&mut salt).map_err(|_| EncryptError::Entropy)?;
        Self::start(key, layout, salt)
    }

    /// [`new`](Self::new) with a chosen salt, for the shared vectors.
    ///
    /// For the known-answer vectors only, which fix the salt. A chosen salt together with a
    /// reused key would reuse `K_enc` and its nonces, so it exists only under the `test-support`
    /// feature (the crate's tests turn it on), is hidden from the docs, and no wasm export reaches
    /// it.
    ///
    /// # Errors
    ///
    /// [`EncryptError::Cipher`]; see there.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_salt(
        key: &AttachmentKey,
        layout: BlobLayout,
        salt: [u8; SALT_SIZE],
    ) -> Result<Self, EncryptError> {
        Self::start(key, layout, salt)
    }

    fn start(
        key: &AttachmentKey,
        layout: BlobLayout,
        salt: [u8; SALT_SIZE],
    ) -> Result<Self, EncryptError> {
        let keys = derive(key, &salt).map_err(|DerivationFailed| EncryptError::Cipher)?;
        let header = header(&salt, &keys.commitment);
        let mut digest = Sha256::new();
        digest.update(header);
        Ok(Self {
            layout,
            header,
            cipher: keys.cipher,
            digest,
            chunk: Zeroizing::new(vec![0u8; SEALED_CHUNK_SIZE]),
            filled: 0,
            index: 0,
            taken: 0,
        })
    }

    /// The sizes this object is written for.
    #[must_use]
    pub fn layout(&self) -> BlobLayout {
        self.layout
    }

    /// The 72-byte header, which goes in front of the first chunk.
    #[must_use]
    pub fn header(&self) -> &[u8; HEADER_SIZE] {
        &self.header
    }

    /// Content bytes still to come.
    #[must_use]
    pub fn content_remaining(&self) -> u64 {
        self.layout.size - self.taken
    }

    /// Whether every chunk is sealed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.index == self.layout.chunk_count
    }

    /// Takes content from the front of `input` into the current chunk and, once
    /// the chunk holds all of its content, pads it with zeros, seals it and
    /// returns it (ciphertext and tag), valid until the next call.
    ///
    /// Returns `None` when `input` is used up first. Once the whole content
    /// has been handed over, keep calling it (an empty `input` is fine) until
    /// it returns `None`: chunks past the content hold only padding and need
    /// no input.
    ///
    /// # Errors
    ///
    /// [`EncryptError::ContentSizeMismatch`] for content beyond the layout's
    /// `size`. [`EncryptError::Cipher`]; see there.
    pub fn seal_next(&mut self, input: &mut &[u8]) -> Result<Option<&[u8]>, EncryptError> {
        if self.is_complete() {
            return if input.is_empty() {
                Ok(None)
            } else {
                Err(EncryptError::ContentSizeMismatch)
            };
        }
        let index = self.index;
        let content_len = self.layout.content_len(index);
        let take = (content_len - self.filled).min(input.len());
        let (taken, rest) = input.split_at(take);
        self.chunk[self.filled..self.filled + take].copy_from_slice(taken);
        *input = rest;
        self.filled += take;
        self.taken += take as u64;
        if self.filled < content_len {
            return Ok(None);
        }

        let chunk_len = self.layout.chunk_len(index);
        // The rest of the chunk is padding: zero bytes.
        self.chunk[content_len..chunk_len].fill(0);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                &nonce(index, self.layout.is_final(index)),
                &self.header,
                &mut self.chunk[..chunk_len],
            )
            .map_err(|_| EncryptError::Cipher)?;
        self.chunk[chunk_len..chunk_len + TAG_SIZE].copy_from_slice(&tag);
        self.index += 1;
        self.filled = 0;

        let sealed = &self.chunk[..chunk_len + TAG_SIZE];
        self.digest.update(sealed);
        Ok(Some(sealed))
    }

    /// What the descriptor needs, once every chunk is sealed.
    ///
    /// # Errors
    ///
    /// [`EncryptError::ContentSizeMismatch`] while chunks are left, which means
    /// the content was shorter than the layout's `size`.
    pub fn finish(self) -> Result<EncryptedBlob, EncryptError> {
        if !self.is_complete() {
            return Err(EncryptError::ContentSizeMismatch);
        }
        Ok(EncryptedBlob {
            layout: self.layout,
            digest: BlobDigest::from_bytes(self.digest.finalize().into()),
        })
    }
}

impl fmt::Debug for BlobEncryptor {
    /// The layout and the progress; never a key, the salt or content.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobEncryptor")
            .field("layout", &self.layout)
            .field("next_chunk", &self.index)
            .finish_non_exhaustive()
    }
}

/// Where a [`BlobDecryptor`] is in the object.
enum Stage {
    /// Waiting for the 72 header bytes; the key is needed only to check them.
    Header { key: AttachmentKey },
    /// The header checked out; the chunks follow. Boxed: the expanded AES key
    /// is about a kilobyte, thirty times the key it replaces.
    Chunks { cipher: Box<Aes256Gcm> },
}

/// Verifies and decrypts one object as its bytes arrive, applying the checks in order.
///
/// 1. The object is exactly `ct_size` bytes: a byte past it fails at once,
///    and [`finish`](Self::finish) refuses an object that stopped short.
/// 2. The header fields, then the commitment, as soon as the header is in.
/// 3. Every chunk opens under its index and its expected final flag.
/// 4. At [`finish`](Self::finish), the SHA-256 of the whole object equals the
///    descriptor's digest.
/// 5. Then, every padding byte is zero.
///
/// Steps 2 and 3 gate what [`open_next`](Self::open_next) hands out: content
/// comes chunk by chunk, only after its chunk opened, which is what lets
/// playback stream. Steps 4 and 5 can only be decided at the end, so when
/// [`finish`](Self::finish) fails, whatever content was already handed out is
/// discarded: an item is usable only once it succeeds.
///
/// Once a check fails, every later call reports the same error.
pub struct BlobDecryptor {
    stage: Stage,
    layout: BlobLayout,
    expected: BlobDigest,
    header: [u8; HEADER_SIZE],
    /// The sealed chunk being received; once opened, its plaintext. Wiped
    /// when the decryptor is dropped.
    chunk: Zeroizing<Vec<u8>>,
    /// Bytes of the header, or of the current sealed chunk, received so far.
    filled: usize,
    /// The chunk being received; `chunk_count` once every chunk opened.
    index: u32,
    received: u64,
    digest: Sha256,
    /// Every padding byte OR-ed together, so the check does not branch on
    /// their values.
    padding: u8,
    failure: Option<BlobError>,
}

impl BlobDecryptor {
    /// Starts checking an object against the descriptor's `key`, sizes and
    /// `digest`.
    #[must_use]
    pub fn new(key: &AttachmentKey, layout: BlobLayout, digest: BlobDigest) -> Self {
        Self {
            stage: Stage::Header { key: key.clone() },
            layout,
            expected: digest,
            header: [0u8; HEADER_SIZE],
            chunk: Zeroizing::new(vec![0u8; SEALED_CHUNK_SIZE]),
            filled: 0,
            index: 0,
            received: 0,
            digest: Sha256::new(),
            padding: 0,
            failure: None,
        }
    }

    /// The sizes the object is checked against.
    #[must_use]
    pub fn layout(&self) -> BlobLayout {
        self.layout
    }

    /// Bytes still expected: `ct_size` less what has arrived. A transfer reads
    /// no further than this, plus one byte to notice an object that is longer.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.layout.ciphertext_size().saturating_sub(self.received)
    }

    /// Takes object bytes from the front of `input` up to the end of the
    /// current chunk and, once the chunk is in and opens, returns its content:
    /// the plaintext cut at `size`, empty for a chunk that holds only padding,
    /// valid until the next call.
    ///
    /// Returns `None` once `input` is used up without completing a chunk, and
    /// only then.
    ///
    /// # Errors
    ///
    /// The [`BlobError`] of the first check that failed: a header check, a
    /// chunk that does not open, or [`BlobError::TrailingData`] for a byte
    /// past the last chunk.
    pub fn open_next(&mut self, input: &mut &[u8]) -> Result<Option<&[u8]>, BlobError> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        match self.advance(input) {
            Ok(Some(content_len)) => Ok(Some(&self.chunk[..content_len])),
            Ok(None) => Ok(None),
            Err(failure) => {
                self.failure = Some(failure);
                Err(failure)
            }
        }
    }

    /// One step of [`open_next`](Self::open_next): the content length of the
    /// chunk that just opened, if one did.
    fn advance(&mut self, input: &mut &[u8]) -> Result<Option<usize>, BlobError> {
        if let Stage::Header { key } = &self.stage {
            let take = (HEADER_SIZE - self.filled).min(input.len());
            let (taken, rest) = input.split_at(take);
            self.header[self.filled..self.filled + take].copy_from_slice(taken);
            self.digest.update(taken);
            self.received += take as u64;
            self.filled += take;
            *input = rest;
            if self.filled < HEADER_SIZE {
                return Ok(None);
            }
            let cipher = open_header(&self.header, key)?;
            // The key is wiped here: nothing past the header needs it.
            self.stage = Stage::Chunks {
                cipher: Box::new(cipher),
            };
            self.filled = 0;
        }
        let Stage::Chunks { cipher } = &self.stage else {
            return Ok(None);
        };

        if self.index == self.layout.chunk_count {
            // Nothing may follow the last chunk.
            return if input.is_empty() {
                Ok(None)
            } else {
                Err(BlobError::TrailingData)
            };
        }
        let index = self.index;
        let sealed_len = self.layout.chunk_len(index) + TAG_SIZE;
        let take = (sealed_len - self.filled).min(input.len());
        let (taken, rest) = input.split_at(take);
        self.chunk[self.filled..self.filled + take].copy_from_slice(taken);
        self.digest.update(taken);
        self.received += take as u64;
        self.filled += take;
        *input = rest;
        if self.filled < sealed_len {
            return Ok(None);
        }

        open_chunk_in_place(
            cipher,
            &self.header,
            self.layout,
            index,
            &mut self.chunk[..sealed_len],
        )?;
        let content_len = self.layout.content_len(index);
        let chunk_len = sealed_len - TAG_SIZE;
        self.padding |= self.chunk[content_len..chunk_len]
            .iter()
            .fold(0, |bits, byte| bits | byte);
        self.index += 1;
        self.filled = 0;
        Ok(Some(content_len))
    }

    /// The checks that need the whole object: it arrived complete, its digest
    /// is the descriptor's, and its padding is zero.
    ///
    /// # Errors
    ///
    /// The error an earlier call reported; otherwise [`BlobError::Truncated`],
    /// then [`BlobError::DigestMismatch`], then [`BlobError::NonZeroPadding`].
    pub fn finish(self) -> Result<(), BlobError> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        if matches!(self.stage, Stage::Header { .. }) || self.index < self.layout.chunk_count {
            return Err(BlobError::Truncated);
        }
        if BlobDigest::from_bytes(self.digest.finalize().into()) != self.expected {
            return Err(BlobError::DigestMismatch);
        }
        if self.padding != 0 {
            return Err(BlobError::NonZeroPadding);
        }
        Ok(())
    }
}

impl fmt::Debug for BlobDecryptor {
    /// The layout and the progress; never a key, the digest or content.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobDecryptor")
            .field("layout", &self.layout)
            .field("received", &self.received)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

/// Random access to the chunks of one stored object, for ranged reads.
///
/// [`open`](Self::open) checks the header and the commitment. Every
/// [`open_chunk`](Self::open_chunk) authenticates its chunk under the chunk's
/// index and final flag. The digest and the padding are not checked: they are
/// whole-object checks, made by [`BlobDecryptor`] when the download completed.
pub struct BlobChunkReader {
    layout: BlobLayout,
    header: [u8; HEADER_SIZE],
    cipher: Aes256Gcm,
}

impl BlobChunkReader {
    /// Checks the header of an object of `layout` under `key`. `header` is the
    /// start of the object: at least its first 72 bytes, and any bytes beyond
    /// them are not read.
    ///
    /// # Errors
    ///
    /// [`BlobError::Truncated`] for fewer than 72 bytes, otherwise the header
    /// check that failed.
    pub fn open(header: &[u8], key: &AttachmentKey, layout: BlobLayout) -> Result<Self, BlobError> {
        let header: [u8; HEADER_SIZE] = header
            .get(..HEADER_SIZE)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(BlobError::Truncated)?;
        let cipher = open_header(&header, key)?;
        Ok(Self {
            layout,
            header,
            cipher,
        })
    }

    /// The sizes of the object.
    #[must_use]
    pub fn layout(&self) -> BlobLayout {
        self.layout
    }

    /// The content of chunk `index`, from `sealed`, the object's bytes in
    /// [`BlobLayout::sealed_chunk_range`]: the chunk's plaintext cut at
    /// `size`, so a chunk that holds only padding gives nothing. Wiped when
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`BlobError::InvalidParameters`] for an index the object does not
    /// have; [`BlobError::Truncated`] or [`BlobError::TrailingData`] when
    /// `sealed` is shorter or longer than the chunk;
    /// [`BlobError::ChunkAuthentication`] when it does not open.
    pub fn open_chunk(&self, index: u32, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, BlobError> {
        let range = self
            .layout
            .sealed_chunk_range(index)
            .ok_or(BlobError::InvalidParameters)?;
        let expected = range.end - range.start;
        let actual = sealed.len() as u64;
        if actual < expected {
            return Err(BlobError::Truncated);
        }
        if actual > expected {
            return Err(BlobError::TrailingData);
        }
        let mut content = Zeroizing::new(sealed.to_vec());
        open_chunk_in_place(
            &self.cipher,
            &self.header,
            self.layout,
            index,
            content.as_mut_slice(),
        )?;
        content.truncate(self.layout.content_len(index));
        Ok(content)
    }
}

impl fmt::Debug for BlobChunkReader {
    /// The layout only; never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobChunkReader")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}
