//! The receiver's checks of an object, run while it streams in (its tests are the integration
//! tests of `tests/blob.rs`). With the blind gateway the browser runs them: the header and
//! commitment, every chunk, the padding and the sniff gate need the key, which only the browser
//! has. The server keeps the length and the digest checks, which need only the ciphertext.
//!
//! It is a thin layer over [`BlobDecryptor`], which applies the format's own
//! checks (the header, the commitment, every chunk under its index and its
//! final flag, the digest and the padding), and adds what a download needs
//! around them:
//!
//! - **Length.** The object is exactly `ct_size` bytes. A piece that would take
//!   it past `ct_size` is refused whole, before any of it is opened, so a
//!   transfer is aborted the moment it would exceed the descriptor's length.
//!   [`Verifier::finish`] refuses an object that stopped short.
//! - **Pieces of any size.** The bytes arrive as the relay sends them; each
//!   piece is cut into chunks here, and the content of every chunk that opened
//!   is handed on as soon as it has.
//! - **The head.** The first [`HEAD_SIZE`] bytes of content are kept for the
//!   sniffer. Content past them is handed on and not kept.
//!
//! Once a check fails, every later call reports the same error. Nothing here
//! logs, and the head and the decryptor's buffers are wiped when dropped.

use zeroize::Zeroizing;

use super::descriptor::BlobDescriptor;
use super::digest::BlobDigest;
use super::format::{AttachmentKey, BlobDecryptor, BlobError, BlobLayout};
use super::policy::AttachmentKind;
use super::sniff::{self, SniffedType, HEAD_SIZE};

/// Checks one object against its descriptor as its bytes arrive.
///
/// # Concurrency
///
/// `Send + Sync`, driven through `&mut self` by the one transfer it checks.
pub struct Verifier {
    /// `None` once [`Verifier::finish`] has run.
    decryptor: Option<BlobDecryptor>,
    ct_size: u64,
    received: u64,
    /// Chunks that opened so far.
    opened: u32,
    head: Zeroizing<Vec<u8>>,
    failure: Option<BlobError>,
}

impl Verifier {
    /// Starts checking the object `descriptor` names.
    #[must_use]
    pub fn new(descriptor: &BlobDescriptor) -> Self {
        Self::for_object(descriptor.key(), descriptor.layout(), descriptor.digest())
    }

    /// Starts checking an object of `layout` under `key` against `digest`:
    /// an object already in the store, whose row keeps these and no blob id.
    #[must_use]
    pub fn for_object(key: &AttachmentKey, layout: BlobLayout, digest: BlobDigest) -> Self {
        Self {
            decryptor: Some(BlobDecryptor::new(key, layout, digest)),
            ct_size: layout.ciphertext_size(),
            received: 0,
            opened: 0,
            head: Zeroizing::new(Vec::with_capacity(HEAD_SIZE)),
            failure: None,
        }
    }

    /// Object bytes taken so far.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Object bytes still expected.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.ct_size - self.received
    }

    /// Whether the head is complete: the first chunk has opened, and it holds
    /// the first [`HEAD_SIZE`] bytes of content, or all of it.
    #[must_use]
    pub fn head_ready(&self) -> bool {
        self.opened > 0
    }

    /// The first [`HEAD_SIZE`] bytes of content, or fewer while the first
    /// chunk is still to open or when the content is shorter.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// Takes `piece`, the next bytes of the object, of any size, and hands
    /// `content` the content of each chunk that opened in it, in order.
    ///
    /// # Errors
    ///
    /// [`BlobError::TrailingData`] for a piece that would take the object
    /// past `ct_size`, and the [`BlobError`] of the first check that failed.
    pub fn feed(&mut self, piece: &[u8], mut content: impl FnMut(&[u8])) -> Result<(), BlobError> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        // A piece that would take the object past `ct_size` is
        // refused whole, so none of it is opened or handed on.
        if piece.len() as u64 > self.remaining() {
            return Err(self.fail(BlobError::TrailingData));
        }
        let Some(decryptor) = self.decryptor.as_mut() else {
            return Err(self.fail(BlobError::TrailingData));
        };
        self.received += piece.len() as u64;
        let mut rest = piece;
        loop {
            match decryptor.open_next(&mut rest) {
                Ok(Some(opened)) => {
                    self.opened += 1;
                    let room = HEAD_SIZE.saturating_sub(self.head.len());
                    self.head
                        .extend_from_slice(&opened[..opened.len().min(room)]);
                    content(opened);
                }
                Ok(None) => return Ok(()),
                Err(failure) => {
                    self.failure = Some(failure);
                    return Err(failure);
                }
            }
        }
    }

    /// The checks that need the whole object: it arrived complete, its digest
    /// is the descriptor's, and its padding is zero. Afterwards the verifier
    /// takes nothing more.
    ///
    /// # Errors
    ///
    /// The error an earlier call reported; otherwise [`BlobError::Truncated`],
    /// [`BlobError::DigestMismatch`] or [`BlobError::NonZeroPadding`].
    pub fn finish(&mut self) -> Result<(), BlobError> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        let Some(decryptor) = self.decryptor.take() else {
            return Ok(());
        };
        decryptor.finish().map_err(|failure| self.fail(failure))
    }

    /// Records `failure` as the one every later call reports.
    fn fail(&mut self, failure: BlobError) -> BlobError {
        self.failure = Some(failure);
        failure
    }
}

impl std::fmt::Debug for Verifier {
    /// The progress only; never content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("ct_size", &self.ct_size)
            .field("received", &self.received)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

/// The sniff gate once [`Verifier::head_ready`]: what the first bytes of an item are, and
/// whether that fits the item's `kind`. A `file` fits whatever it holds; an `image` only as JPEG, PNG,
/// GIF or WebP, and, when `claimed` gives the item's `media_type`, only as the type it claims (`image/apng`
/// is PNG bytes); a `voice` note only as MP4 or its audio-only brand, a `video` only as MP4.
///
/// The `Ok` and the `Err` both carry the sniffed type: it is recorded either way, and the item is
/// refused (never opened) on `Err`.
///
/// # Errors
///
/// The sniffed type, when it does not fit `kind`.
pub fn check_head(
    kind: AttachmentKind,
    claimed: Option<&str>,
    head: &[u8],
) -> Result<SniffedType, SniffedType> {
    let sniffed = sniff::sniff(head);
    let claim_holds = kind != AttachmentKind::Image
        || claimed.is_none_or(|media_type| sniff::matches_claim(sniffed, media_type));
    if claim_holds && sniff::fits(kind, sniffed) {
        Ok(sniffed)
    } else {
        Err(sniffed)
    }
}
