//! The symmetric side: the key schedule, the send and receive chains, and the per-message keys.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{Cursor, Role, MAX_GAP, MAX_SKIPPED};
use crate::error::RatchetError;

const CHAIN_INFO: &[u8] = b"NYX-SPQR-v3 chain";
const MESSAGE_INFO: &[u8] = b"NYX-SPQR-v3 message";

type Key = Zeroizing<[u8; 32]>;

pub(super) fn expand<const N: usize>(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>, RatchetError> {
    let mut okm = Zeroizing::new([0u8; N]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut okm[..])
        .map_err(|_| RatchetError::Internal)?;
    Ok(okm)
}

/// An HMAC-SHA-256 keyed with `key` and fed `parts`, ready to finalize or to verify a tag.
pub(super) fn keyed(key: &[u8], parts: &[&[u8]]) -> Result<Hmac<Sha256>, RatchetError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| RatchetError::Internal)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac)
}

/// The 128 bytes of an epoch's key derivation, split by direction for one role.
pub(super) struct Schedule {
    pub root: Key,
    pub mac: Key,
    pub send: Key,
    pub recv: Key,
}

impl Schedule {
    pub(super) fn new(okm: &[u8; 128], role: Role) -> Self {
        let part = |i: usize| -> Key {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&okm[i * 32..(i + 1) * 32]);
            key
        };
        let (send, recv) = match role {
            Role::Initiator => (part(2), part(3)),
            Role::Responder => (part(3), part(2)),
        };
        Self {
            root: part(0),
            mac: part(1),
            send,
            recv,
        }
    }
}

/// The keys of one message: the AEAD key and the key of the frame tag.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct MessageKeys {
    pub aead: Key,
    pub tag: Key,
}

impl MessageKeys {
    /// The frame tag over the envelope bytes before it.
    pub(crate) fn tag_of(&self, envelope: &[u8]) -> Result<[u8; 32], RatchetError> {
        Ok(keyed(&self.tag[..], &[envelope])?
            .finalize()
            .into_bytes()
            .into())
    }

    /// Whether `tag` is the frame tag over `envelope`, compared in constant time.
    pub(crate) fn verify_tag(&self, envelope: &[u8], tag: &[u8]) -> Result<bool, RatchetError> {
        Ok(keyed(&self.tag[..], &[envelope])?.verify_slice(tag).is_ok())
    }
}

/// `ck' ‖ mk` from `ck`.
fn step(ck: &[u8; 32]) -> Result<(Key, Key), RatchetError> {
    let okm = expand::<64>(None, ck, CHAIN_INFO)?;
    let mut next = Zeroizing::new([0u8; 32]);
    let mut mk = Zeroizing::new([0u8; 32]);
    next.copy_from_slice(&okm[..32]);
    mk.copy_from_slice(&okm[32..]);
    Ok((next, mk))
}

fn message_keys(mk: &[u8; 32]) -> Result<MessageKeys, RatchetError> {
    let okm = expand::<64>(None, mk, MESSAGE_INFO)?;
    let mut aead = Zeroizing::new([0u8; 32]);
    let mut tag = Zeroizing::new([0u8; 32]);
    aead.copy_from_slice(&okm[..32]);
    tag.copy_from_slice(&okm[32..]);
    Ok(MessageKeys { aead, tag })
}

#[cfg_attr(test, derive(Clone))]
pub(super) struct SendChain {
    ck: Key,
    n: u32,
}

impl SendChain {
    pub(super) fn new(ck: Key) -> Self {
        Self { ck, n: 0 }
    }

    pub(super) fn next(&mut self) -> Result<(u32, MessageKeys), RatchetError> {
        let after = self.n.checked_add(1).ok_or(RatchetError::Internal)?;
        let (ck, mk) = step(&self.ck)?;
        let keys = message_keys(&mk)?;
        let n = std::mem::replace(&mut self.n, after);
        self.ck = ck;
        Ok((n, keys))
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.n.to_be_bytes());
        out.extend_from_slice(&self.ck[..]);
    }

    pub(super) fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        let n = cursor.u32()?;
        Some(Self {
            ck: cursor.key()?,
            n,
        })
    }
}

#[cfg_attr(test, derive(Clone))]
pub(super) struct RecvChain {
    pub epoch: u32,
    next_n: u32,
    ck: Key,
    // The vector never reallocates (capacity for a full chain plus one gap of new keys), so no
    // copy of a key is left in a freed buffer, and the spare capacity is wiped on drop.
    skipped: Zeroizing<Vec<(u32, [u8; 32])>>,
}

impl RecvChain {
    pub(super) fn new(epoch: u32, ck: Key) -> Self {
        Self {
            epoch,
            next_n: 0,
            ck,
            skipped: Zeroizing::new(Vec::with_capacity(2 * MAX_SKIPPED)),
        }
    }

    /// The keys of message `n`: a stored one for a message below the head, else the chain
    /// stepped to `n`, keeping the keys passed over (the newest [`MAX_SKIPPED`]). A failure
    /// changes nothing.
    pub(super) fn take(&mut self, n: u32) -> Result<MessageKeys, RatchetError> {
        if n < self.next_n {
            let at = self
                .skipped
                .iter()
                .position(|(i, _)| *i == n)
                .ok_or(RatchetError::Duplicate)?;
            let (_, mk) = self.skipped.remove(at);
            return message_keys(&Zeroizing::new(mk));
        }
        if n - self.next_n > MAX_GAP {
            return Err(RatchetError::Gap);
        }
        let after = n.checked_add(1).ok_or(RatchetError::Gap)?;
        let keep_from = n.saturating_sub(MAX_SKIPPED as u32);
        let mut ck = self.ck.clone();
        let mut passed = Zeroizing::new(Vec::with_capacity(MAX_SKIPPED));
        for i in self.next_n..n {
            let (next, mk) = step(&ck)?;
            if i >= keep_from {
                passed.push((i, *mk));
            }
            ck = next;
        }
        let (ck, mk) = step(&ck)?;
        let keys = message_keys(&mk)?;
        self.skipped.extend_from_slice(&passed);
        let excess = self.skipped.len().saturating_sub(MAX_SKIPPED);
        self.skipped.drain(..excess);
        self.ck = ck;
        self.next_n = after;
        Ok(keys)
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.next_n.to_be_bytes());
        out.extend_from_slice(&self.ck[..]);
        out.push(self.skipped.len() as u8);
        for (n, mk) in self.skipped.iter() {
            out.extend_from_slice(&n.to_be_bytes());
            out.extend_from_slice(mk);
        }
    }

    pub(super) fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        let epoch = cursor.u32()?;
        let next_n = cursor.u32()?;
        let ck = cursor.key()?;
        let count = usize::from(cursor.u8()?);
        if count > MAX_SKIPPED {
            return None;
        }
        let mut chain = Self::new(epoch, ck);
        chain.next_n = next_n;
        let mut previous = None;
        for _ in 0..count {
            let n = cursor.u32()?;
            if n >= next_n || previous.is_some_and(|p| p >= n) {
                return None;
            }
            previous = Some(n);
            chain.skipped.push((n, *cursor.take::<32>()?));
        }
        Some(chain)
    }
}
