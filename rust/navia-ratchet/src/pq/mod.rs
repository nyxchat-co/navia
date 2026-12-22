//! The post-quantum ratchet beside the Olm session: a KEM ratchet on ML-KEM-768 whose keys are
//! chunked across frames with an erasure code, and the symmetric chains it feeds. A frame
//! carries a [`Header`]; [`Pq::send`] and [`Pq::open`] give the keys of one message, and
//! [`Pq::absorb`] applies the part of an authenticated frame.

mod chain;
mod erasure;
mod kem;
#[cfg(test)]
mod tests;

use std::cmp::Ordering;

use zeroize::Zeroizing;

pub(crate) use self::chain::MessageKeys;
use self::chain::{expand, RecvChain, Schedule, SendChain};
use self::kem::{Kem, CT_CHUNKS, EK_CHUNKS};
use crate::error::RatchetError;

pub(crate) const CHUNK: usize = 32;
/// Plaintext length up to which a frame is filled with chunks.
pub(crate) const FILL: usize = 1536;
pub(crate) const MAX_GAP: u32 = 2000;
pub(crate) const MAX_SKIPPED: usize = 40;
pub(crate) const KEEP_EPOCHS: u32 = 5;

const INIT_INFO: &[u8] = b"NYX-SPQR-v3 init";
const MAX_ENCODED: usize = 10_248;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Initiator,
    Responder,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take::<1>()?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(*self.take()?))
    }

    fn array<const N: usize>(&mut self) -> Option<Zeroizing<[u8; N]>> {
        Some(Zeroizing::new(*self.take()?))
    }

    fn key(&mut self) -> Option<Zeroizing<[u8; 32]>> {
        self.array()
    }
}

/// Consecutive chunks of one object, from index `start` and wrapping at 256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Run {
    pub start: u8,
    pub chunks: Vec<[u8; CHUNK]>,
}

impl Run {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.start);
        out.push(self.chunks.len() as u8);
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
    }

    fn read(cursor: &mut Cursor<'_>, most: usize) -> Option<Self> {
        let start = cursor.u8()?;
        let count = usize::from(cursor.u8()?);
        if count == 0 || count > most {
            return None;
        }
        let chunks = (0..count)
            .map(|_| cursor.take::<CHUNK>().copied())
            .collect::<Option<_>>()?;
        Some(Self { start, chunks })
    }

    fn indexed(&self) -> impl Iterator<Item = (u8, &[u8; CHUNK])> {
        self.chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| (self.start.wrapping_add(i as u8), chunk))
    }
}

/// What a frame carries of the KEM ratchet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    None,
    Ek(Run),
    Ct(Run),
}

/// The header of a frame, as it sits in the Olm plaintext after the nonce:
/// `epoch u32 ‖ n u32 ‖ kind u8 ‖ [start u8 ‖ count u8 ‖ chunks]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub epoch: u32,
    pub n: u32,
    pub part: Part,
}

impl Header {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(11 + EK_CHUNKS * CHUNK);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes());
        match &self.part {
            Part::None => out.push(0),
            Part::Ek(run) => {
                out.push(1);
                run.write(&mut out);
            }
            Part::Ct(run) => {
                out.push(2);
                run.write(&mut out);
            }
        }
        out
    }

    /// The header at the start of `bytes` and what follows it.
    pub(crate) fn parse(bytes: &[u8]) -> Result<(Self, &[u8]), RatchetError> {
        let mut cursor = Cursor(bytes);
        let header = Self::read(&mut cursor).ok_or(RatchetError::Malformed)?;
        Ok((header, cursor.0))
    }

    fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        let epoch = cursor.u32()?;
        let n = cursor.u32()?;
        let part = match cursor.u8()? {
            0 => Part::None,
            1 => Part::Ek(Run::read(cursor, EK_CHUNKS)?),
            2 => Part::Ct(Run::read(cursor, CT_CHUNKS)?),
            _ => return None,
        };
        Some(Self { epoch, n, part })
    }
}

/// The post-quantum state of one session.
///
/// `epoch` is the epoch `E` in negotiation. Frames are sent under the chain of key epoch
/// `E - 1`, and the chunks they carry belong to epoch `E`. The root and MAC keys are those of
/// the newest epoch derived, which is `E` once the ciphertext side has encapsulated.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Pq {
    role: Role,
    epoch: u32,
    root: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
    send_chain: SendChain,
    /// The send chain of epoch `E`, present exactly in `CtSending`.
    next_send: Option<Zeroizing<[u8; 32]>>,
    recv_chains: Vec<RecvChain>,
    kem: Kem,
}

impl Pq {
    /// The state of a fresh session. The responder sends the first key.
    pub(crate) fn new(role: Role, auth_key: &[u8; 32]) -> Result<Self, RatchetError> {
        let schedule = Schedule::new(&*expand::<128>(None, auth_key, INIT_INFO)?, role);
        let mut recv_chains = Vec::with_capacity(KEEP_EPOCHS as usize + 2);
        recv_chains.push(RecvChain::new(0, schedule.recv));
        Ok(Self {
            role,
            epoch: 1,
            root: schedule.root,
            mac: schedule.mac,
            send_chain: SendChain::new(schedule.send),
            next_send: None,
            recv_chains,
            kem: match role {
                Role::Responder => Kem::EkUnsampled,
                Role::Initiator => Kem::receiving(),
            },
        })
    }

    /// Prepares one frame: its header and the keys of the message. `rng` fills the buffer with
    /// fresh system randomness.
    pub(crate) fn send(
        &mut self,
        plaintext_len: usize,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), RatchetError>,
    ) -> Result<(Header, MessageKeys), RatchetError> {
        let part = self.next_part(plaintext_len, rng)?;
        let (n, keys) = self.send_chain.next()?;
        let header = Header {
            epoch: self.epoch.saturating_sub(1),
            n,
            part,
        };
        Ok((header, keys))
    }

    /// The keys of message `n` under key epoch `epoch`, spent by the call.
    pub(crate) fn open(&mut self, epoch: u32, n: u32) -> Result<MessageKeys, RatchetError> {
        let newest = self.recv_chains.last().map_or(0, |c| c.epoch);
        match self.recv_chains.iter_mut().find(|c| c.epoch == epoch) {
            Some(chain) => chain.take(n),
            None if epoch > newest => Err(RatchetError::Gap),
            None => Err(RatchetError::Duplicate),
        }
    }

    /// Applies the part of a frame that passed both authentications. A failure changes nothing.
    pub(crate) fn absorb(&mut self, epoch: u32, part: &Part) -> Result<(), RatchetError> {
        match (epoch.cmp(&self.epoch.saturating_sub(1)), part) {
            (Ordering::Less, _) | (Ordering::Equal, Part::None) => Ok(()),
            (Ordering::Equal, Part::Ek(run)) => self.absorb_ek(run),
            (Ordering::Equal, Part::Ct(run)) => self.absorb_ct(run),
            (Ordering::Greater, Part::None) if epoch == self.epoch => self.finish_epoch(),
            _ => Err(RatchetError::BadMac),
        }
    }

    /// The number of epochs both sides have finished: `E - 1`.
    pub(crate) fn completed_epochs(&self) -> u32 {
        self.epoch.saturating_sub(1)
    }

    /// Section `0x03` of the session state.
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_ENCODED));
        out.push(match self.role {
            Role::Initiator => 0,
            Role::Responder => 1,
        });
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.root[..]);
        out.extend_from_slice(&self.mac[..]);
        self.send_chain.write(&mut out);
        match &self.next_send {
            Some(ck) => {
                out.push(1);
                out.extend_from_slice(&ck[..]);
            }
            None => out.push(0),
        }
        out.push(self.recv_chains.len() as u8);
        for chain in &self.recv_chains {
            chain.write(&mut out);
        }
        self.kem.write(&mut out);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, RatchetError> {
        let mut cursor = Cursor(bytes);
        match Self::read(&mut cursor) {
            Some(pq) if cursor.0.is_empty() => Ok(pq),
            _ => Err(RatchetError::BadPickle),
        }
    }

    fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        let role = match cursor.u8()? {
            0 => Role::Initiator,
            1 => Role::Responder,
            _ => return None,
        };
        let epoch = cursor.u32()?;
        let root = cursor.key()?;
        let mac = cursor.key()?;
        let send_chain = SendChain::read(cursor)?;
        let next_send = match cursor.u8()? {
            0 => None,
            1 => Some(cursor.key()?),
            _ => return None,
        };
        let count = usize::from(cursor.u8()?);
        if count == 0 || count > KEEP_EPOCHS as usize + 1 {
            return None;
        }
        let mut recv_chains = Vec::with_capacity(KEEP_EPOCHS as usize + 2);
        for _ in 0..count {
            let chain = RecvChain::read(cursor)?;
            if recv_chains
                .last()
                .is_some_and(|l: &RecvChain| l.epoch >= chain.epoch)
            {
                return None;
            }
            recv_chains.push(chain);
        }
        let kem = Kem::read(cursor)?;

        let ct_side = matches!(kem, Kem::CtSending { .. });
        let key_side_of_epoch = (epoch % 2 == 1) == (role == Role::Responder);
        let newest = (epoch.checked_sub(1)?).checked_add(u32::from(ct_side))?;
        let consistent = kem.is_key_side() == key_side_of_epoch
            && next_send.is_some() == ct_side
            && recv_chains.last()?.epoch == newest;
        consistent.then_some(Self {
            role,
            epoch,
            root,
            mac,
            send_chain,
            next_send,
            recv_chains,
            kem,
        })
    }
}
