//! The KEM ratchet: five states, the epoch key derivation and the two object MACs. One side
//! sends an ML-KEM-768 encapsulation key, the other answers with a ciphertext, and the roles
//! swap each epoch.

use hmac::Mac;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PublicKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::chain::{expand, keyed, RecvChain, Schedule, SendChain};
use super::erasure::{chunk, Chunks};
use super::{Cursor, Part, Pq, Run, CHUNK, FILL};
use crate::error::RatchetError;
use crate::handshake::{kem_public_key, parse_kem_key, KEM_CT_LEN, KEM_KEY_LEN, KEM_SEED_LEN};

pub(super) const EK_OBJ_LEN: usize = KEM_KEY_LEN + 32;
pub(super) const CT_OBJ_LEN: usize = KEM_CT_LEN + 32;
pub(super) const EK_CHUNKS: usize = EK_OBJ_LEN / CHUNK;
pub(super) const CT_CHUNKS: usize = CT_OBJ_LEN / CHUNK;

const EPOCH_INFO: &[u8] = b"NYX-SPQR-v3 epoch";
pub(super) const EK_LABEL: &[u8] = b"NYX-SPQR-v3 ek";
pub(super) const CT_LABEL: &[u8] = b"NYX-SPQR-v3 ct";

#[cfg_attr(test, derive(Clone))]
pub(super) enum Kem {
    EkUnsampled,
    EkSending {
        seed: Zeroizing<[u8; KEM_SEED_LEN]>,
        next: u8,
        cts: Chunks,
    },
    EkReceiving {
        eks: Chunks,
    },
    EkReceived {
        ek: Box<MlKem768PublicKey>,
    },
    CtSending {
        obj: Box<[u8; CT_OBJ_LEN]>,
        next: u8,
    },
}

impl Kem {
    pub(super) fn receiving() -> Self {
        Kem::EkReceiving {
            eks: Chunks::new(EK_CHUNKS),
        }
    }

    pub(super) fn is_key_side(&self) -> bool {
        matches!(self, Kem::EkUnsampled | Kem::EkSending { .. })
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        match self {
            Kem::EkUnsampled => out.push(0),
            Kem::EkSending { seed, next, cts } => {
                out.push(1);
                out.extend_from_slice(&seed[..]);
                out.push(*next);
                cts.write(out);
            }
            Kem::EkReceiving { eks } => {
                out.push(2);
                eks.write(out);
            }
            Kem::EkReceived { ek } => {
                out.push(3);
                out.extend_from_slice(ek.as_slice());
            }
            Kem::CtSending { obj, next } => {
                out.push(4);
                out.extend_from_slice(&obj[..]);
                out.push(*next);
            }
        }
    }

    pub(super) fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        Some(match cursor.u8()? {
            0 => Kem::EkUnsampled,
            1 => Kem::EkSending {
                seed: cursor.array()?,
                next: cursor.u8()?,
                cts: Chunks::read(CT_CHUNKS, CT_CHUNKS - 1, cursor)?,
            },
            2 => Kem::EkReceiving {
                eks: Chunks::read(EK_CHUNKS, EK_CHUNKS - 1, cursor)?,
            },
            3 => Kem::EkReceived {
                ek: Box::new(parse_kem_key(cursor.take::<KEM_KEY_LEN>()?).ok()?),
            },
            4 => Kem::CtSending {
                obj: Box::new(*cursor.take::<CT_OBJ_LEN>()?),
                next: cursor.u8()?,
            },
            _ => return None,
        })
    }
}

/// The object MAC of `label`: `HMAC(key, label ‖ 0x00 ‖ u32(epoch) ‖ body)`.
pub(super) fn object_mac(
    key: &[u8; 32],
    label: &[u8],
    epoch: u32,
    body: &[u8],
) -> Result<hmac::Hmac<Sha256>, RatchetError> {
    keyed(key, &[label, &[0], &epoch.to_be_bytes(), body])
}

pub(super) fn epoch_schedule(
    root: &[u8; 32],
    shared_secret: &[u8; 32],
    epoch: u32,
    ek: &[u8],
    ct: &[u8],
    role: super::Role,
) -> Result<Schedule, RatchetError> {
    let mut info = Vec::with_capacity(EPOCH_INFO.len() + 1 + 4 + 64);
    info.extend_from_slice(EPOCH_INFO);
    info.push(0);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&Sha256::digest(ek));
    info.extend_from_slice(&Sha256::digest(ct));
    let okm = expand::<128>(Some(root), shared_secret, &info)?;
    Ok(Schedule::new(&okm, role))
}

/// The key pair of `seed` and the shared secret `ct` decapsulates to under it.
fn decapsulate(
    seed: &[u8; KEM_SEED_LEN],
    ct: &[u8; KEM_CT_LEN],
) -> (MlKem768PublicKey, Zeroizing<[u8; 32]>) {
    let (mut sk, pk) = mlkem768::generate_key_pair(*seed).into_parts();
    let ss = Zeroizing::new(mlkem768::decapsulate(&sk, &MlKem768Ciphertext::from(ct)));
    sk[0..].zeroize();
    (pk, ss)
}

/// `count` chunks of `object` from `start`, wrapping at 256, and the index after them.
fn take_run(object: &[u8], k: usize, start: u8, plaintext_len: usize) -> (Run, u8) {
    let count = k.min((FILL.saturating_sub(plaintext_len) / CHUNK).max(1));
    let chunks = (0..count)
        .map(|i| chunk(object, start.wrapping_add(i as u8)))
        .collect();
    (Run { start, chunks }, start.wrapping_add(count as u8))
}

impl Pq {
    /// The part of the next frame. Randomness is drawn before anything changes.
    pub(super) fn next_part(
        &mut self,
        plaintext_len: usize,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), RatchetError>,
    ) -> Result<Part, RatchetError> {
        if matches!(self.kem, Kem::EkUnsampled) {
            let mut seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
            rng(&mut seed[..])?;
            self.kem = Kem::EkSending {
                seed,
                next: 0,
                cts: Chunks::new(CT_CHUNKS),
            };
        }
        if matches!(self.kem, Kem::EkReceived { .. }) {
            let mut randomness = Zeroizing::new([0u8; 32]);
            rng(&mut randomness[..])?;
            self.encapsulate(*randomness)?;
        }
        match &mut self.kem {
            Kem::EkUnsampled | Kem::EkReceiving { .. } | Kem::EkReceived { .. } => Ok(Part::None),
            Kem::EkSending { seed, next, .. } => {
                let ek = kem_public_key(seed);
                let tag = object_mac(&self.mac, EK_LABEL, self.epoch, ek.as_slice())?
                    .finalize()
                    .into_bytes();
                let mut obj = Vec::with_capacity(EK_OBJ_LEN);
                obj.extend_from_slice(ek.as_slice());
                obj.extend_from_slice(&tag);
                let (run, after) = take_run(&obj, EK_CHUNKS, *next, plaintext_len);
                *next = after;
                Ok(Part::Ek(run))
            }
            Kem::CtSending { obj, next } => {
                let (run, after) = take_run(&obj[..], CT_CHUNKS, *next, plaintext_len);
                *next = after;
                Ok(Part::Ct(run))
            }
        }
    }

    fn encapsulate(&mut self, randomness: [u8; 32]) -> Result<(), RatchetError> {
        let Kem::EkReceived { ek } = &self.kem else {
            return Err(RatchetError::Internal);
        };
        let (ct, ss) = mlkem768::encapsulate(ek, randomness);
        let ss = Zeroizing::new(ss);
        let next = epoch_schedule(
            &self.root,
            &ss,
            self.epoch,
            ek.as_slice(),
            ct.as_slice(),
            self.role,
        )?;
        let tag = object_mac(&next.mac, CT_LABEL, self.epoch, ct.as_slice())?
            .finalize()
            .into_bytes();
        let mut obj = Box::new([0u8; CT_OBJ_LEN]);
        obj[..KEM_CT_LEN].copy_from_slice(ct.as_slice());
        obj[KEM_CT_LEN..].copy_from_slice(&tag);

        self.root = next.root;
        self.mac = next.mac;
        self.next_send = Some(next.send);
        self.push_recv(RecvChain::new(self.epoch, next.recv));
        self.kem = Kem::CtSending { obj, next: 0 };
        Ok(())
    }

    pub(super) fn push_recv(&mut self, chain: RecvChain) {
        let newest = chain.epoch;
        self.recv_chains.push(chain);
        self.recv_chains
            .retain(|c| c.epoch.saturating_add(super::KEEP_EPOCHS) >= newest);
    }

    /// Key chunks of epoch `E`. Only the receiving side takes them; once it holds the whole
    /// object, a bad MAC or a bad key is `BadMac` and nothing is stored.
    pub(super) fn absorb_ek(&mut self, part: &Run) -> Result<(), RatchetError> {
        match &mut self.kem {
            Kem::EkReceiving { eks } => {
                let mut held = eks.clone();
                for (index, chunk) in part.indexed() {
                    held.add(index, chunk);
                }
                let Some(obj) = held.object() else {
                    *eks = held;
                    return Ok(());
                };
                let (ek, tag) = obj.split_at(KEM_KEY_LEN);
                object_mac(&self.mac, EK_LABEL, self.epoch, ek)?
                    .verify_slice(tag)
                    .map_err(|_| RatchetError::BadMac)?;
                let ek = parse_kem_key(ek).map_err(|_| RatchetError::BadMac)?;
                self.kem = Kem::EkReceived { ek: Box::new(ek) };
                Ok(())
            }
            Kem::EkReceived { .. } | Kem::CtSending { .. } => Ok(()),
            Kem::EkUnsampled | Kem::EkSending { .. } => Err(RatchetError::BadMac),
        }
    }

    /// Ciphertext chunks of epoch `E`. On the whole object the epoch is committed: the new
    /// root and MAC key, the send chain, a receive chain and the next epoch.
    pub(super) fn absorb_ct(&mut self, part: &Run) -> Result<(), RatchetError> {
        let Kem::EkSending { seed, cts, .. } = &mut self.kem else {
            return Err(RatchetError::BadMac);
        };
        let mut held = cts.clone();
        for (index, chunk) in part.indexed() {
            held.add(index, chunk);
        }
        let Some(obj) = held.object() else {
            *cts = held;
            return Ok(());
        };
        let epoch = self.epoch;
        let after = epoch.checked_add(1).ok_or(RatchetError::Internal)?;
        let (ct, tag) = obj
            .split_first_chunk::<KEM_CT_LEN>()
            .ok_or(RatchetError::Internal)?;
        let (ek, ss) = decapsulate(seed, ct);
        let next = epoch_schedule(&self.root, &ss, epoch, ek.as_slice(), ct, self.role)?;
        object_mac(&next.mac, CT_LABEL, epoch, ct)?
            .verify_slice(tag)
            .map_err(|_| RatchetError::BadMac)?;

        self.root = next.root;
        self.mac = next.mac;
        self.send_chain = SendChain::new(next.send);
        self.push_recv(RecvChain::new(epoch, next.recv));
        self.epoch = after;
        self.kem = Kem::receiving();
        Ok(())
    }

    /// The first frame of the peer under key epoch `E`: it has the ciphertext, so the epoch
    /// is over and the stored send chain takes over.
    pub(super) fn finish_epoch(&mut self) -> Result<(), RatchetError> {
        if !matches!(self.kem, Kem::CtSending { .. }) {
            return Err(RatchetError::BadMac);
        }
        let after = self.epoch.checked_add(1).ok_or(RatchetError::Internal)?;
        let ck = self.next_send.take().ok_or(RatchetError::Internal)?;
        self.send_chain = SendChain::new(ck);
        self.epoch = after;
        self.kem = Kem::EkUnsampled;
        Ok(())
    }
}
