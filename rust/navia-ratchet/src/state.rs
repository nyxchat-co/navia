//! The state the engine keeps in its blobs, and the sealing of those blobs.
//!
//! Account state: `ik_sk (32) || u16 count || count * (otk_sk (32) || kem_seed (64) || caps (1))`,
//! records in mint order, at most [`MAX_RECORDS`].
//!
//! Session state: tagged sections `tag (1) || u32 length || value`. `0x01` is the vodozemac
//! `SessionPickle` as JSON, `0x02` the pending KEM ciphertext with `caps_A` (present until the
//! first message of the peer arrives), `0x03` the post-quantum ratchet (`pq::Pq::encode`, always
//! present). An unknown or repeated tag, or a missing `0x01` or `0x03`, is `BadPickle`.
//!
//! Blob: `0x02 || kind ('A' or 'S') || nonce (24) || XChaCha20-Poly1305(key, nonce, state,
//! aad = the first two bytes)`, with `key = HKDF-SHA-256(pickle_key, info = "navia-ratchet/blob/v2")`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use vodozemac::olm::{Session, SessionPickle};
use zeroize::Zeroizing;

use crate::error::RatchetError;
use crate::handshake::{kem_ct_from, KEM_CT_LEN, KEM_SEED_LEN};
use crate::pq::Pq;

/// Most unused prekey records an account keeps; the oldest is dropped beyond that.
pub const MAX_RECORDS: usize = 256;

const BLOB_VERSION: u8 = 0x02;
const KIND_ACCOUNT: u8 = b'A';
const KIND_SESSION: u8 = b'S';
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const BLOB_INFO: &[u8] = b"navia-ratchet/blob/v2";

const TAG_PICKLE: u8 = 0x01;
const TAG_PENDING: u8 = 0x02;
const TAG_PQ: u8 = 0x03;

const RECORD_LEN: usize = 32 + KEM_SEED_LEN + 1;

/// One bundle's secrets: the X25519 one-time key and the ML-KEM seed live and die together.
pub(crate) struct Prekey {
    pub otk: Zeroizing<[u8; 32]>,
    pub kem_seed: Zeroizing<[u8; KEM_SEED_LEN]>,
    /// The capability byte published with this bundle.
    pub caps: u8,
}

pub(crate) struct AccountState {
    pub ik: Zeroizing<[u8; 32]>,
    pub prekeys: Vec<Prekey>,
}

impl AccountState {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(34 + self.prekeys.len() * RECORD_LEN));
        out.extend_from_slice(&*self.ik);
        out.extend_from_slice(&(self.prekeys.len() as u16).to_be_bytes());
        for record in &self.prekeys {
            out.extend_from_slice(&*record.otk);
            out.extend_from_slice(&*record.kem_seed);
            out.push(record.caps);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RatchetError> {
        let (ik, rest) = bytes
            .split_first_chunk::<32>()
            .ok_or(RatchetError::BadPickle)?;
        let (count, rest) = rest
            .split_first_chunk::<2>()
            .ok_or(RatchetError::BadPickle)?;
        let count = usize::from(u16::from_be_bytes(*count));
        if count > MAX_RECORDS || rest.len() != count * RECORD_LEN {
            return Err(RatchetError::BadPickle);
        }
        // One slot more than stored: `bundle` pushes, and a reallocation would copy the secrets
        // and free the old buffer unzeroized.
        let mut prekeys = Vec::with_capacity(count + 1);
        prekeys.extend(rest.as_chunks::<RECORD_LEN>().0.iter().map(|chunk| {
            let mut otk = Zeroizing::new([0u8; 32]);
            let mut kem_seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
            otk.copy_from_slice(&chunk[..32]);
            kem_seed.copy_from_slice(&chunk[32..32 + KEM_SEED_LEN]);
            Prekey {
                otk,
                kem_seed,
                caps: chunk[RECORD_LEN - 1],
            }
        }));
        Ok(Self {
            ik: Zeroizing::new(*ik),
            prekeys,
        })
    }
}

/// What an outbound session repeats in front of every pre-key message until a reply arrives.
pub(crate) struct Pending {
    pub caps_a: u8,
    pub kem_ct: Box<[u8; KEM_CT_LEN]>,
}

pub(crate) struct SessionState {
    pub session: Session,
    pub pending: Option<Pending>,
    pub pq: Pq,
}

impl SessionState {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, RatchetError> {
        let json = Zeroizing::new(
            serde_json::to_vec(&self.session.pickle()).map_err(|_| RatchetError::Internal)?,
        );
        let pq = self.pq.encode();
        // Three section headers of five bytes, the caps byte and the pending ciphertext: nothing
        // reallocates, so no copy of the pickle is left in a freed buffer.
        let mut out = Zeroizing::new(Vec::with_capacity(
            json.len() + pq.len() + 15 + 1 + KEM_CT_LEN,
        ));
        let capacity = out.capacity();
        section(&mut out, TAG_PICKLE, &json)?;
        if let Some(pending) = &self.pending {
            let mut value = Vec::with_capacity(1 + KEM_CT_LEN);
            value.push(pending.caps_a);
            value.extend_from_slice(&*pending.kem_ct);
            section(&mut out, TAG_PENDING, &value)?;
        }
        section(&mut out, TAG_PQ, &pq)?;
        debug_assert_eq!(out.capacity(), capacity, "the state buffer reallocated");
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, RatchetError> {
        let mut session = None;
        let mut pending = None;
        let mut pq = None;
        while !bytes.is_empty() {
            let (tag, rest) = bytes.split_first().ok_or(RatchetError::BadPickle)?;
            let (len, rest) = rest
                .split_first_chunk::<4>()
                .ok_or(RatchetError::BadPickle)?;
            let len = u32::from_be_bytes(*len) as usize;
            if rest.len() < len {
                return Err(RatchetError::BadPickle);
            }
            let (value, rest) = rest.split_at(len);
            bytes = rest;
            match *tag {
                TAG_PICKLE if session.is_none() => {
                    let pickle: SessionPickle =
                        serde_json::from_slice(value).map_err(|_| RatchetError::BadPickle)?;
                    session = Some(Session::from_pickle(pickle));
                }
                TAG_PENDING if pending.is_none() => {
                    let (caps_a, ct) = value.split_first().ok_or(RatchetError::BadPickle)?;
                    let kem_ct = kem_ct_from(ct).ok_or(RatchetError::BadPickle)?;
                    pending = Some(Pending {
                        caps_a: *caps_a,
                        kem_ct,
                    });
                }
                TAG_PQ if pq.is_none() => pq = Some(Pq::decode(value)?),
                _ => return Err(RatchetError::BadPickle),
            }
        }
        Ok(Self {
            session: session.ok_or(RatchetError::BadPickle)?,
            pending,
            pq: pq.ok_or(RatchetError::BadPickle)?,
        })
    }
}

fn section(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), RatchetError> {
    let len = u32::try_from(value.len()).map_err(|_| RatchetError::Internal)?;
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// Which kind of state a blob holds; part of the authenticated header.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Account,
    Session,
}

impl Kind {
    const fn byte(self) -> u8 {
        match self {
            Kind::Account => KIND_ACCOUNT,
            Kind::Session => KIND_SESSION,
        }
    }
}

fn cipher(pickle_key: &[u8; 32]) -> Result<XChaCha20Poly1305, RatchetError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, pickle_key)
        .expand(BLOB_INFO, &mut key[..])
        .map_err(|_| RatchetError::Internal)?;
    XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| RatchetError::Internal)
}

/// `N` random bytes from the system generator, zeroized on drop.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, RatchetError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| RatchetError::Internal)?;
    Ok(bytes)
}

pub(crate) fn seal(
    pickle_key: &[u8; 32],
    kind: Kind,
    state: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    let mut out = vec![BLOB_VERSION, kind.byte()];
    let nonce = *random::<NONCE_LEN>()?;
    out.extend_from_slice(&nonce);
    let sealed = cipher(pickle_key)?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: state,
                aad: &out[..2],
            },
        )
        .map_err(|_| RatchetError::Internal)?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub(crate) fn open(
    pickle_key: &[u8; 32],
    kind: Kind,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RatchetError> {
    if blob.len() < 2 + NONCE_LEN + TAG_LEN || blob[0] != BLOB_VERSION || blob[1] != kind.byte() {
        return Err(RatchetError::BadPickle);
    }
    let (header, rest) = blob.split_at(2);
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| RatchetError::BadPickle)?;
    let state = cipher(pickle_key)?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: sealed,
                aad: header,
            },
        )
        .map_err(|_| RatchetError::BadPickle)?;
    Ok(Zeroizing::new(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blob_relabelled_as_the_other_kind_fails_authentication() {
        let key = [3u8; 32];
        let mut blob = seal(&key, Kind::Account, b"state").unwrap();
        assert_eq!(&open(&key, Kind::Account, &blob).unwrap()[..], b"state");
        blob[1] = KIND_SESSION;
        // The header check passes; only the authenticated header (the AAD) refuses it.
        assert_eq!(
            open(&key, Kind::Session, &blob).unwrap_err(),
            RatchetError::BadPickle
        );
    }
}
