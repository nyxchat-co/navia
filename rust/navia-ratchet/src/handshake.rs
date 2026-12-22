//! The hybrid handshake: Olm's three X25519 exchanges plus one ML-KEM-768 encapsulation to a
//! one-time key, combined with HKDF-SHA-256 over the full transcript. The output seeds an
//! ordinary vodozemac Olm session.
//!
//! ```text
//! IKM  = 0xFF * 32 || DH1 || DH2 || DH3 || SS
//! salt = 0x00 * 32
//! info = "NYX-PQXDH-v2 X25519 ML-KEM-768 HKDF-SHA-256 OLM" || 0x00 || caps_A || caps_B
//!        || IK_A || IK_B || EK_A || OTK_B || SHA-256(KEK_B) || SHA-256(kem_ct)
//! OKM  = HKDF-SHA-256(salt, IKM, info, 96)
//!        root_key = OKM[0..32], chain_key = OKM[32..64], auth_key = OKM[64..96]
//! ```
//!
//! `auth_key` seeds the post-quantum ratchet (`pq`) and is not used by Olm. The `info` layout is
//! frozen with the vector file; a change is a new envelope version.

use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PublicKey};
use sha2::{Digest, Sha256};
use vodozemac::{Curve25519PublicKey, Curve25519SecretKey};
use zeroize::{Zeroize, Zeroizing};

use crate::error::RatchetError;

/// Length of an ML-KEM-768 encapsulation key.
pub const KEM_KEY_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext.
pub const KEM_CT_LEN: usize = 1088;
/// Length of the stored form of a KEM decapsulation key: the FIPS 203 seed `d || z`.
pub const KEM_SEED_LEN: usize = 64;

const INFO_PREFIX: &[u8] = b"NYX-PQXDH-v2 X25519 ML-KEM-768 HKDF-SHA-256 OLM";

/// Root and chain key of the new Olm session, and the key that seeds its post-quantum ratchet.
pub(crate) struct SessionSecrets {
    pub root_key: Zeroizing<[u8; 32]>,
    pub chain_key: Zeroizing<[u8; 32]>,
    pub auth_key: Zeroizing<[u8; 32]>,
}

/// The fresh randomness of the initiator.
pub(crate) struct InitiatorRandomness {
    /// Secret of the ephemeral X25519 key `EK_A`.
    pub ek: Zeroizing<[u8; 32]>,
    /// ML-KEM encapsulation randomness.
    pub kem: Zeroizing<[u8; 32]>,
}

/// What the initiator sends beside the pre-key message.
pub(crate) struct Initiated {
    pub secrets: SessionSecrets,
    pub ek_pub: Curve25519PublicKey,
    pub kem_ct: Box<[u8; KEM_CT_LEN]>,
}

/// The responder's keys of one prekey record.
pub(crate) struct ResponderKeys<'a> {
    pub ik: &'a Curve25519SecretKey,
    pub otk: &'a Curve25519SecretKey,
    pub kem_seed: &'a [u8; KEM_SEED_LEN],
    pub caps: u8,
}

/// The public part of a peer's bundle, as the initiator holds it.
pub(crate) struct PeerKeys<'a> {
    pub ik: Curve25519PublicKey,
    pub otk: Curve25519PublicKey,
    pub kem: &'a MlKem768PublicKey,
    pub caps: u8,
}

fn dh(
    secret: &Curve25519SecretKey,
    public: &Curve25519PublicKey,
) -> Result<Zeroizing<[u8; 32]>, RatchetError> {
    let shared = secret
        .diffie_hellman(public)
        .ok_or(RatchetError::NonContributoryKey)?;
    Ok(Zeroizing::new(shared.to_bytes()))
}

/// Everything that goes into `info` and `IKM` besides the three DH outputs and the KEM secret.
struct Transcript<'a> {
    caps_a: u8,
    caps_b: u8,
    ik_a: &'a Curve25519PublicKey,
    ik_b: &'a Curve25519PublicKey,
    ek_a: &'a Curve25519PublicKey,
    otk_b: &'a Curve25519PublicKey,
    kem_key: &'a [u8; KEM_KEY_LEN],
    kem_ct: &'a [u8; KEM_CT_LEN],
}

fn derive(
    dhs: [&[u8; 32]; 3],
    kem_secret: &[u8; 32],
    t: &Transcript<'_>,
) -> Result<SessionSecrets, RatchetError> {
    let mut ikm = Zeroizing::new([0xFFu8; 160]);
    ikm[32..64].copy_from_slice(dhs[0]);
    ikm[64..96].copy_from_slice(dhs[1]);
    ikm[96..128].copy_from_slice(dhs[2]);
    ikm[128..160].copy_from_slice(kem_secret);

    let mut info = Vec::with_capacity(INFO_PREFIX.len() + 1 + 2 + 4 * 32 + 2 * 32);
    info.extend_from_slice(INFO_PREFIX);
    info.push(0);
    info.push(t.caps_a);
    info.push(t.caps_b);
    for key in [t.ik_a, t.ik_b, t.ek_a, t.otk_b] {
        info.extend_from_slice(key.as_bytes());
    }
    info.extend_from_slice(&Sha256::digest(t.kem_key));
    info.extend_from_slice(&Sha256::digest(t.kem_ct));

    let hkdf = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm[..]);
    let mut okm = Zeroizing::new([0u8; 96]);
    hkdf.expand(&info, &mut okm[..])
        .map_err(|_| RatchetError::Internal)?;
    let mut root_key = Zeroizing::new([0u8; 32]);
    let mut chain_key = Zeroizing::new([0u8; 32]);
    let mut auth_key = Zeroizing::new([0u8; 32]);
    root_key.copy_from_slice(&okm[..32]);
    chain_key.copy_from_slice(&okm[32..64]);
    auth_key.copy_from_slice(&okm[64..]);
    Ok(SessionSecrets {
        root_key,
        chain_key,
        auth_key,
    })
}

/// Checks the length and the FIPS 203 modulus check of a peer's encapsulation key.
pub(crate) fn parse_kem_key(bytes: &[u8]) -> Result<MlKem768PublicKey, RatchetError> {
    let key = MlKem768PublicKey::try_from(bytes).map_err(|_| RatchetError::Malformed)?;
    if mlkem768::validate_public_key(&key) {
        Ok(key)
    } else {
        Err(RatchetError::Malformed)
    }
}

/// The encapsulation key for a stored seed.
pub(crate) fn kem_public_key(seed: &[u8; KEM_SEED_LEN]) -> MlKem768PublicKey {
    let (mut sk, pk) = mlkem768::generate_key_pair(*seed).into_parts();
    sk[0..].zeroize();
    pk
}

/// A ciphertext of exactly [`KEM_CT_LEN`] bytes, or `None`.
pub(crate) fn kem_ct_from(bytes: &[u8]) -> Option<Box<[u8; KEM_CT_LEN]>> {
    Some(Box::new(bytes.try_into().ok()?))
}

/// Alice's side: three X25519 exchanges, one encapsulation, one KDF.
pub(crate) fn initiate(
    ik: &Curve25519SecretKey,
    peer: &PeerKeys<'_>,
    caps_a: u8,
    randomness: &InitiatorRandomness,
) -> Result<Initiated, RatchetError> {
    let ek = Curve25519SecretKey::from_slice(&randomness.ek);
    let ek_pub = Curve25519PublicKey::from(&ek);
    let ik_pub = Curve25519PublicKey::from(ik);

    let dh1 = dh(ik, &peer.otk)?;
    let dh2 = dh(&ek, &peer.ik)?;
    let dh3 = dh(&ek, &peer.otk)?;
    let (ct, ss) = mlkem768::encapsulate(peer.kem, *randomness.kem);
    let ss = Zeroizing::new(ss);
    let kem_ct = Box::new(*ct.as_slice());

    let secrets = derive(
        [&dh1, &dh2, &dh3],
        &ss,
        &Transcript {
            caps_a,
            caps_b: peer.caps,
            ik_a: &ik_pub,
            ik_b: &peer.ik,
            ek_a: &ek_pub,
            otk_b: &peer.otk,
            kem_key: peer.kem.as_slice(),
            kem_ct: &kem_ct,
        },
    )?;
    Ok(Initiated {
        secrets,
        ek_pub,
        kem_ct,
    })
}

/// Bob's side: the same three exchanges from the other end, one decapsulation, one KDF.
/// Decapsulation never fails: a wrong ciphertext gives different keys and a bad MAC later.
pub(crate) fn respond(
    keys: &ResponderKeys<'_>,
    ik_a: &Curve25519PublicKey,
    ek_a: &Curve25519PublicKey,
    caps_a: u8,
    kem_ct: &[u8; KEM_CT_LEN],
) -> Result<SessionSecrets, RatchetError> {
    let ik_b = Curve25519PublicKey::from(keys.ik);
    let otk_b = Curve25519PublicKey::from(keys.otk);

    let dh1 = dh(keys.otk, ik_a)?;
    let dh2 = dh(keys.ik, ek_a)?;
    let dh3 = dh(keys.otk, ek_a)?;

    let (mut sk, pk) = mlkem768::generate_key_pair(*keys.kem_seed).into_parts();
    let ss = Zeroizing::new(mlkem768::decapsulate(
        &sk,
        &MlKem768Ciphertext::from(kem_ct),
    ));
    sk[0..].zeroize();

    derive(
        [&dh1, &dh2, &dh3],
        &ss,
        &Transcript {
            caps_a,
            caps_b: keys.caps,
            ik_a,
            ik_b: &ik_b,
            ek_a,
            otk_b: &otk_b,
            kem_key: pk.as_slice(),
            kem_ct,
        },
    )
}

#[cfg(test)]
mod tests {
    use vodozemac::olm::{Session, SessionConfig, SessionKeys};

    use super::*;

    const IK_A: [u8; 32] = [0x11; 32];
    const IK_B: [u8; 32] = [0x22; 32];
    const EK: [u8; 32] = [0x33; 32];
    const OTK: [u8; 32] = [0x44; 32];
    const SEED: [u8; KEM_SEED_LEN] = [0x55; KEM_SEED_LEN];
    const ENC: [u8; 32] = [0x66; 32];

    /// Both sides, and the session built from them, equal a straight-line HKDF, and one fixed
    /// input gives the pinned bytes.
    #[test]
    fn kdf_known_answer() {
        for (caps_a, caps_b) in [(0u8, 0u8), (1, 0), (0, 0x81), (0xFF, 0xFF)] {
            let ik_a = Curve25519SecretKey::from_slice(&IK_A);
            let ik_b = Curve25519SecretKey::from_slice(&IK_B);
            let otk = Curve25519SecretKey::from_slice(&OTK);
            let kem_pk = kem_public_key(&SEED);
            let randomness = InitiatorRandomness {
                ek: Zeroizing::new(EK),
                kem: Zeroizing::new(ENC),
            };
            let peer = PeerKeys {
                ik: Curve25519PublicKey::from(&ik_b),
                otk: Curve25519PublicKey::from(&otk),
                kem: &kem_pk,
                caps: caps_b,
            };
            let init = initiate(&ik_a, &peer, caps_a, &randomness).unwrap();
            let resp = respond(
                &ResponderKeys {
                    ik: &ik_b,
                    otk: &otk,
                    kem_seed: &SEED,
                    caps: caps_b,
                },
                &Curve25519PublicKey::from(&ik_a),
                &init.ek_pub,
                caps_a,
                &init.kem_ct,
            )
            .unwrap();

            // The reference, written out from the specification with nothing shared.
            let ek = Curve25519SecretKey::from_slice(&EK);
            let ik_a_pub = Curve25519PublicKey::from(&ik_a);
            let ek_pub = Curve25519PublicKey::from(&ek);
            let (ct, ss) = mlkem768::encapsulate(&kem_pk, ENC);
            let mut ikm = vec![0xFFu8; 32];
            for (secret, public) in [(&ik_a, &peer.otk), (&ek, &peer.ik), (&ek, &peer.otk)] {
                ikm.extend_from_slice(&secret.diffie_hellman(public).unwrap().to_bytes());
            }
            ikm.extend_from_slice(&ss);
            assert_eq!(ikm.len(), 160);
            let mut info = b"NYX-PQXDH-v2 X25519 ML-KEM-768 HKDF-SHA-256 OLM\0".to_vec();
            info.extend_from_slice(&[caps_a, caps_b]);
            for key in [&ik_a_pub, &peer.ik, &ek_pub, &peer.otk] {
                info.extend_from_slice(&key.to_bytes());
            }
            info.extend_from_slice(&Sha256::digest(kem_pk.as_slice()));
            info.extend_from_slice(&Sha256::digest(ct.as_slice()));
            let mut okm = [0u8; 96];
            Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm)
                .expand(&info, &mut okm)
                .unwrap();

            if (caps_a, caps_b) == (0, 0) {
                let pinned: String = okm.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(
                    pinned,
                    "f7cf1738cb507a6f4b47b5af07fc436f656309c791c01fcf55460020ac5af01d\
                     b668f9f2fb47a5542e72a47750732edda280589ae98dc243f9776417634efd32\
                     20d3ff9de4c1bc031e3dbe51dab58a4410b9022382d907888052154852234335"
                );
            }
            assert_eq!(init.secrets.root_key[..], okm[..32]);
            assert_eq!(init.secrets.chain_key[..], okm[32..64]);
            assert_eq!(init.secrets.auth_key[..], okm[64..]);
            assert_eq!(resp.root_key[..], okm[..32]);
            assert_eq!(resp.chain_key[..], okm[32..64]);
            assert_eq!(resp.auth_key[..], okm[64..]);
            assert_eq!(init.kem_ct[..], ct.as_slice()[..]);

            // vodozemac keeps the material verbatim in the active sender chain.
            let keys = SessionKeys {
                identity_key: ik_a_pub,
                base_key: ek_pub,
                one_time_key: peer.otk,
            };
            let session = Session::from_root_key_material(
                SessionConfig::version_2(),
                keys,
                &init.secrets.root_key,
                &init.secrets.chain_key,
                &[9u8; 32],
            );
            let state = session.active_sending_state().unwrap();
            assert_eq!(state.root_key[..], okm[..32]);
            assert_eq!(state.chain_key[..], okm[32..64]);
        }
    }

    /// Each caps byte changes the result.
    #[test]
    fn each_caps_byte_changes_the_keys() {
        let ik_a = Curve25519SecretKey::from_slice(&IK_A);
        let ik_b = Curve25519SecretKey::from_slice(&IK_B);
        let otk = Curve25519SecretKey::from_slice(&OTK);
        let kem_pk = kem_public_key(&SEED);
        let randomness = InitiatorRandomness {
            ek: Zeroizing::new(EK),
            kem: Zeroizing::new(ENC),
        };
        let peer = |caps| PeerKeys {
            ik: Curve25519PublicKey::from(&ik_b),
            otk: Curve25519PublicKey::from(&otk),
            kem: &kem_pk,
            caps,
        };
        let base = initiate(&ik_a, &peer(0), 0, &randomness).unwrap();
        let other_caps_b = initiate(&ik_a, &peer(1), 0, &randomness).unwrap();
        let other_caps_a = initiate(&ik_a, &peer(0), 1, &randomness).unwrap();
        assert_ne!(base.secrets.root_key[..], other_caps_b.secrets.root_key[..]);
        assert_ne!(base.secrets.root_key[..], other_caps_a.secrets.root_key[..]);
    }
}
