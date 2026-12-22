use std::collections::HashSet;
use std::sync::OnceLock;

use hmac::{Hmac, KeyInit, Mac};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

use super::kem::{epoch_schedule, object_mac, Kem, CT_LABEL, EK_LABEL};
use super::*;
use crate::handshake::{KEM_CT_LEN, KEM_KEY_LEN};

const AUTH: [u8; 32] = [0x66; 32];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// RFC 5869 from HMAC alone.
fn reference_hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac256(salt.unwrap_or(&[0u8; 32]), ikm);
    let mut out = Vec::new();
    let mut block = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut data = block.clone();
        data.extend_from_slice(info);
        data.push(counter);
        block = hmac256(&prk, &data).to_vec();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(len);
    out
}

fn reference_message_keys(ck: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let step = reference_hkdf(None, ck, b"NYX-SPQR-v3 chain", 64);
    let keys = reference_hkdf(None, &step[32..], b"NYX-SPQR-v3 message", 64);
    (step[..32].to_vec(), keys)
}

#[test]
fn key_schedule_known_answers() {
    let (ek, ct) = ([0x33u8; KEM_KEY_LEN], [0x44u8; KEM_CT_LEN]);

    let k2 = reference_hkdf(None, &AUTH, b"NYX-SPQR-v3 init", 128);
    assert_eq!(k2, hex("b3998fa9882edd0bde5b2cb8f6a698d38d107e158ed747f78cd85f6b1f253bf23fb98bcbf6d1e8e172337a9576a3dd20d9f90c8b0fd1681663b25e7a9db78b9d6a75e8f2e63d0e168b165aee85587caba2c5ddabef6947d534db222888136cfe46a9cdd32e0eab9ba36dad663329a293919b9af6175e33ee1337246ea76e6950"));
    let mut initiator = Pq::new(Role::Initiator, &AUTH).unwrap();
    let mut responder = Pq::new(Role::Responder, &AUTH).unwrap();
    assert_eq!(initiator.root[..], k2[..32]);
    assert_eq!(initiator.mac[..], k2[32..64]);
    assert_eq!(responder.root[..], k2[..32]);
    let (header, keys) = initiator.send(0, &mut stream(1)).unwrap();
    assert_eq!((header.epoch, header.n), (0, 0));
    let (_, expected) = reference_message_keys(&k2[64..96]);
    assert_eq!(keys.aead[..], expected[..32]);
    assert_eq!(keys.tag[..], expected[32..]);
    let opened = responder.open(0, 0).unwrap();
    assert_eq!(opened.aead[..], keys.aead[..]);
    let (header, keys) = responder.send(0, &mut stream(2)).unwrap();
    assert_eq!(header.epoch, 0);
    let (_, expected) = reference_message_keys(&k2[96..]);
    assert_eq!(keys.aead[..], expected[..32]);
    assert_eq!(initiator.open(0, 0).unwrap().tag[..], keys.tag[..]);

    let mut info = b"NYX-SPQR-v3 epoch\x00".to_vec();
    info.extend_from_slice(&7u32.to_be_bytes());
    info.extend_from_slice(&Sha256::digest(ek));
    info.extend_from_slice(&Sha256::digest(ct));
    let k3 = reference_hkdf(Some(&[0x11; 32]), &[0x22; 32], &info, 128);
    assert_eq!(k3, hex("903776a364b07ea054f2aae2b0f83c6227712f59094c7821a2f197679937849cfd0672bea6b45a8245ca5140def7b7638228ec47bc7faecdb92d3c03ccf5d0994351d2aab0a681fd15c492077b4dfba7c2209e6dc34c9d122b8fd0983f8d47784719748d65c2bd0de64c63ba4b5081f89ae18e5aa4082dd16f3497291704a246"));
    let as_initiator =
        epoch_schedule(&[0x11; 32], &[0x22; 32], 7, &ek, &ct, Role::Initiator).unwrap();
    assert_eq!(as_initiator.root[..], k3[..32]);
    assert_eq!(as_initiator.mac[..], k3[32..64]);
    assert_eq!(as_initiator.send[..], k3[64..96]);
    assert_eq!(as_initiator.recv[..], k3[96..]);
    let as_responder =
        epoch_schedule(&[0x11; 32], &[0x22; 32], 7, &ek, &ct, Role::Responder).unwrap();
    assert_eq!(as_responder.send[..], k3[96..]);
    assert_eq!(as_responder.recv[..], k3[64..96]);

    let k4 = reference_hkdf(None, &[0x77; 32], b"NYX-SPQR-v3 chain", 64);
    assert_eq!(k4, hex("c0d609d65563aca781b87cf0a20c9f632abaafad3bfb5a6c354934f0df6e27d126565b6c98c6b138eefcbf9dbc61c94bc97c77e1fd6bfdbf5ac7bf097f9abc88"));
    let k5 = reference_hkdf(None, &[0x88; 32], b"NYX-SPQR-v3 message", 64);
    assert_eq!(k5, hex("877f68da2baaf0b578d61c6d3e9ceceec53026e96471c4b363637f3ebe2265507e4a17ee4bd527732b2caa6787cb4deb247e984bf0833bec47c10b0f7002a5b6"));
    let mut chain = SendChain::new(Zeroizing::new([0x77; 32]));
    let pinned = [
        "b94293c70f854d687eee105c20b8d246ab60a58de0991fa757af548c9e3e78ccdf715d02283423ef5e3da62ecc15a6bee72c4efa27a418d62f8c533dcd6c5f01",
        "a050333bb0521bf46ae06c1bfe9d7a58bb5ccd3e17768dfe5b6cd7d3bb4348497a97d20ffb0cd7794818e67337c094f91e4521d75d826687e1ec04064d9e104f",
    ];
    let mut ck = vec![0x77u8; 32];
    for (n, pin) in (0u32..).zip(pinned) {
        let (index, keys) = chain.next().unwrap();
        let (next, expected) = reference_message_keys(&ck);
        ck = next;
        assert_eq!(index, n);
        assert_eq!(expected, hex(pin));
        assert_eq!(keys.aead[..], expected[..32]);
        assert_eq!(keys.tag[..], expected[32..]);
    }

    let m1 = object_mac(&[0x55; 32], EK_LABEL, 7, &ek)
        .unwrap()
        .finalize()
        .into_bytes();
    let mut data = b"NYX-SPQR-v3 ek\x00\x00\x00\x00\x07".to_vec();
    data.extend_from_slice(&ek);
    assert_eq!(m1[..], hmac256(&[0x55; 32], &data));
    assert_eq!(
        m1[..],
        hex("5aa130b675f0f5a2e4aa9944f98aa1ce6396ff8f60b80306ba4c330496d94a7e")
    );
    let m2 = object_mac(&[0x99; 32], CT_LABEL, 7, &ct)
        .unwrap()
        .finalize()
        .into_bytes();
    let mut data = b"NYX-SPQR-v3 ct\x00\x00\x00\x00\x07".to_vec();
    data.extend_from_slice(&ct);
    assert_eq!(m2[..], hmac256(&[0x99; 32], &data));
    assert_eq!(
        m2[..],
        hex("36a5247a30326bdd9f0445e99d5f6e58ca1bff3192a017a6147411d28016e135")
    );

    let keys = MessageKeys {
        aead: Zeroizing::new([0; 32]),
        tag: Zeroizing::new([0xAA; 32]),
    };
    let envelope: Vec<u8> = (0..200u8).collect();
    let m3 = keys.tag_of(&envelope).unwrap();
    assert_eq!(m3[..], hmac256(&[0xAA; 32], &envelope));
    assert_eq!(
        m3[..],
        hex("d2430a1709c8d994e1e26bbfa7e90690df825310173c5168f765b1b3102f4d5c")
    );
    assert!(keys.verify_tag(&envelope, &m3).unwrap());
    assert!(!keys.verify_tag(&envelope[1..], &m3).unwrap());
    assert!(!keys.verify_tag(&envelope, &m3[..31]).unwrap());
}

type Rng = Box<dyn FnMut(&mut [u8]) -> Result<(), RatchetError>>;

/// Fixed randomness: the SHA-256 of a label and a counter.
fn stream(label: u8) -> Rng {
    let mut counter = 0u64;
    Box::new(move |buf| {
        for block in buf.chunks_mut(32) {
            counter += 1;
            let mut hasher = Sha256::new();
            hasher.update([label]);
            hasher.update(counter.to_be_bytes());
            block.copy_from_slice(&hasher.finalize()[..block.len()]);
        }
        Ok(())
    })
}

#[derive(Clone)]
struct Frame {
    header: Header,
    keys: MessageKeys,
}

struct Side {
    pq: Pq,
    rng: Rng,
}

impl Side {
    fn new(role: Role, label: u8) -> Self {
        Self {
            pq: Pq::new(role, &AUTH).unwrap(),
            rng: stream(label),
        }
    }

    fn send(&mut self, len: usize) -> Frame {
        let (header, keys) = self.pq.send(len, &mut *self.rng).unwrap();
        Frame { header, keys }
    }

    /// What a receiver does with a frame that passed the outer layers: parse the header off
    /// the wire, spend the key, apply the part.
    fn receive(&mut self, frame: &Frame) -> Result<(), RatchetError> {
        let wire = frame.header.encode();
        let (header, rest) = Header::parse(&wire).unwrap();
        assert!(rest.is_empty());
        let keys = self.pq.open(header.epoch, header.n)?;
        assert_eq!(keys.aead[..], frame.keys.aead[..]);
        assert_eq!(keys.tag[..], frame.keys.tag[..]);
        self.pq.absorb(header.epoch, &header.part)
    }

    fn epoch(&self) -> u32 {
        self.pq.completed_epochs()
    }
}

fn pair() -> (Side, Side) {
    (Side::new(Role::Initiator, 1), Side::new(Role::Responder, 2))
}

fn run_len(part: &Part) -> Option<usize> {
    match part {
        Part::None => None,
        Part::Ek(run) | Part::Ct(run) => Some(run.chunks.len()),
    }
}

/// One epoch of short frames: key, ciphertext, the first frame under the new epoch.
fn run_epoch(key: &mut Side, ct: &mut Side) {
    let epoch = key.pq.epoch;
    assert!(matches!(key.pq.kem, Kem::EkUnsampled));
    assert!(matches!(ct.pq.kem, Kem::EkReceiving { .. }));

    let frame = key.send(0);
    assert!(matches!(key.pq.kem, Kem::EkSending { .. }));
    assert_eq!(
        (frame.header.epoch, run_len(&frame.header.part)),
        (epoch - 1, Some(38))
    );
    assert!(matches!(frame.header.part, Part::Ek(_)));
    ct.receive(&frame).unwrap();
    assert!(matches!(ct.pq.kem, Kem::EkReceived { .. }));

    let frame = ct.send(0);
    assert!(matches!(ct.pq.kem, Kem::CtSending { .. }));
    assert_eq!(
        (frame.header.epoch, run_len(&frame.header.part)),
        (epoch - 1, Some(35))
    );
    assert!(matches!(frame.header.part, Part::Ct(_)));
    key.receive(&frame).unwrap();
    assert!(matches!(key.pq.kem, Kem::EkReceiving { .. }));
    assert_eq!(key.pq.epoch, epoch + 1);
    assert_eq!(ct.pq.epoch, epoch);

    let frame = key.send(0);
    assert_eq!(
        (frame.header.epoch, frame.header.part.clone()),
        (epoch, Part::None)
    );
    ct.receive(&frame).unwrap();
    assert!(matches!(ct.pq.kem, Kem::EkUnsampled));
    assert_eq!(ct.pq.epoch, epoch + 1);
    assert_eq!(key.pq.root[..], ct.pq.root[..]);
    assert_eq!(key.pq.mac[..], ct.pq.mac[..]);
}

#[test]
fn three_epochs_with_fixed_randomness() {
    let (mut a, mut b) = pair();
    let roots = reference_roots();
    run_epoch(&mut b, &mut a);
    assert_eq!(
        (a.pq.root[..].to_vec(), b.pq.root[..].to_vec()),
        (roots[0].clone(), roots[0].clone())
    );
    run_epoch(&mut a, &mut b);
    assert_eq!(a.epoch(), 2);
    assert_eq!(
        (a.pq.root[..].to_vec(), b.pq.root[..].to_vec()),
        (roots[1].clone(), roots[1].clone())
    );
    run_epoch(&mut b, &mut a);
    assert_eq!((a.epoch(), b.epoch()), (3, 3));
    assert_eq!(
        (a.pq.root[..].to_vec(), b.pq.root[..].to_vec()),
        (roots[2].clone(), roots[2].clone())
    );
}

fn draw<const N: usize>(rng: &mut Rng) -> [u8; N] {
    let mut out = [0u8; N];
    rng(&mut out).unwrap();
    out
}

/// `root_1 .. root_3` of the three epochs `three_epochs_with_fixed_randomness` runs, from the
/// same random bytes: key pairs and encapsulations by RustCrypto's ML-KEM, the schedule by the
/// reference HKDF. Draw order: the initiator encapsulates in epoch 1, keys epoch 2 and
/// encapsulates in epoch 3; the responder keys epochs 1 and 3 and encapsulates in epoch 2.
fn reference_roots() -> Vec<Vec<u8>> {
    use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};

    let (mut initiator, mut responder) = (stream(1), stream(2));
    let (enc1, seed2, enc3) = (
        draw::<32>(&mut initiator),
        draw::<64>(&mut initiator),
        draw::<32>(&mut initiator),
    );
    let (seed1, enc2, seed3) = (
        draw::<64>(&mut responder),
        draw::<32>(&mut responder),
        draw::<64>(&mut responder),
    );
    let mut root = reference_hkdf(None, &AUTH, b"NYX-SPQR-v3 init", 128)[..32].to_vec();
    let mut roots = Vec::new();
    for (epoch, seed, randomness) in [(1u32, seed1, enc1), (2, seed2, enc2), (3, seed3, enc3)] {
        let d: [u8; 32] = seed[..32].try_into().unwrap();
        let z: [u8; 32] = seed[32..].try_into().unwrap();
        let (_, key) = MlKem768::generate_deterministic(&d.into(), &z.into());
        let (ct, shared) = key.encapsulate_deterministic(&randomness.into()).unwrap();
        let mut info = b"NYX-SPQR-v3 epoch\x00".to_vec();
        info.extend_from_slice(&epoch.to_be_bytes());
        info.extend_from_slice(&Sha256::digest(key.as_bytes()));
        info.extend_from_slice(&Sha256::digest(ct));
        root = reference_hkdf(Some(&root), &shared, &info, 128)[..32].to_vec();
        roots.push(root.clone());
    }
    roots
}

#[test]
fn a_frame_from_before_the_epoch_change_still_opens() {
    let (mut a, mut b) = pair();
    let early = a.send(0);
    let frame = b.send(0);
    a.receive(&frame).unwrap();
    let frame = a.send(0);
    b.receive(&frame).unwrap();
    let frame = b.send(0);
    a.receive(&frame).unwrap();
    b.receive(&early).unwrap();
    assert_eq!((a.epoch(), b.epoch()), (1, 1));
}

#[derive(Debug, Clone)]
enum Op {
    Send { a: bool, len: usize },
    Deliver { to_a: bool, pick: usize },
    Drop { to_a: bool, pick: usize },
    Duplicate { to_a: bool, pick: usize },
}

fn op() -> impl Strategy<Value = Op> {
    let len = prop::sample::select(vec![0usize, 64, 320, 1500, 2500]);
    prop_oneof![
        4 => (any::<bool>(), len).prop_map(|(a, len)| Op::Send { a, len }),
        4 => (any::<bool>(), 0..64usize).prop_map(|(to_a, pick)| Op::Deliver { to_a, pick }),
        1 => (any::<bool>(), 0..64usize).prop_map(|(to_a, pick)| Op::Drop { to_a, pick }),
        1 => (any::<bool>(), 0..64usize).prop_map(|(to_a, pick)| Op::Duplicate { to_a, pick }),
    ]
}

/// Two sides and the frames between them, each delivered at most once per key.
struct Net {
    a: Side,
    b: Side,
    to_a: Vec<Frame>,
    to_b: Vec<Frame>,
    log_a: Vec<Frame>,
    log_b: Vec<Frame>,
    seen_a: HashSet<(u32, u32)>,
    seen_b: HashSet<(u32, u32)>,
}

impl Net {
    fn new() -> Self {
        let (a, b) = pair();
        Self {
            a,
            b,
            to_a: Vec::new(),
            to_b: Vec::new(),
            log_a: Vec::new(),
            log_b: Vec::new(),
            seen_a: HashSet::new(),
            seen_b: HashSet::new(),
        }
    }

    fn apply(&mut self, op: &Op) {
        match *op {
            Op::Send { a, len } => {
                if a {
                    let frame = self.a.send(len);
                    self.to_b.push(frame);
                } else {
                    let frame = self.b.send(len);
                    self.to_a.push(frame);
                }
            }
            Op::Deliver { to_a, pick } => {
                let queue = if to_a { &mut self.to_a } else { &mut self.to_b };
                if queue.is_empty() {
                    return;
                }
                let at = pick % queue.len().min(41);
                let frame = queue.remove(at);
                let (side, seen, log) = if to_a {
                    (&mut self.a, &mut self.seen_a, &mut self.log_a)
                } else {
                    (&mut self.b, &mut self.seen_b, &mut self.log_b)
                };
                let key = (frame.header.epoch, frame.header.n);
                let first = seen.insert(key);
                match side.receive(&frame) {
                    Ok(()) => {
                        assert!(first, "a replay was accepted");
                        assert_eq!(
                            side.pq.open(key.0, key.1).err(),
                            Some(RatchetError::Duplicate)
                        );
                    }
                    Err(e) => assert_eq!(e, RatchetError::Duplicate),
                }
                log.push(frame);
            }
            Op::Drop { to_a, pick } => {
                let queue = if to_a { &mut self.to_a } else { &mut self.to_b };
                if !queue.is_empty() {
                    let at = pick % queue.len();
                    queue.remove(at);
                }
            }
            Op::Duplicate { to_a, pick } => {
                let (queue, log) = if to_a {
                    (&mut self.to_a, &self.log_a)
                } else {
                    (&mut self.to_b, &self.log_b)
                };
                let total = queue.len() + log.len();
                if total > 0 {
                    let at = pick % total;
                    let frame = queue.iter().chain(log).nth(at).cloned();
                    queue.extend(frame);
                }
            }
        }
    }

    fn check(&mut self) {
        assert!(self.a.epoch().abs_diff(self.b.epoch()) <= 1);
        for side in [&mut self.a, &mut self.b] {
            let bytes = side.pq.encode();
            assert!(bytes.len() <= MAX_ENCODED);
            side.pq = Pq::decode(&bytes).unwrap();
            assert_eq!(*side.pq.encode(), *bytes);
        }
    }
}

proptest! {
    #[test]
    fn model_under_loss_reorder_and_duplication(
        ops in prop::collection::vec(op(), 1..80),
        a_first in any::<bool>(),
    ) {
        let mut net = Net::new();
        for op in &ops {
            net.apply(op);
            net.check();
        }
        let (a0, b0) = (net.a.epoch(), net.b.epoch());
        for i in 0..8 {
            if (i % 2 == 0) == a_first {
                let frame = net.a.send(100);
                net.b.receive(&frame).unwrap();
            } else {
                let frame = net.b.send(100);
                net.a.receive(&frame).unwrap();
            }
        }
        net.check();
        prop_assert!(net.a.epoch() >= a0 + 2, "{} -> {}", a0, net.a.epoch());
        prop_assert!(net.b.epoch() >= b0 + 2, "{} -> {}", b0, net.b.epoch());
    }
}

#[test]
fn a_leaked_state_does_not_follow_two_completed_epochs() {
    for before_leak in 0..16 {
        let (mut a, mut b) = pair();
        for i in 0..before_leak {
            if i % 2 == 0 {
                let frame = b.send(0);
                a.receive(&frame).unwrap();
            } else {
                let frame = a.send(0);
                b.receive(&frame).unwrap();
            }
        }
        let mut thief = a.pq.clone();
        let leaked = a.epoch();

        while a.epoch() < leaked + 2 || b.epoch() < leaked + 2 {
            let frame = b.send(0);
            a.receive(&frame).unwrap();
            follow(&mut thief, &frame);
            let frame = a.send(0);
            b.receive(&frame).unwrap();
        }
        assert_ne!(
            thief.root[..],
            a.pq.root[..],
            "leak after {before_leak} frames"
        );
        assert_ne!(thief.mac[..], a.pq.mac[..]);
        for _ in 0..4 {
            let frame = b.send(0);
            assert!(
                thief.open(frame.header.epoch, frame.header.n).is_err(),
                "leak after {before_leak} frames"
            );
            a.receive(&frame).unwrap();
            let frame = a.send(0);
            b.receive(&frame).unwrap();
        }
    }
}

#[test]
fn open_follows_the_window_rules() {
    let (mut a, mut b) = pair();
    let frames: Vec<Frame> = (0..2062).map(|_| a.send(0)).collect();

    b.receive(&frames[59]).unwrap();
    b.receive(&frames[19]).unwrap();
    assert_eq!(b.receive(&frames[18]), Err(RatchetError::Duplicate));
    assert_eq!(b.receive(&frames[19]), Err(RatchetError::Duplicate));

    let before = b.pq.encode();
    assert_eq!(b.receive(&frames[2061]), Err(RatchetError::Gap));
    assert_eq!(*b.pq.encode(), *before);
    b.receive(&frames[2060]).unwrap();

    assert_eq!(b.pq.open(1, 0).err(), Some(RatchetError::Gap));
    for i in 0..7 {
        let (key, ct) = if i % 2 == 0 {
            (&mut b, &mut a)
        } else {
            (&mut a, &mut b)
        };
        run_epoch(key, ct);
    }
    assert_eq!(b.pq.open(0, 0).err(), Some(RatchetError::Duplicate));
    assert!(b.pq.recv_chains.len() <= 6);
}

fn follow(thief: &mut Pq, frame: &Frame) {
    if thief.open(frame.header.epoch, frame.header.n).is_ok() {
        let _ = thief.absorb(frame.header.epoch, &frame.header.part);
    }
}

fn refused(pq: &mut Pq, epoch: u32, part: Part) {
    let before = pq.encode();
    assert_eq!(pq.absorb(epoch, &part), Err(RatchetError::BadMac));
    assert_eq!(*pq.encode(), *before);
}

fn run(start: u8) -> Run {
    Run {
        start,
        chunks: vec![[7; CHUNK]; 3],
    }
}

fn flipped(part: &Part) -> Part {
    let mut part = part.clone();
    if let Part::Ek(run) | Part::Ct(run) = &mut part {
        run.chunks[0][0] ^= 1;
    }
    part
}

#[test]
fn parts_the_state_cannot_take_are_refused_and_change_nothing() {
    let (mut a, mut b) = pair();
    refused(&mut b.pq, 0, Part::Ek(run(0)));
    refused(&mut b.pq, 0, Part::Ct(run(0)));
    refused(&mut b.pq, 1, Part::Ek(run(0)));
    refused(&mut b.pq, 1, Part::None);
    refused(&mut a.pq, 0, Part::Ct(run(0)));
    refused(&mut a.pq, 1, Part::Ek(run(0)));
    refused(&mut a.pq, 2, Part::None);

    let key = b.send(0);
    refused(&mut b.pq, 0, Part::Ek(run(0)));
    refused(&mut b.pq, 1, Part::Ct(run(0)));
    refused(&mut a.pq, 0, flipped(&key.header.part));
    a.receive(&key).unwrap();

    let ct = a.send(0);
    refused(&mut a.pq, 1, Part::Ek(run(0)));
    refused(&mut a.pq, 0, Part::Ct(run(0)));
    refused(&mut b.pq, 0, flipped(&ct.header.part));
    b.receive(&ct).unwrap();
    assert_eq!(b.epoch(), 1);
}

#[test]
fn late_chunks_of_a_finished_epoch_are_ignored() {
    let (mut a, mut b) = pair();
    let key = b.send(0);
    a.receive(&key).unwrap();
    let ct = a.send(0);
    b.receive(&ct).unwrap();
    let before = a.pq.encode();
    a.pq.absorb(0, &key.header.part).unwrap();
    assert_eq!(*a.pq.encode(), *before);
    let before = b.pq.encode();
    b.pq.absorb(0, &ct.header.part).unwrap();
    assert_eq!(*b.pq.encode(), *before);
    b.pq.absorb(0, &Part::None).unwrap();
}

fn states() -> &'static [Vec<u8>] {
    static STATES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    STATES.get_or_init(build_states)
}

fn build_states() -> Vec<Vec<u8>> {
    let (mut a, mut b) = pair();
    let mut out = vec![a.pq.encode().to_vec(), b.pq.encode().to_vec()];
    for (first, second) in [(0, 1), (1, 0), (0, 1)] {
        let sides = [&mut a, &mut b];
        for i in [first, second, first, second, first, second] {
            let frame = sides[i].send(i * 1500);
            sides[1 - i].receive(&frame).unwrap();
            out.push(sides[0].pq.encode().to_vec());
            out.push(sides[1].pq.encode().to_vec());
        }
    }
    out
}

fn any_part() -> impl Strategy<Value = Part> {
    let chunks = |most: usize| {
        (
            any::<u8>(),
            prop::collection::vec(any::<[u8; CHUNK]>(), 1..=most),
        )
            .prop_map(|(start, chunks)| Run { start, chunks })
    };
    prop_oneof![
        Just(Part::None),
        chunks(38).prop_map(Part::Ek),
        chunks(35).prop_map(Part::Ct),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..3000)) {
        let _ = Pq::decode(&bytes);
        let _ = Header::parse(&bytes);
    }

    #[test]
    fn a_state_that_decodes_encodes_to_the_same_bytes(
        pick in any::<prop::sample::Index>(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        cut in prop::option::of(any::<prop::sample::Index>()),
    ) {
        let all = states();
        let mut bytes = all[pick.index(all.len())].clone();
        for (at, value) in edits {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut.index(bytes.len() + 1));
        }
        if let Ok(pq) = Pq::decode(&bytes) {
            prop_assert_eq!(&*pq.encode(), &bytes);
        }
    }

    #[test]
    fn a_header_parses_back_with_what_follows(
        epoch in any::<u32>(),
        n in any::<u32>(),
        part in any_part(),
        tail in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let header = Header { epoch, n, part };
        let mut bytes = header.encode();
        bytes.extend_from_slice(&tail);
        let (parsed, rest) = Header::parse(&bytes).unwrap();
        prop_assert_eq!(parsed, header);
        prop_assert_eq!(rest, &tail[..]);
    }
}

#[test]
fn a_state_without_its_parts_is_a_bad_pickle() {
    let state = states()[0].clone();
    for len in 0..state.len() {
        assert_eq!(
            Pq::decode(&state[..len]).err(),
            Some(RatchetError::BadPickle)
        );
    }
    let mut trailing = state.clone();
    trailing.push(0);
    assert_eq!(Pq::decode(&trailing).err(), Some(RatchetError::BadPickle));
}
