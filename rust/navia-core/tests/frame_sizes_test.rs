//! What a frame's length tells: one length per rung of navia-didcomm's ladder, whatever the frame
//! carries.
//!
//! Between one fixed pair of DIDs, 2 000 messages of every kind the app sends (ratchet `msg`
//! bodies made by the real `RatchetEngine`: pre-key and normal Olm messages at chain index 0, 127,
//! 128 and 20 000; `init` with every reason; a whistle `open`; the self-probe trust-ping; basic
//! messages) are packed with `pack_routed` and `pack_direct`. For each message the rung is worked
//! out here from the length of its serialisation (the ladder is written out again below, it
//! shares no code with navia-didcomm), and the test asserts that
//!
//! - every message of one rung gives the same frame length, the same delivery length (the frame
//!   the mediator passes on: the forward's one attachment) and the same direct length, and
//! - those lengths are the ones of `fixtures/frame_sizes.json`, which navia-wasm's
//!   `tests/frame_sizes.rs` compares its own packer to, so the two packers agree rung by rung.
//!
//! `tests/fixtures/frame_sizes.json` is written by the ignored `generate_golden`; run it only on
//! purpose, as the lengths change with the DIDs' shape, the envelope or the ladder.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use futures::executor::block_on;
use navia_core::ffi::ratchet::{ratchet_is_pre_key, RatchetEngine};
use navia_core::ffi::types::DIDCommMessage;
use navia_core::DidComInterface;
use navia_didcomm::Message as WireMessage;
use serde_json::{json, Value};
use tempfile::TempDir;

mod common;
use common::{now, Mediator, MEDIATOR_URI, TTL};

const GOLDEN: &str = include_str!("fixtures/frame_sizes.json");

const TYPE_MSG: &str = "https://didcomm.org/navia-ratchet/1.0/msg";
const TYPE_INIT: &str = "https://didcomm.org/navia-ratchet/1.0/init";
const TYPE_OPEN: &str = "https://didcomm.org/navia-whistle/2.0/open";
const TYPE_PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
const TYPE_BASIC: &str = "https://example.org/protocols/basic/1.0/message";

/// The ladder of navia-didcomm, written again: 2 048, 4 096, 16 384, 65 536, then 32 768 further
/// for each step. `PAD_OVERHEAD` is `,"pad":""`.
const RUNGS: [usize; 4] = [2_048, 4_096, 16_384, 65_536];
const STEP: usize = 32_768;
const PAD_OVERHEAD: usize = 9;
const PEER_FLOOR: usize = 4_096;
const CONTROL_FLOOR: usize = 2_048;

fn rung(serialized_len: usize, floor: usize) -> usize {
    let need = (serialized_len + PAD_OVERHEAD).max(floor);
    match RUNGS.iter().find(|&&rung| rung >= need) {
        Some(&rung) => rung,
        None => 65_536 + (need - 65_536).div_ceil(STEP) * STEP,
    }
}

/// Deterministic numbers, so the golden table is the same on every run.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn text(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| char::from(b'a' + self.below(26) as u8))
            .collect()
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn interface(seed: u8) -> (DidComInterface, TempDir) {
    let dir = TempDir::new().expect("a temp dir");
    let path = dir.path().join("test.db").to_string_lossy().to_string();
    let interface = DidComInterface::new(path.clone());
    block_on(interface.open(path, vec![seed; 32])).expect("open the store");
    (interface, dir)
}

/// The two DIDs between which every frame goes, minted as the app mints them.
struct Pair {
    mediator: Mediator,
    alice: DidComInterface,
    alice_did: String,
    bob_did: String,
    _dirs: (TempDir, TempDir),
}

impl Pair {
    fn new() -> Self {
        let mediator = Mediator::new();
        let (alice, alice_dir) = interface(1);
        let (bob, bob_dir) = interface(2);
        let routing = vec![mediator.did().to_string()];
        let alice_did =
            block_on(alice.generate_did(MEDIATOR_URI.to_string(), routing.clone())).expect("DID");
        let bob_did = block_on(bob.generate_did(MEDIATOR_URI.to_string(), routing)).expect("DID");
        Self {
            mediator,
            alice,
            alice_did,
            bob_did,
            _dirs: (alice_dir, bob_dir),
        }
    }

    /// The message as `pack_routed` and `pack_direct` build it: both time fields set, the sender
    /// and recipient filled in.
    fn wire(&self, id: &str, type_: &str, body: &Value) -> WireMessage {
        WireMessage::build(id.to_string(), type_.to_string(), body.clone())
            .from(self.alice_did.clone())
            .to(self.bob_did.clone())
            .created_time(now())
            .expires_time(now() + TTL)
            .finalize()
    }

    fn ffi(&self, id: &str, type_: &str, body: &Value) -> DIDCommMessage {
        DIDCommMessage {
            created_time: None,
            id: id.to_string(),
            msg_type: type_.to_string(),
            // a string body travels as the text itself, and an object as its JSON text
            body: body
                .as_str()
                .map_or_else(|| body.to_string(), str::to_string),
            from: None,
            to: vec![],
        }
    }
}

/// What one message weighs on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Weighed {
    serialized: usize,
    routed_rung: usize,
    direct_rung: usize,
    frame: usize,
    delivery: usize,
    direct: usize,
}

fn measure(pair: &Pair, n: usize, type_: &str, body: &Value) -> Weighed {
    let id = format!("m-{n:08}-{}", "0".repeat(24));
    let serialized = serde_json::to_string(&pair.wire(&id, type_, body)).expect("JSON");
    let message = pair.ffi(&id, type_, body);

    let packed = block_on(pair.alice.pack_routed(
        message.clone(),
        pair.alice_did.clone(),
        pair.bob_did.clone(),
    ))
    .expect("pack_routed");
    let (_forward, delivery) = pair.mediator.open_forward(&packed.frame);
    let direct = block_on(pair.alice.pack_direct(
        message,
        pair.alice_did.clone(),
        pair.bob_did.clone(),
    ))
    .expect("pack_direct");

    Weighed {
        serialized: serialized.len(),
        routed_rung: rung(serialized.len(), PEER_FLOOR),
        direct_rung: rung(serialized.len(), CONTROL_FLOOR),
        frame: packed.frame.len(),
        delivery: delivery.len(),
        direct: direct.len(),
    }
}

/// The session of one side at each chain index in `at`: the sender encrypts `20 001` times
/// without a reply, so the index runs on.
fn sessions_at(
    engine: &RatchetEngine,
    mut session: Vec<u8>,
    at: &[usize],
) -> Vec<(usize, Vec<u8>)> {
    let last = *at.iter().max().expect("an index");
    let mut found = Vec::new();
    for index in 0..=last {
        if at.contains(&index) {
            found.push((index, session.clone()));
        }
        session = engine
            .encrypt(session, b"x".to_vec())
            .expect("encrypt")
            .session;
    }
    found
}

/// Real ratchet sessions: Alice's are pre-key sessions (nothing has come back), Bob's, after he
/// accepted Alice's first message, send normal messages.
struct Olm {
    engine: RatchetEngine,
    /// `(pre_key, chain index, session)`.
    sessions: Vec<(bool, usize, Vec<u8>)>,
}

const CHAIN_INDEXES: [usize; 4] = [0, 127, 128, 20_000];

/// Built once: running a chain to index 20 000 takes a while.
fn olm() -> &'static Olm {
    static OLM: OnceLock<Olm> = OnceLock::new();
    OLM.get_or_init(build_olm)
}

fn build_olm() -> Olm {
    let engine = RatchetEngine::new((0..32).collect()).expect("a pickle key");
    let alice_account = engine.new_account().unwrap();
    let bundle = engine
        .bundle(engine.new_account().unwrap())
        .expect("a bundle");
    let alice = engine
        .start_outbound(
            alice_account,
            bundle.ik,
            bundle.otk,
            bundle.kem,
            bundle.caps,
        )
        .expect("a session");
    let first = engine
        .encrypt(alice.clone(), b"first".to_vec())
        .expect("encrypt")
        .ct;
    let bob = engine
        .accept_inbound(bundle.account, None, first)
        .expect("Bob accepts the pre-key message")
        .session;

    let mut sessions = Vec::new();
    for (index, session) in sessions_at(&engine, alice, &CHAIN_INDEXES) {
        sessions.push((true, index, session));
    }
    for (index, session) in sessions_at(&engine, bob, &CHAIN_INDEXES) {
        sessions.push((false, index, session));
    }
    Olm { engine, sessions }
}

/// The DIDComm body of a `msg` frame: the inner message Olm-encrypted, `{v, ct}` as
/// `RatchetWire.outerBody` writes it.
fn ratchet_body(olm: &Olm, pick: usize, inner: &Value) -> Value {
    let (pre_key, _, session) = &olm.sessions[pick % olm.sessions.len()];
    let encrypted = olm
        .engine
        .encrypt(session.clone(), inner.to_string().into_bytes())
        .expect("encrypt");
    assert_eq!(ratchet_is_pre_key(encrypted.ct.clone()), *pre_key);
    json!({"v": 1, "ct": base64(&encrypted.ct)})
}

/// 2 000 messages of every kind, and the sizes that reach every rung up to 300 KB.
fn kinds(olm: &Olm) -> Vec<(String, Value)> {
    let mut random = Xorshift(0x9E37_79B9_7F4A_7C15);
    // sizes that reach every rung up to the sizes the app takes, each as every kind of message,
    // then sizes spread evenly over the logarithm of 1 to 200 000
    let sweep: Vec<usize> = [
        0usize, 1, 40, 200, 700, 1_000, 1_500, 1_700, 1_900, 2_500, 5_000,
    ]
    .into_iter()
    .chain((9..=192).step_by(12).map(|kb| kb * 1_000))
    .collect();
    let mut out = Vec::new();
    for n in 0..2_000usize {
        let size = if n < sweep.len() * 8 {
            sweep[n / 8]
        } else {
            (200_000f64.powf(random.below(1_000_000) as f64 / 1_000_000.0)) as usize
        };
        let inner = |random: &mut Xorshift| {
            json!({
                "id": format!("i-{n:08}"),
                "type": TYPE_BASIC,
                "body": json!(random.text(size)).to_string(),
                "created_time": now() * 1_000,
            })
        };
        let (type_, body) = match n % 8 {
            0..=3 => {
                let inner = inner(&mut random);
                (TYPE_MSG, ratchet_body(olm, n / 8 + n, &inner))
            }
            4 => {
                let reason = ["new", "restored", "failed", "rekey"][random.below(4) as usize];
                let mut body = json!({
                    "ik": base64(&[7u8; 32]),
                    "otk": base64(&[9u8; 32]),
                    "kem": base64(&[5u8; 1_184]),
                    "caps": 0,
                    "reason": reason,
                });
                if reason == "restored" {
                    body["have_until"] = json!(now() * 1_000);
                }
                (TYPE_INIT, body)
            }
            5 => (
                TYPE_OPEN,
                json!({
                    "org_id": random.text(12),
                    "nonce": random.text(43),
                    "protocol": 2,
                    "lang": "sr",
                }),
            ),
            6 => (TYPE_PING, json!({"response_requested": true})),
            _ => (TYPE_BASIC, json!(random.text(size))),
        };
        out.push((type_.to_string(), body));
    }
    out
}

/// Every message measured: by rung, the lengths seen.
struct Measured {
    routed: BTreeMap<usize, BTreeSet<(usize, usize)>>,
    direct: BTreeMap<usize, BTreeSet<usize>>,
    /// The first message of each length, to say which one it was when a rung has two.
    first: BTreeMap<(usize, usize), String>,
}

/// Measured once for the test binary: it is the 2 000 packs that take the time.
fn measured() -> &'static Measured {
    static MEASURED: OnceLock<Measured> = OnceLock::new();
    MEASURED.get_or_init(measure_all)
}

fn measure_all() -> Measured {
    let pair = Pair::new();
    let olm = olm();
    let mut measured = Measured {
        routed: BTreeMap::new(),
        direct: BTreeMap::new(),
        first: BTreeMap::new(),
    };
    for (n, (type_, body)) in kinds(olm).iter().enumerate() {
        let sized = measure(&pair, n, type_, body);
        measured
            .routed
            .entry(sized.routed_rung)
            .or_default()
            .insert((sized.frame, sized.delivery));
        measured
            .first
            .entry((sized.routed_rung, sized.frame))
            .or_insert_with(|| {
                format!(
                    "message {n}, {type_}, serialized {} B, predicted rung {}, direct {} B",
                    sized.serialized, sized.routed_rung, sized.direct
                )
            });
        measured
            .direct
            .entry(sized.direct_rung)
            .or_default()
            .insert(sized.direct);
    }
    measured
}

fn golden() -> Value {
    serde_json::from_str(GOLDEN).expect("the golden file parses")
}

/// One length per rung, whatever the messages of the rung carried.
fn assert_one_length_per_rung(measured: &Measured) {
    for (rung, lengths) in &measured.routed {
        let which: Vec<_> = lengths
            .iter()
            .map(|&(frame, _)| &measured.first[&(*rung, frame)])
            .collect();
        assert_eq!(
            lengths.len(),
            1,
            "routed frames of rung {rung}: {lengths:?}: {which:?}"
        );
    }
    for (rung, lengths) in &measured.direct {
        assert_eq!(
            lengths.len(),
            1,
            "direct frames of rung {rung}: {lengths:?}"
        );
    }
}

#[test]
fn every_frame_of_one_rung_is_as_long_as_every_other() {
    let measured = measured();
    assert_one_length_per_rung(measured);
    // a longer rung is a longer frame, so the set of lengths has one element per rung used
    let frames: BTreeSet<usize> = measured
        .routed
        .values()
        .flat_map(|lengths| lengths.iter().map(|&(frame, _)| frame))
        .collect();
    assert_eq!(frames.len(), measured.routed.len());

    let golden = golden();
    let rungs: Vec<usize> = measured.routed.keys().copied().collect();
    let want: Vec<usize> = golden["routed"]
        .as_array()
        .expect("routed rows")
        .iter()
        .map(|row| row["rung"].as_u64().expect("rung") as usize)
        .collect();
    assert_eq!(rungs, want, "the rungs the 2 000 messages reach");
    for row in golden["routed"].as_array().expect("routed rows") {
        let rung = row["rung"].as_u64().expect("rung") as usize;
        let &(frame, delivery) = measured.routed[&rung].iter().next().expect("one length");
        assert_eq!(
            frame as u64,
            row["frame"].as_u64().unwrap(),
            "frame of rung {rung}"
        );
        assert_eq!(
            delivery as u64,
            row["delivery"].as_u64().unwrap(),
            "delivery of rung {rung}"
        );
    }

    let rungs: Vec<usize> = measured.direct.keys().copied().collect();
    let want: Vec<usize> = golden["direct"]
        .as_array()
        .expect("direct rows")
        .iter()
        .map(|row| row["rung"].as_u64().expect("rung") as usize)
        .collect();
    assert_eq!(rungs, want, "the direct rungs the 2 000 messages reach");
    for row in golden["direct"].as_array().expect("direct rows") {
        let rung = row["rung"].as_u64().expect("rung") as usize;
        let &direct = measured.direct[&rung].iter().next().expect("one length");
        assert_eq!(
            direct as u64,
            row["frame"].as_u64().unwrap(),
            "direct frame of rung {rung}"
        );
    }
}

#[test]
fn the_golden_file_names_the_dids_the_frames_were_made_between() {
    let pair = Pair::new();
    let golden = golden();
    assert_eq!(golden["service_uri"], MEDIATOR_URI);
    assert_eq!(golden["mediator_uri"], MEDIATOR_URI);
    assert_eq!(
        golden["did_len"].as_u64().unwrap() as usize,
        pair.alice_did.len()
    );
    assert_eq!(pair.alice_did.len(), pair.bob_did.len());
}

#[test]
fn the_chain_index_and_the_pre_key_header_move_an_olm_ciphertext_but_not_its_rung() {
    let olm = olm();
    let engine = &olm.engine;
    let ct_len = |pre_key: bool, index: usize| {
        let (_, _, session) = olm
            .sessions
            .iter()
            .find(|(p, i, _)| *p == pre_key && *i == index)
            .expect("a session");
        engine
            .encrypt(session.clone(), vec![b'a'; 300])
            .expect("encrypt")
            .ct
            .len()
    };
    let base = ct_len(false, 0);
    // a varint: one byte below 128, two from 128, three from 16 384
    assert_eq!(ct_len(false, 127), base);
    assert_eq!(ct_len(false, 128), base + 1);
    assert_eq!(ct_len(false, 20_000), base + 2);
    // Alice's pre-key messages carry no key chunk and Bob's normal ones carry the whole key, so
    // the two are not compared by length: only each chain's own index moves them
    let pre_key = ct_len(true, 0);
    assert_eq!(ct_len(true, 127), pre_key);
    assert_eq!(ct_len(true, 128), pre_key + 1);
    assert_eq!(ct_len(true, 20_000), pre_key + 2);

    // the four of one rung weigh the same in the frame
    let pair = Pair::new();
    let mut lengths = BTreeSet::new();
    for (pre_key, index) in [(true, 0), (true, 20_000), (false, 0), (false, 20_000)] {
        let (_, _, session) = olm
            .sessions
            .iter()
            .find(|(p, i, _)| *p == pre_key && *i == index)
            .expect("a session");
        let encrypted = engine
            .encrypt(session.clone(), vec![b'a'; 300])
            .expect("encrypt");
        let body = json!({"v": 1, "ct": base64(&encrypted.ct)});
        lengths.insert(measure(&pair, 1, TYPE_MSG, &body).frame);
    }
    assert_eq!(lengths.len(), 1, "{lengths:?}");
}

#[test]
fn dids_minted_with_one_uri_and_routing_key_have_one_length() {
    let mediator = Mediator::new();
    let (interface, _dir) = interface(5);
    let routing = vec![mediator.did().to_string()];
    let lengths: BTreeSet<usize> = (0..1_000)
        .map(|_| {
            block_on(interface.generate_did(MEDIATOR_URI.to_string(), routing.clone()))
                .expect("DID")
                .len()
        })
        .collect();
    assert_eq!(lengths.len(), 1, "{lengths:?}");
}

/// The onion listener's cap on a frame a client writes: `WireLimits.ONION_MAX_FRAME_BYTES` of
/// the app and `config/onion.rs` of the mediator, 256 KiB.
const ONION_MAX_FRAME: usize = 256 * 1024;

/// A whistle text as the app sends it through the ratchet: the DIDComm body of a `msg` frame whose
/// Olm plaintext is the inner message, with the text as the JSON text of a JSON string (a basic
/// message's body). The pre-key variant at index 0 is the longest of the eight, so the frames
/// measured here are the largest a text of this shape makes.
fn whistle_text_frame(olm: &Olm, pair: &Pair, text: &str) -> (Weighed, usize) {
    let inner = json!({
        "id": "i-whistle-text-000000000000000000",
        "type": TYPE_BASIC,
        "body": json!(text).to_string(),
        "created_time": now() * 1_000,
    });
    let body = ratchet_body(olm, 0, &inner);
    let inner_len = inner.to_string().len();
    (measure(pair, 0, TYPE_MSG, &body), inner_len)
}

/// The rung of a whistle text, without packing it: the length of the message `pack_routed` pads.
fn whistle_text_frame_rung(olm: &Olm, pair: &Pair, text: &str) -> (usize, usize) {
    let inner = json!({
        "id": "i-whistle-text-000000000000000000",
        "type": TYPE_BASIC,
        "body": json!(text).to_string(),
        "created_time": now() * 1_000,
    });
    let body = ratchet_body(olm, 0, &inner);
    let message = pair.wire("m-00000000-000000000000000000000000", TYPE_MSG, &body);
    let serialized = serde_json::to_string(&message).expect("JSON");
    (rung(serialized.len(), PEER_FLOOR), inner.to_string().len())
}

#[test]
fn the_largest_whistle_text_frame_fits_the_onion_cap_at_rung_98304() {
    let pair = Pair::new();
    let olm = olm();
    let golden = golden();
    let row = |rung: usize| {
        golden["routed"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|row| row["rung"].as_u64() == Some(rung as u64))
            .unwrap_or_else(|| panic!("no row for rung {rung}"))
            .clone()
    };

    // 16 000 characters of four bytes each, the longest text a whistle takes (64 000 bytes)
    let text = "\u{1F600}".repeat(16_000);
    let (weighed, inner_len) = whistle_text_frame(olm, &pair, &text);
    eprintln!(
        "whistle text, 16 000 four-byte characters: inner message {inner_len} B, rung {}, frame {} B, delivery {} B",
        weighed.routed_rung, weighed.frame, weighed.delivery
    );
    assert_eq!(weighed.routed_rung, 98_304);
    assert_eq!(weighed.frame as u64, row(98_304)["frame"].as_u64().unwrap());
    assert!(
        weighed.frame <= ONION_MAX_FRAME,
        "{} B is over the {ONION_MAX_FRAME} B onion cap",
        weighed.frame
    );

    // The longest inner message that still lands on rung 98 304: past it the frame is rung 131 072,
    // 319 KB, over the cap. The inner message is the text plus 142 bytes of its own members.
    let on_rung_98304 = |text_len: usize| {
        let (rung, inner_len) = whistle_text_frame_rung(olm, &pair, &"a".repeat(text_len));
        assert!(rung <= 131_072);
        (rung == 98_304, inner_len)
    };
    let (mut low, mut high) = (64_000usize, 100_000usize);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if on_rung_98304(middle).0 {
            low = middle;
        } else {
            high = middle;
        }
    }
    let (_, longest_inner) = on_rung_98304(low);
    eprintln!("longest inner message on rung 98 304: {longest_inner} B ({low} ASCII characters)");
    assert!(longest_inner > 64_142 && longest_inner < 100_000);

    // The text that most makes the frame grow: each control character is six bytes in the body's
    // JSON text and seven in the inner message. It lands on rung 163 840 and is over the cap, and
    // so would rung 131 072 be: the cap holds rung 98 304 and no more.
    let heavy = "\u{1}".repeat(16_000);
    let (weighed, inner_len) = whistle_text_frame(olm, &pair, &heavy);
    eprintln!(
        "whistle text, 16 000 control characters: inner message {inner_len} B, rung {}, frame {} B",
        weighed.routed_rung, weighed.frame
    );
    assert!(weighed.routed_rung > 98_304);
    assert!(weighed.frame > ONION_MAX_FRAME);
    // rung 131 072 is over the cap too, and 384 KiB would hold it and not the next
    assert!(row(131_072)["frame"].as_u64().unwrap() as usize > ONION_MAX_FRAME);
    assert!(row(131_072)["frame"].as_u64().unwrap() as usize <= 384 * 1024);
    assert!(row(163_840)["frame"].as_u64().unwrap() as usize > 384 * 1024);
}

/// The routed frame length the golden file commits for `rung`.
fn golden_routed_frame(golden: &Value, rung: usize) -> usize {
    golden["routed"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["rung"].as_u64() == Some(rung as u64))
        .unwrap_or_else(|| panic!("no row for rung {rung}"))["frame"]
        .as_u64()
        .expect("frame") as usize
}

/// An `init` body as the app sends it since the hybrid handshake: the bundle carries the ML-KEM
/// key (1 184 bytes) and the capability byte.
fn init_body(with_kem: bool) -> Value {
    let mut body = json!({
        "ik": base64(&[7u8; 32]),
        "otk": base64(&[9u8; 32]),
        "reason": "restored",
        "have_until": now() * 1_000,
    });
    if with_kem {
        body["kem"] = json!(base64(&[5u8; 1_184]));
        body["caps"] = json!(0);
    }
    body
}

/// The text length that makes the inner message `size` bytes of a pre-key frame at chain index 0.
fn pre_key_frame(olm: &Olm, pair: &Pair, text_len: usize) -> Weighed {
    let inner = json!({
        "id": "i-pin-0000000000000000000000000",
        "type": TYPE_BASIC,
        "body": json!("a".repeat(text_len)).to_string(),
        "created_time": now() * 1_000,
    });
    assert!(olm.sessions[0].0, "session 0 is Alice's pre-key session");
    let body = ratchet_body(olm, 0, &inner);
    measure(pair, 0, TYPE_MSG, &body)
}

#[test]
fn size_pins_of_the_hybrid_handshake() {
    let pair = Pair::new();
    let olm = olm();
    let golden = golden();
    let frame_of = |rung: usize| golden_routed_frame(&golden, rung);

    // [E] An init with the KEM key moves from the 2 048 rung (bare, floor 2 048) to 4 096.
    let before = measure(&pair, 0, TYPE_INIT, &init_body(false));
    let after = measure(&pair, 0, TYPE_INIT, &init_body(true));
    eprintln!(
        "init without kem: serialized {} B, direct rung {}, routed rung {}",
        before.serialized, before.direct_rung, before.routed_rung
    );
    eprintln!(
        "init with kem:    serialized {} B, direct rung {}, routed rung {}, direct frame {} B, routed frame {} B",
        after.serialized, after.direct_rung, after.routed_rung, after.direct, after.frame
    );
    assert_eq!(before.direct_rung, 2_048);
    assert_eq!(after.direct_rung, 4_096);
    assert_eq!(after.routed_rung, 4_096);
    assert_eq!(after.frame, frame_of(4_096));

    // [E] A pre-key frame with a 512-byte inner message stays on 4 096 (the peer floor).
    let pre_key = pre_key_frame(olm, &pair, 512 - 142);
    let (_, inner_512) = whistle_text_frame_rung(olm, &pair, &"a".repeat(512 - 142));
    assert_eq!(inner_512, 512);
    eprintln!(
        "pre-key frame, inner 512 B: serialized {} B, rung {}, frame {} B",
        pre_key.serialized, pre_key.routed_rung, pre_key.frame
    );
    assert_eq!(pre_key.routed_rung, 4_096);
    assert_eq!(pre_key.frame, frame_of(4_096));

    // The largest inner message of a pre-key frame that still packs to 4 096.
    let on_4096 = |text_len: usize| {
        let (rung, inner_len) = whistle_text_frame_rung(olm, &pair, &"a".repeat(text_len));
        (rung == 4_096, inner_len)
    };
    let (mut low, mut high) = (0usize, 4_096usize);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if on_4096(middle).0 {
            low = middle;
        } else {
            high = middle;
        }
    }
    let (_, largest_inner) = on_4096(low);
    eprintln!("largest inner message of a pre-key frame on rung 4096: {largest_inner} B");
    assert_eq!(largest_inner, LARGEST_PRE_KEY_INNER_ON_4096);
    assert!(!on_4096(low + 1).0);
}

/// Pinned by `size_pins_of_the_hybrid_handshake`; update it with a reason.
const LARGEST_PRE_KEY_INNER_ON_4096: usize = 702;

/// Pinned by `the_largest_normal_inner_message_on_rung_4096_is_pinned`: the Olm plaintext of the
/// most that still packs to 4 096 in every KEM state, which always carries at least one chunk.
const LARGEST_NORMAL_INNER_ON_4096: usize = 1_868;

/// Pinned by `a_normal_frame_stays_on_rung_4096_in_every_kem_state_up_to_fill`.
const LONGEST_SERIALIZED_UP_TO_FILL: usize = 3_657;

/// The sessions of the post-quantum ratchet's five KEM states, each as the next sender holds it,
/// reached with plaintexts short enough that every object goes in one frame.
fn kem_states() -> (RatchetEngine, [(&'static str, Vec<u8>); 5]) {
    let engine = RatchetEngine::new((0..32).collect()).expect("a pickle key");
    let alice_account = engine.new_account().expect("an account");
    let bundle = engine
        .bundle(engine.new_account().expect("an account"))
        .expect("a bundle");
    let alice = engine
        .start_outbound(
            alice_account,
            bundle.ik,
            bundle.otk,
            bundle.kem,
            bundle.caps,
        )
        .expect("a session");
    let first = engine.encrypt(alice, b"first".to_vec()).expect("encrypt");
    let bob_unsampled = engine
        .accept_inbound(bundle.account, None, first.ct)
        .expect("Bob accepts the pre-key message")
        .session;

    let key = engine
        .encrypt(bob_unsampled.clone(), b"key".to_vec())
        .expect("encrypt");
    let alice_received = engine
        .decrypt(first.session, key.ct)
        .expect("Alice takes the key")
        .session;

    let ciphertext = engine
        .encrypt(alice_received.clone(), b"ct".to_vec())
        .expect("encrypt");
    let bob_receiving = engine
        .decrypt(key.session.clone(), ciphertext.ct)
        .expect("Bob takes the ciphertext")
        .session;

    let states = [
        ("EkUnsampled", bob_unsampled),
        ("EkSending", key.session),
        ("EkReceiving", bob_receiving),
        ("EkReceived", alice_received),
        ("CtSending", ciphertext.session),
    ];
    (engine, states)
}

/// What a normal frame of `plaintext_len` bytes from `session` makes of the DIDComm message that
/// carries it: the serialised length and its rung on the peer floor.
fn normal_frame(
    engine: &RatchetEngine,
    pair: &Pair,
    session: &[u8],
    plaintext_len: usize,
) -> (usize, usize) {
    let sent = engine
        .encrypt(session.to_vec(), vec![b'a'; plaintext_len])
        .expect("encrypt");
    assert!(!ratchet_is_pre_key(sent.ct.clone()));
    let body = json!({"v": 1, "ct": base64(&sent.ct)});
    let message = pair.wire("m-00000000-000000000000000000000000", TYPE_MSG, &body);
    let serialized = serde_json::to_string(&message).expect("JSON").len();
    (serialized, rung(serialized, PEER_FLOOR))
}

#[test]
fn a_normal_frame_stays_on_rung_4096_in_every_kem_state_up_to_fill() {
    let pair = Pair::new();
    let (engine, states) = kem_states();

    let at_zero: Vec<usize> = states
        .iter()
        .map(|(_, session)| normal_frame(&engine, &pair, session, 0).0)
        .collect();
    // [EkUnsampled, EkSending] carry 38 chunks, [EkReceived, CtSending] 35, EkReceiving none
    assert!(at_zero[0] == at_zero[1] && at_zero[3] == at_zero[4]);
    assert!(at_zero[0] > at_zero[3] && at_zero[3] > at_zero[2]);

    let mut tightest = (0, "", 0);
    for (name, session) in &states {
        for len in 0..=1_536 {
            let (serialized, rung) = normal_frame(&engine, &pair, session, len);
            assert_eq!(rung, 4_096, "{name}, plaintext of {len} B");
            if serialized > tightest.0 {
                tightest = (serialized, name, len);
            }
        }
    }
    eprintln!(
        "longest normal frame up to FILL: {} B serialised ({} B under the 4096 rung), {} with {} B of plaintext",
        tightest.0,
        4_096 - PAD_OVERHEAD - tightest.0,
        tightest.1,
        tightest.2
    );
    assert_eq!(tightest.0, LONGEST_SERIALIZED_UP_TO_FILL);
}

#[test]
fn the_largest_normal_inner_message_on_rung_4096_is_pinned() {
    let pair = Pair::new();
    let (engine, states) = kem_states();
    let on_4096 = |len: usize| {
        states
            .iter()
            .all(|(_, session)| normal_frame(&engine, &pair, session, len).1 == 4_096)
    };
    assert!(on_4096(1_536));
    let (mut low, mut high) = (1_536usize, 4_096usize);
    while high - low > 1 {
        let middle = (low + high) / 2;
        if on_4096(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    eprintln!("largest normal inner message on rung 4096, in every KEM state: {low} B");
    assert_eq!(low, LARGEST_NORMAL_INNER_ON_4096);
    assert!(!on_4096(low + 1));
}

#[test]
fn the_longest_normal_frame_packs_to_the_golden_4096_length() {
    let pair = Pair::new();
    let (engine, states) = kem_states();
    let golden = golden();
    let (_, session) = &states[0];
    let sent = engine
        .encrypt(session.clone(), vec![b'a'; LARGEST_NORMAL_INNER_ON_4096])
        .expect("encrypt");
    let body = json!({"v": 1, "ct": base64(&sent.ct)});
    let weighed = measure(&pair, 0, TYPE_MSG, &body);
    assert_eq!(weighed.routed_rung, 4_096);
    assert_eq!(weighed.frame, golden_routed_frame(&golden, 4_096));
}

#[test]
#[ignore = "writes tests/fixtures/frame_sizes.json; run once and commit the result"]
fn generate_golden() {
    let measured = measured();
    assert_one_length_per_rung(measured);
    let pair = Pair::new();
    let routed: Vec<Value> = measured
        .routed
        .iter()
        .map(|(rung, lengths)| {
            let &(frame, delivery) = lengths.iter().next().expect("one length");
            json!({"rung": rung, "frame": frame, "delivery": delivery})
        })
        .collect();
    let direct: Vec<Value> = measured
        .direct
        .iter()
        .map(|(rung, lengths)| {
            json!({"rung": rung, "frame": lengths.iter().next().expect("one length")})
        })
        .collect();
    let file = json!({
        "about": "Frame lengths between one pair of DIDs minted with generate_did(service_uri, [mediator]): pack_routed's frame and its delivery per rung (floor 4096) and pack_direct's frame per rung (floor 2048). Written by navia-core's generate_golden; navia-wasm's frame_sizes test compares its packer to the same numbers.",
        "service_uri": MEDIATOR_URI,
        "mediator_uri": MEDIATOR_URI,
        "did_len": pair.alice_did.len(),
        "routed": routed,
        "direct": direct,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/frame_sizes.json"
    );
    let mut text = serde_json::to_string_pretty(&file).expect("JSON");
    text.push('\n');
    std::fs::write(path, text).expect("write the golden file");
}
