//! The known-answer vectors of navia-ratchet (`navia-ratchet/tests/vectors/ratchet-v3.json`)
//! through this crate's ratchet surface: the plain-Rust `Engine` natively (`cargo test`), and the
//! wasm-bindgen exports as the page calls them, with `Uint8Array`s in and out and a thrown `Error`
//! with a `code`, in headless Chrome (`wasm-pack test --headless --chrome`).
//!
//! The file is the one the crate's own test replays. Every binary value in it is standard base64
//! with padding.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const FILE: &str = include_str!("../../navia-ratchet/tests/vectors/ratchet-v3.json");

#[derive(Deserialize)]
struct Vectors {
    version: u32,
    pickle_key: String,
    alice_account: String,
    alice_ik: String,
    alice_session: String,
    bob_account: String,
    bob_ik: String,
    bob_otk: String,
    bob_kem: String,
    bob_caps: u8,
    kh: String,
    session_id: String,
    messages: Vec<Step>,
    negative: Vec<Negative>,
}

#[derive(Deserialize)]
struct Step {
    from: String,
    kind: String,
    plaintext: String,
    ct: String,
    state: String,
    epoch: u32,
}

#[derive(Deserialize)]
struct Negative {
    name: String,
    op: String,
    state: String,
    ct: String,
    pinned_ik: Option<String>,
    pickle_key: Option<String>,
    expect: String,
}

fn unb64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).expect("standard base64")
}

fn vectors() -> Vectors {
    let v: Vectors = serde_json::from_str(FILE).expect("the vector file parses");
    assert_eq!(v.version, 3);
    assert!(!v.messages.is_empty());
    assert!(!v.negative.is_empty());
    v
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn the_file_still_names_the_codes_the_page_branches_on() {
    let v = vectors();
    let codes: Vec<&str> = v.negative.iter().map(|n| n.expect.as_str()).collect();
    for code in [
        "duplicate",
        "missing_one_time_key",
        "mismatched_identity_key",
        "bad_mac",
        "bad_pickle",
    ] {
        assert!(codes.contains(&code), "no negative vector for {code}");
    }
}

#[test]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn the_bundle_in_the_file_hashes_to_kh() {
    let v = vectors();
    let kem = unb64(&v.bob_kem);
    assert_eq!(kem.len(), 1184);
    assert_eq!(STANDARD.encode(Sha256::digest(&kem)), v.kh);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use navia_wasm::ratchet::{
        is_pre_key, kem_hash, message_kind, pre_key_one_time_key, pre_key_session_id, Engine,
        MessageKind,
    };

    use super::*;

    #[test]
    fn the_crates_hash_and_the_file_bundle_start_a_session_bob_accepts() {
        let v = vectors();
        let kem = unb64(&v.bob_kem);
        assert_eq!(kem_hash(&kem).to_vec(), unb64(&v.kh));
        let engine = Engine::new(&unb64(&v.pickle_key)).unwrap();
        let session = engine
            .start_outbound(
                &unb64(&v.alice_account),
                &unb64(&v.bob_ik),
                &unb64(&v.bob_otk),
                &kem,
                v.bob_caps,
            )
            .unwrap();
        let sent = engine.encrypt(session.as_bytes(), b"fresh").unwrap();
        let inbound = engine
            .accept_inbound(&unb64(&v.bob_account), Some(&unb64(&v.alice_ik)), &sent.ct)
            .unwrap();
        assert_eq!(&inbound.plaintext[..], b"fresh");
    }

    #[test]
    fn every_message_of_the_file_decrypts() {
        let v = vectors();
        let engine = Engine::new(&unb64(&v.pickle_key)).unwrap();
        let alice_ik = unb64(&v.alice_ik);

        assert_eq!(
            engine
                .identity_key(&unb64(&v.alice_account))
                .unwrap()
                .to_vec(),
            alice_ik
        );
        assert_eq!(
            engine
                .identity_key(&unb64(&v.bob_account))
                .unwrap()
                .to_vec(),
            unb64(&v.bob_ik)
        );
        assert_eq!(
            engine.session_id(&unb64(&v.alice_session)).unwrap(),
            v.session_id
        );

        for (n, step) in v.messages.iter().enumerate() {
            let ct = unb64(&step.ct);
            let state = unb64(&step.state);
            let pre_key = step.kind == "pre_key";
            assert_eq!(is_pre_key(&ct), pre_key, "message {n}");
            assert_eq!(
                message_kind(&ct).unwrap(),
                if pre_key {
                    MessageKind::PreKey
                } else {
                    MessageKind::Normal
                },
                "message {n}"
            );
            if pre_key {
                assert_eq!(
                    pre_key_session_id(&ct).unwrap(),
                    v.session_id,
                    "message {n}"
                );
            } else {
                assert!(pre_key_one_time_key(&ct).is_err(), "message {n}");
            }
            let (session, plaintext) = if n == 0 {
                assert_eq!(step.from, "alice");
                let inbound = engine.accept_inbound(&state, Some(&alice_ik), &ct).unwrap();
                assert_eq!(inbound.peer_ik.to_vec(), alice_ik);
                (inbound.session, inbound.plaintext)
            } else {
                let decrypted = engine.decrypt(&state, &ct).unwrap();
                (decrypted.session, decrypted.plaintext)
            };
            assert_eq!(engine.session_id(session.as_bytes()).unwrap(), v.session_id);
            assert_eq!(
                engine.pq_epoch(session.as_bytes()).unwrap(),
                step.epoch,
                "epoch after message {n}"
            );
            assert_eq!(&plaintext[..], &unb64(&step.plaintext)[..], "message {n}");
        }
    }

    #[test]
    fn every_negative_case_gives_its_code() {
        let v = vectors();
        for case in &v.negative {
            let key = unb64(case.pickle_key.as_ref().unwrap_or(&v.pickle_key));
            let engine = Engine::new(&key).unwrap();
            let ct = unb64(&case.ct);
            let state = unb64(&case.state);
            let pinned = case.pinned_ik.as_deref().map(unb64);
            let error = match case.op.as_str() {
                "accept_inbound" => engine
                    .accept_inbound(&state, pinned.as_deref(), &ct)
                    .map(|_| ()),
                "decrypt" => engine.decrypt(&state, &ct).map(|_| ()),
                other => panic!("unknown op {other}"),
            }
            .expect_err(&case.name);
            assert_eq!(error.kind(), case.expect, "{}", case.name);
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use js_sys::Uint8Array;
    use navia_wasm::wasm::{
        ratchet_is_pre_key, ratchet_kem_hash, ratchet_message_kind, ratchet_pre_key_session_id,
        RatchetEngine,
    };
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_test::*;

    use super::*;

    fn js(bytes: &[u8]) -> Uint8Array {
        Uint8Array::from(bytes)
    }

    /// The `code` property of a thrown error, after checking it is an `Error` named
    /// `RatchetError` whose message starts with that code.
    fn code_of(thrown: JsValue) -> String {
        let error: js_sys::Error = thrown.dyn_into().expect("an Error was thrown");
        assert_eq!(String::from(error.name()), "RatchetError");
        let code = js_sys::Reflect::get(&error, &JsValue::from_str("code"))
            .unwrap()
            .as_string()
            .expect("a string code");
        assert!(String::from(error.message()).starts_with(&format!("[{code}] ")));
        code
    }

    #[wasm_bindgen_test]
    fn the_exported_hash_is_kh_and_the_file_bundle_starts_a_session() {
        let v = vectors();
        let kem = unb64(&v.bob_kem);
        assert_eq!(ratchet_kem_hash(&kem).to_vec(), unb64(&v.kh));
        let engine = RatchetEngine::new(&js(&unb64(&v.pickle_key))).unwrap();
        let session = engine
            .start_outbound(
                &unb64(&v.alice_account),
                &unb64(&v.bob_ik),
                &unb64(&v.bob_otk),
                &kem,
                v.bob_caps,
            )
            .unwrap();
        let sent = engine.encrypt(&session.to_vec(), &js(b"fresh")).unwrap();
        let inbound = engine
            .accept_inbound(
                &unb64(&v.bob_account),
                Some(js(&unb64(&v.alice_ik))),
                &sent.ct().to_vec(),
            )
            .unwrap();
        assert_eq!(inbound.plaintext().to_vec(), b"fresh");
    }

    #[wasm_bindgen_test]
    fn every_message_of_the_file_decrypts_through_the_exports() {
        let v = vectors();
        let engine = RatchetEngine::new(&js(&unb64(&v.pickle_key))).unwrap();
        let alice_ik = unb64(&v.alice_ik);

        assert_eq!(
            engine
                .identity_key(&unb64(&v.alice_account))
                .unwrap()
                .to_vec(),
            alice_ik
        );
        assert_eq!(
            engine
                .identity_key(&unb64(&v.bob_account))
                .unwrap()
                .to_vec(),
            unb64(&v.bob_ik)
        );
        assert_eq!(
            engine.session_id(&unb64(&v.alice_session)).unwrap(),
            v.session_id
        );

        for (n, step) in v.messages.iter().enumerate() {
            let ct = unb64(&step.ct);
            let state = unb64(&step.state);
            let pre_key = step.kind == "pre_key";
            assert_eq!(ratchet_is_pre_key(&ct), pre_key, "message {n}");
            assert_eq!(
                ratchet_message_kind(&ct).unwrap(),
                if pre_key { "pre_key" } else { "normal" },
                "message {n}"
            );
            if pre_key {
                assert_eq!(
                    ratchet_pre_key_session_id(&ct).unwrap(),
                    v.session_id,
                    "message {n}"
                );
            }
            let (session, plaintext) = if n == 0 {
                assert_eq!(step.from, "alice");
                let inbound = engine
                    .accept_inbound(&state, Some(js(&alice_ik)), &ct)
                    .unwrap();
                assert_eq!(inbound.peer_ik().to_vec(), alice_ik);
                (inbound.session().to_vec(), inbound.plaintext().to_vec())
            } else {
                let decrypted = engine.decrypt(&state, &ct).unwrap();
                (decrypted.session().to_vec(), decrypted.plaintext().to_vec())
            };
            assert_eq!(engine.session_id(&session).unwrap(), v.session_id);
            assert_eq!(
                engine.pq_epoch(&session).unwrap(),
                step.epoch,
                "epoch after message {n}"
            );
            assert_eq!(plaintext, unb64(&step.plaintext), "message {n}");
        }
    }

    #[wasm_bindgen_test]
    fn every_negative_case_throws_an_error_with_its_code() {
        let v = vectors();
        for case in &v.negative {
            let key = unb64(case.pickle_key.as_ref().unwrap_or(&v.pickle_key));
            let engine = RatchetEngine::new(&js(&key)).unwrap();
            let ct = unb64(&case.ct);
            let state = unb64(&case.state);
            let pinned = case.pinned_ik.as_deref().map(|k| js(&unb64(k)));
            let thrown = match case.op.as_str() {
                "accept_inbound" => engine
                    .accept_inbound(&state, pinned, &ct)
                    .map(|_| ())
                    .expect_err(&case.name),
                "decrypt" => engine
                    .decrypt(&state, &ct)
                    .map(|_| ())
                    .expect_err(&case.name),
                other => panic!("unknown op {other}"),
            };
            assert_eq!(code_of(thrown), case.expect, "{}", case.name);
        }
    }

    #[wasm_bindgen_test]
    fn a_key_that_is_not_32_bytes_throws_invalid_argument() {
        for len in [0usize, 31, 33] {
            let thrown = RatchetEngine::new(&js(&vec![1; len]))
                .err()
                .expect("refused");
            assert_eq!(code_of(thrown), "invalid_argument");
        }
        let engine = RatchetEngine::new(&js(&[1; 32])).unwrap();
        let account = engine.new_account().unwrap().to_vec();
        let bundle = engine.bundle(&account).unwrap();
        let thrown = engine
            .start_outbound(
                &account,
                &[0; 31],
                &bundle.otk().to_vec(),
                &bundle.kem().to_vec(),
                bundle.caps(),
            )
            .expect_err("refused");
        assert_eq!(code_of(thrown), "invalid_argument");
        let thrown = engine
            .start_outbound(
                &account,
                &bundle.ik().to_vec(),
                &bundle.otk().to_vec(),
                &[0; 1183],
                0,
            )
            .expect_err("refused");
        assert_eq!(code_of(thrown), "invalid_argument");
    }

    #[wasm_bindgen_test]
    fn two_engines_talk_with_uint8arrays() {
        let alice = RatchetEngine::new(&js(&[1; 32])).unwrap();
        let bob = RatchetEngine::new(&js(&[2; 32])).unwrap();
        let alice_account = alice.new_account().unwrap().to_vec();
        let alice_ik = alice.identity_key(&alice_account).unwrap().to_vec();
        let bundle = bob.bundle(&bob.new_account().unwrap().to_vec()).unwrap();
        let session = alice
            .start_outbound(
                &alice_account,
                &bundle.ik().to_vec(),
                &bundle.otk().to_vec(),
                &bundle.kem().to_vec(),
                bundle.caps(),
            )
            .unwrap();
        let sent = alice.encrypt(&session.to_vec(), &js(b"hello bob")).unwrap();
        let inbound = bob
            .accept_inbound(&bundle.account().to_vec(), None, &sent.ct().to_vec())
            .unwrap();
        assert_eq!(inbound.plaintext().to_vec(), b"hello bob");
        assert_eq!(inbound.peer_ik().to_vec(), alice_ik);
        let reply = bob
            .encrypt(&inbound.session().to_vec(), &js(b"hello alice"))
            .unwrap();
        let back = alice
            .decrypt(&sent.session().to_vec(), &reply.ct().to_vec())
            .unwrap();
        assert_eq!(back.plaintext().to_vec(), b"hello alice");
    }
}
