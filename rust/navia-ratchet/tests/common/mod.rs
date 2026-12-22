//! Shared helpers of the integration tests.
#![allow(dead_code)] // each test binary uses a different part

use navia_ratchet::{AccountBlob, Bundle, PeerBundle, RatchetEngine, SessionBlob};

pub const KEY: [u8; 32] = [7u8; 32];

pub fn engine() -> RatchetEngine {
    RatchetEngine::new(KEY)
}

pub fn peer(bundle: &Bundle) -> PeerBundle<'_> {
    PeerBundle {
        ik: bundle.ik,
        otk: bundle.otk,
        kem: &bundle.kem,
        caps: bundle.caps,
    }
}

/// Alice's session (not yet used) and Bob's account holding the one-time key it was built for.
pub struct Pair {
    pub alice_account: AccountBlob,
    pub alice_session: SessionBlob,
    pub alice_ik: [u8; 32],
    pub bob_account: AccountBlob,
    pub bob_ik: [u8; 32],
    pub bob_otk: [u8; 32],
    pub bob_kem: Vec<u8>,
}

pub fn pair(engine: &RatchetEngine) -> Pair {
    let alice_account = engine.new_account().unwrap();
    let alice_ik = engine.identity_key(&alice_account).unwrap();
    let bundle = engine.bundle(&engine.new_account().unwrap()).unwrap();
    let alice_session = engine
        .start_outbound(&alice_account, &peer(&bundle))
        .unwrap();
    Pair {
        alice_account,
        alice_session,
        alice_ik,
        bob_account: bundle.account,
        bob_ik: bundle.ik,
        bob_otk: bundle.otk,
        bob_kem: bundle.kem,
    }
}

/// A pair after Alice's first message was accepted and Bob answered once, both sessions normal.
pub fn established(engine: &RatchetEngine) -> (SessionBlob, SessionBlob) {
    let p = pair(engine);
    let first = engine.encrypt(&p.alice_session, b"hello").unwrap();
    let inbound = engine
        .accept_inbound(&p.bob_account, Some(p.alice_ik), &first.ct)
        .unwrap();
    let reply = engine.encrypt(&inbound.session, b"hi").unwrap();
    let alice = engine.decrypt(&first.session, &reply.ct).unwrap();
    (alice.session, reply.session)
}
