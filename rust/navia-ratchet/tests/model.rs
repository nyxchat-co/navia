//! Property tests: random schedules of send, deliver, drop, duplicate and reorder between two
//! parties, and arbitrary bytes into every parsing entry point.

mod common;

use std::collections::HashSet;

use common::{engine, established, pair};
use navia_ratchet::{AccountBlob, RatchetEngine, RatchetError, SessionBlob};
use proptest::prelude::*;

/// How far from the head of a queue a delivery may pick: 40 messages overtaken.
const MAX_REORDER: usize = 41;

#[derive(Debug, Clone)]
enum Op {
    Send(bool),
    Deliver(bool, usize),
    Duplicate(bool, usize),
    Drop(bool, usize),
}

fn ops() -> impl Strategy<Value = Vec<Op>> {
    let op = prop_oneof![
        4 => any::<bool>().prop_map(Op::Send),
        4 => (any::<bool>(), any::<usize>()).prop_map(|(s, i)| Op::Deliver(s, i)),
        1 => (any::<bool>(), any::<usize>()).prop_map(|(s, i)| Op::Duplicate(s, i)),
        1 => (any::<bool>(), any::<usize>()).prop_map(|(s, i)| Op::Drop(s, i)),
    ];
    proptest::collection::vec(op, 1..90)
}

struct Message {
    id: u32,
    ct: Vec<u8>,
}

struct Party {
    session: Option<SessionBlob>,
    account: Option<AccountBlob>,
    pinned: Option<[u8; 32]>,
    /// ids this party has had delivered, to prove at-most-once.
    delivered: HashSet<u32>,
    /// messages in flight to this party, oldest first.
    inbox: Vec<Message>,
    next_id: u32,
}

impl Party {
    fn plaintext(id: u32) -> Vec<u8> {
        let mut data = id.to_be_bytes().to_vec();
        data.extend(std::iter::repeat_n(id as u8, id as usize % 300));
        data
    }

    fn receive(&mut self, e: &RatchetEngine, message: &Message) {
        let expected = Self::plaintext(message.id);
        let result = match (&self.session, &self.account) {
            (Some(session), _) => e
                .decrypt(session, &message.ct)
                .map(|d| (d.session, None, d.plaintext)),
            (None, Some(account)) => e
                .accept_inbound(account, self.pinned, &message.ct)
                .map(|i| (i.session, Some(i.account), i.plaintext)),
            (None, None) => unreachable!("a party without a session has an account"),
        };
        match result {
            Ok((session, account, plaintext)) => {
                assert_eq!(&plaintext[..], &expected[..], "message {}", message.id);
                assert!(
                    self.delivered.insert(message.id),
                    "message {} delivered twice",
                    message.id
                );
                self.session = Some(session);
                if let Some(account) = account {
                    self.account = Some(account);
                }
            }
            // A message already received, or one whose key was dropped after 40 newer ones or
            // when its chain fell out of the 5 retained chains.
            Err(RatchetError::Duplicate) => {}
            // A repeated pre-key message before the session exists cannot happen (the first
            // delivery creates it), and one after is handled by `decrypt`.
            Err(other) => panic!("message {} failed with {other:?}", message.id),
        }
    }
}

fn run(e: &RatchetEngine, ops: &[Op]) -> (Party, Party) {
    let p = pair(e);
    let mut alice = Party {
        session: Some(p.alice_session.clone()),
        account: None,
        pinned: None,
        delivered: HashSet::new(),
        inbox: Vec::new(),
        next_id: 0,
    };
    let mut bob = Party {
        session: None,
        account: Some(p.bob_account.clone()),
        pinned: Some(p.alice_ik),
        delivered: HashSet::new(),
        inbox: Vec::new(),
        next_id: 1000,
    };

    for op in ops {
        let (from_alice, kind) = match op {
            Op::Send(s) | Op::Deliver(s, _) | Op::Duplicate(s, _) | Op::Drop(s, _) => (*s, op),
        };
        // `from_alice` picks the sender for Send and the receiver for the rest.
        match kind {
            Op::Send(_) => {
                let (sender, receiver) = if from_alice {
                    (&mut alice, &mut bob)
                } else {
                    (&mut bob, &mut alice)
                };
                let Some(session) = sender.session.clone() else {
                    continue;
                };
                let id = sender.next_id;
                sender.next_id += 1;
                let sent = e.encrypt(&session, &Party::plaintext(id)).unwrap();
                sender.session = Some(sent.session);
                receiver.inbox.push(Message { id, ct: sent.ct });
            }
            Op::Deliver(_, pick) | Op::Duplicate(_, pick) | Op::Drop(_, pick) => {
                let receiver = if from_alice { &mut bob } else { &mut alice };
                if receiver.inbox.is_empty() {
                    continue;
                }
                let at = pick % receiver.inbox.len().min(MAX_REORDER);
                match kind {
                    Op::Deliver(..) => {
                        let message = receiver.inbox.remove(at);
                        receiver.receive(e, &message);
                    }
                    Op::Duplicate(..) => {
                        let message = Message {
                            id: receiver.inbox[at].id,
                            ct: receiver.inbox[at].ct.clone(),
                        };
                        receiver.receive(e, &message);
                    }
                    _ => {
                        receiver.inbox.remove(at);
                    }
                }
            }
        }
    }
    (alice, bob)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Whatever happened, both sides still decrypt a fresh message from the other, nothing was
    /// delivered twice (checked on every delivery), and eight alternating short messages move
    /// both post-quantum epochs on by at least two.
    #[test]
    fn schedules_keep_both_parties_in_sync(schedule in ops()) {
        let e = engine();
        let (mut alice, mut bob) = run(&e, &schedule);

        // Bob may never have received anything; give him the first message so he has a session.
        if bob.session.is_none() {
            let id = alice.next_id;
            alice.next_id += 1;
            let sent = e.encrypt(alice.session.as_ref().unwrap(), &Party::plaintext(id)).unwrap();
            alice.session = Some(sent.session);
            bob.receive(&e, &Message { id, ct: sent.ct });
            prop_assert!(bob.session.is_some());
        }

        let epoch = |party: &Party| e.pq_epoch(party.session.as_ref().unwrap()).unwrap();
        let (alice_epoch, bob_epoch) = (epoch(&alice), epoch(&bob));
        for _ in 0..4 {
            let id = alice.next_id;
            alice.next_id += 1;
            let sent = e.encrypt(alice.session.as_ref().unwrap(), &Party::plaintext(id)).unwrap();
            alice.session = Some(sent.session);
            let before = bob.delivered.len();
            bob.receive(&e, &Message { id, ct: sent.ct });
            prop_assert_eq!(bob.delivered.len(), before + 1, "fresh message from alice");

            let id = bob.next_id;
            bob.next_id += 1;
            let sent = e.encrypt(bob.session.as_ref().unwrap(), &Party::plaintext(id)).unwrap();
            bob.session = Some(sent.session);
            let before = alice.delivered.len();
            alice.receive(&e, &Message { id, ct: sent.ct });
            prop_assert_eq!(alice.delivered.len(), before + 1, "fresh message from bob");
        }
        prop_assert!(epoch(&alice) >= alice_epoch + 2, "alice stalled at {}", epoch(&alice));
        prop_assert!(epoch(&bob) >= bob_epoch + 2, "bob stalled at {}", epoch(&bob));
    }

    /// Within 40 overtaken messages and one chain, every message of a shuffled batch arrives.
    #[test]
    fn reordering_within_forty_loses_nothing(
        order in Just((0..41usize).collect::<Vec<_>>()).prop_shuffle(),
    ) {
        let e = engine();
        let (alice, bob) = established(&e);
        let mut session = alice;
        let mut cts = Vec::new();
        for i in 0..41u32 {
            let sent = e.encrypt(&session, &Party::plaintext(i)).unwrap();
            session = sent.session;
            cts.push(sent.ct);
        }
        // The first message delivered may be any of them: the largest skip is 40.
        let mut bob = bob;
        for &i in &order {
            let got = e.decrypt(&bob, &cts[i]).unwrap();
            prop_assert_eq!(&got.plaintext[..], &Party::plaintext(i as u32)[..]);
            bob = got.session;
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..600),
        body_only in proptest::collection::vec(any::<u8>(), 0..400),
        pre_key in any::<bool>(),
    ) {
        let e = engine();
        let (_, bob) = established(&e);
        let account = e.new_account().unwrap();

        // Raw bytes, and bytes behind a valid envelope header.
        let mut framed = vec![3, u8::from(!pre_key)];
        framed.extend_from_slice(&body_only);
        for ct in [&bytes, &framed] {
            prop_assert!(e.decrypt(&bob, ct).is_err());
            prop_assert!(e.accept_inbound(&account, None, ct).is_err());
            prop_assert!(e.accept_inbound(&account, Some([3; 32]), ct).is_err());
            let _ = navia_ratchet::message_kind(ct);
            let _ = navia_ratchet::is_pre_key(ct);
            let _ = navia_ratchet::pre_key_session_id(ct);
        }
        // Arbitrary bytes as blobs.
        let blob = SessionBlob::from_bytes(bytes.clone());
        prop_assert_eq!(e.session_id(&blob).unwrap_err(), RatchetError::BadPickle);
        prop_assert_eq!(e.encrypt(&blob, b"x").unwrap_err(), RatchetError::BadPickle);
        let blob = AccountBlob::from_bytes(bytes);
        prop_assert_eq!(e.bundle(&blob).unwrap_err(), RatchetError::BadPickle);
    }

    /// One flipped byte anywhere in a valid message either fails or, if it hit something that
    /// does not matter, still yields the original plaintext. It never panics.
    #[test]
    fn flipped_bytes_never_panic(at in any::<usize>(), bit in 0u8..8, pre_key in any::<bool>()) {
        let e = engine();
        let p = pair(&e);
        let first = e.encrypt(&p.alice_session, b"payload").unwrap();
        let mut bad = if pre_key {
            first.ct.clone()
        } else {
            let accepted = e.accept_inbound(&p.bob_account, None, &first.ct).unwrap();
            e.encrypt(&accepted.session, b"payload").unwrap().ct
        };
        let at = at % bad.len();
        bad[at] ^= 1 << bit;

        if pre_key {
            for pinned in [None, Some(p.alice_ik)] {
                if let Ok(inbound) = e.accept_inbound(&p.bob_account, pinned, &bad) {
                    prop_assert_eq!(&inbound.plaintext[..], b"payload");
                }
            }
        } else if let Ok(dec) = e.decrypt(&first.session, &bad) {
            // `first.session` is Alice's session, which receives Bob's reply.
            prop_assert_eq!(&dec.plaintext[..], b"payload");
        }
    }
}
