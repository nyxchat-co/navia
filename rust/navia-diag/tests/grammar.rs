//! The property tests that pin the three layers of enforcement: whatever the store is given, a
//! sealed report holds only lines that match the grammar, with `t` a multiple of 600 and every
//! name in the table.

use std::collections::HashSet;
use std::io::Read;

use navia_diag::codes::{Code, Key, Kind};
use navia_diag::line;
use navia_diag::seal::{self, Meta, Recipient, CIPHERTEXT_LEN, REPORT_LEN};
use proptest::prelude::*;

fn meta() -> Meta {
    Meta {
        platform: 0,
        build: 1,
        os: 15,
        level: 1,
        dropped: 0,
    }
}

fn arb_event() -> impl Strategy<Value = String> {
    (
        0..Code::ALL.len(),
        any::<u32>(),
        0u64..9_999_999_999,
        any::<u64>(),
        any::<u32>(),
        any::<u16>(),
    )
        .prop_flat_map(|(c, n, t, gap, r, seed)| {
            let code = Code::ALL[c];
            let values: Vec<BoxedStrategy<u16>> =
                code.fields().iter().map(|f| (0..=f.max).boxed()).collect();
            (Just((code, n, t, gap, r, seed)), values)
        })
        .prop_map(|((code, n, t, gap, r, _), values)| {
            let fields: Vec<(Key, u16)> = code.fields().iter().map(|f| f.key).zip(values).collect();
            let frames: &[&str] = if code.is_crash() {
                &["com.nyx.A.b:1", "libnavia_core.so+0x10"]
            } else {
                &[]
            };
            line::event(code, &fields, frames, n, t, gap, r).unwrap()
        })
}

/// Anything a buggy caller could hand the store: a good line, one with a character changed, and text.
fn arb_input() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => arb_event(),
        2 => (arb_event(), any::<prop::sample::Index>(), any::<char>()).prop_map(|(mut l, at, ch)| {
            let i = at.index(l.len());
            if l.is_char_boundary(i) {
                l.insert(i, ch);
            }
            l
        }),
        1 => ".{0,80}",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn every_sealed_line_matches_the_grammar(lines in prop::collection::vec(arb_input(), 0..60)) {
        let (plain, events, dropped) = seal::plaintext(&meta(), "ABCDE12345", &lines).unwrap();
        prop_assert_eq!(plain.len(), REPORT_LEN);
        let text = String::from_utf8(plain).unwrap();
        let mut rows = text.split('\n');
        let header = rows.next().unwrap();
        prop_assert!(header.starts_with(r#"{"v":1,"id":"ABCDE12345""#), "header");
        let mut seen = 0u32;
        for row in rows.filter(|r| !r.trim().is_empty()) {
            let e = line::parse(row).unwrap();
            prop_assert_eq!(e.t % 600, 0);
            prop_assert_eq!(e.n, seen);
            prop_assert!(e.d <= 7);
            prop_assert_eq!(e.render().unwrap(), row);
            prop_assert!(Code::from_name(e.code.name()).is_some());
            let keys: HashSet<_> = e.code.fields().iter().map(|f| f.key).collect();
            for (k, v) in &e.fields {
                prop_assert!(keys.contains(k));
                let f = e.code.fields().iter().find(|f| f.key == *k).unwrap();
                prop_assert!(*v <= f.max);
                if f.kind == Kind::Flag { prop_assert!(*v <= 1); }
            }
            seen += 1;
        }
        prop_assert_eq!(seen, events);
        prop_assert_eq!(events as usize + dropped as usize, lines.len());
    }

    #[test]
    fn a_line_with_free_text_never_survives(text in "[ -~]{0,120}") {
        if let Ok(e) = line::parse(&text) {
            prop_assert_eq!(e.render().unwrap(), text);
        }
    }
}

#[test]
fn a_sealed_report_is_one_length_and_opens_to_the_same_lines() {
    let identity = age::x25519::Identity::generate();
    let recipient = Recipient::parse(&identity.to_public().to_string()).unwrap();
    let lines: Vec<String> = (0..25)
        .map(|i| line::event(Code::WsOpen, &[], &[], i, 1_765_540_800, 5, 0).unwrap())
        .collect();
    let sealed = seal::seal_to(&[recipient], &meta(), &lines).unwrap();
    // One recipient has one stanza fewer: 98 bytes less.
    assert_eq!(sealed.ciphertext.len(), CIPHERTEXT_LEN - 98);
    let decryptor = age::Decryptor::new_buffered(&sealed.ciphertext[..]).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .unwrap();
    let mut plain = String::new();
    reader.read_to_string(&mut plain).unwrap();
    assert_eq!(
        plain
            .lines()
            .filter(|l| l.contains("\"c\":\"ws.open\""))
            .count(),
        25
    );
}

#[test]
fn the_production_seal_is_the_fixed_length() {
    let sealed = seal::seal(&meta(), &["not a line"]).unwrap();
    assert_eq!(sealed.ciphertext.len(), CIPHERTEXT_LEN);
    assert_eq!((sealed.events, sealed.dropped), (0, 1));
    assert!(seal::id_ok(&sealed.id));
}
