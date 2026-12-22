//! The panic hook: where navia panicked, as `file:line`, and nothing else.
//!
//! [`install`] adds a hook that keeps the crate-relative location of each panic in a small ring and
//! then calls the hook that was there. The message and the payload are never read, since a
//! panic message may carry whatever the failing code formatted into it. The app takes the ring
//! with [`take`] and logs it as the stack of a `navia.panic` event.

use std::collections::VecDeque;
use std::sync::{Mutex, Once, PoisonError};

use crate::line::{frame_char_ok, MAX_FRAMES, MAX_FRAME_BYTES, MAX_STACK_BYTES};

static RING: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static ONCE: Once = Once::new();

/// A path as `navia-core/src/ffi/diag.rs`: from the first component named `navia*`, or the file
/// name alone for code outside the workspace, with every byte the frame grammar refuses replaced.
fn relative(file: &str) -> String {
    let parts: Vec<&str> = file.split(['/', '\\']).collect();
    // The last `navia*` directory before `src`: a git checkout has the repository's own directory
    // and a revision above the crate's.
    let src = parts
        .iter()
        .rposition(|p| *p == "src")
        .unwrap_or(parts.len());
    let tail = match parts[..src].iter().rposition(|p| p.starts_with("navia")) {
        Some(i) => parts[i..].join("/"),
        None => format!("ext/{}", parts.last().copied().unwrap_or("")),
    };
    let mut out: String = tail
        .bytes()
        .map(|b| if frame_char_ok(b) { char::from(b) } else { '_' })
        .collect();
    out.truncate(MAX_FRAME_BYTES - 8);
    out
}

fn record(file: &str, line: u32) {
    let entry = format!("{}:{line}", relative(file));
    let mut ring = RING.lock().unwrap_or_else(PoisonError::into_inner);
    if ring.len() == MAX_FRAMES {
        ring.pop_front();
    }
    ring.push_back(entry);
}

/// Installs the hook once; a second call does nothing. It chains to the hook that was installed
/// before it, so the platform's own crash handling still runs.
pub fn install() {
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(location) = info.location() {
                record(location.file(), location.line());
            }
            previous(info);
        }));
    });
}

/// The locations recorded since the last call, oldest first, and clears the ring. When they would
/// not fit one stack ([`MAX_STACK_BYTES`]), the oldest are left out.
#[must_use]
pub fn take() -> Vec<String> {
    let all: Vec<String> = RING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain(..)
        .collect();
    let mut bytes = 2;
    let mut from = all.len();
    while from > 0 && bytes + all[from - 1].len() + 3 <= MAX_STACK_BYTES {
        from -= 1;
        bytes += all[from].len() + 3;
    }
    all[from..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ring is global, so the tests that use it take turns.
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn paths_become_crate_relative() {
        assert_eq!(
            relative("/home/x/rust/navia-core/src/ffi/diag.rs"),
            "navia-core/src/ffi/diag.rs"
        );
        assert_eq!(relative("navia-diag/src/seal.rs"), "navia-diag/src/seal.rs");
        assert_eq!(
            relative("/home/a b/.cargo/registry/src/idx/serde-1.0/src/de.rs"),
            "ext/de.rs"
        );
        assert_eq!(
            relative("C:\\w\\navia-wasm\\src\\diag.rs"),
            "navia-wasm/src/diag.rs"
        );
        assert!(relative("/x/navia-a/sr c/\"q\".rs")
            .bytes()
            .all(frame_char_ok));
    }

    #[test]
    fn a_full_ring_still_makes_a_valid_stack() {
        let _turn = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = take();
        for i in 0..40 {
            record("/h/.cargo/git/checkouts/navia-didcomm-0123456789abcdef/abc1234/navia-messaging/src/storage/postgres.rs", 100 + i);
        }
        let frames = take();
        assert!(!frames.is_empty() && frames.len() <= MAX_FRAMES);
        let refs: Vec<&str> = frames.iter().map(String::as_str).collect();
        assert!(crate::line::event(crate::Code::NaviaPanic, &[], &refs, 0, 0, 0, 0).is_ok());
        assert!(frames.last().unwrap().ends_with(":139"));
    }

    #[test]
    fn a_panic_leaves_a_location_and_no_message() {
        let _turn = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        install();
        install();
        let _ = take();
        let result = std::panic::catch_unwind(|| {
            panic!("secret did:peer:2.abc");
        });
        assert!(result.is_err());
        let taken = take();
        assert!(
            taken
                .iter()
                .any(|e| e.starts_with("navia-diag/src/panic.rs:")),
            "{taken:?}"
        );
        assert!(taken
            .iter()
            .all(|e| !e.contains("secret") && !e.contains("did")));
        assert!(take().is_empty());
    }
}
