//! A panic hook that prints where a panic happened and nothing it carried.
//!
//! `catch_unwind` (UniFFI wraps every export in one) stops the unwind but not the hook, and the
//! default hook prints the panic message to stderr first. In this crate a message could name an
//! onion host or a DID, so the hook prints `file:line` only, at most once per second.
//!
//! The hook is process-wide and replaces the previous one without chaining to it (chaining would
//! print the message). It is installed by `TorManager::new`, and not in unit tests, where the
//! default hook's output is what shows a failing assertion.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Once, OnceLock};
use std::time::Instant;

/// Allows one event per `interval_ms`.
pub(crate) struct Throttle {
    interval_ms: u64,
    /// Time of the last allowed event plus one, so that 0 means "never".
    last_plus_one: AtomicU64,
}

impl Throttle {
    pub(crate) const fn new(interval_ms: u64) -> Self {
        Self {
            interval_ms,
            last_plus_one: AtomicU64::new(0),
        }
    }

    pub(crate) fn allow(&self, now_ms: u64) -> bool {
        let last = self.last_plus_one.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last - 1) < self.interval_ms {
            return false;
        }
        self.last_plus_one
            .compare_exchange(last, now_ms + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

/// The line the hook prints: the source location, escaped, and no payload.
pub(crate) fn describe(file: &str, line: u32) -> String {
    format!("navia-tor: panic at {}:{line}", file.escape_default())
}

static ONCE: Once = Once::new();
static THROTTLE: Throttle = Throttle::new(1000);
static START: OnceLock<Instant> = OnceLock::new();

/// Install the hook (once per process).
#[cfg(not(test))]
pub(crate) fn install() {
    ONCE.call_once(|| {
        let start = *START.get_or_init(Instant::now);
        std::panic::set_hook(Box::new(move |info| {
            let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
            if !THROTTLE.allow(now_ms) {
                return;
            }
            match info.location() {
                Some(l) => eprintln!("{}", describe(l.file(), l.line())),
                None => eprintln!("navia-tor: panic"),
            }
        }));
    });
}

/// Unit tests keep the default hook.
#[cfg(test)]
pub(crate) fn install() {
    let _ = (&ONCE, &START, &THROTTLE);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_allows_one_event_per_interval() {
        let t = Throttle::new(1000);
        assert!(t.allow(0));
        assert!(!t.allow(1));
        assert!(!t.allow(999));
        assert!(t.allow(1000));
        assert!(!t.allow(1500));
        assert!(t.allow(2000));
    }

    #[test]
    fn the_line_has_a_location_and_escapes_it() {
        assert_eq!(
            describe("src/manager.rs", 42),
            "navia-tor: panic at src/manager.rs:42"
        );
        assert!(!describe("a\nb\u{1b}[31m.rs", 1).contains(['\n', '\u{1b}']));
    }
}
