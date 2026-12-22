//! What the app sees of Tor's state, and how it is told about changes.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};

use arti_client::status::BlockageKind;

/// Tor's state as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum TorStatus {
    /// No session: before `start`, and after `stop` or `wipe`.
    Off,
    /// Building a path to the network. `pct` is 0 to 99.
    Bootstrapping {
        /// Rough progress.
        pct: u8,
    },
    /// Connections can be opened.
    Ready,
    /// Arti reports it cannot make progress. It may recover on its own (the status goes back to
    /// `Bootstrapping`), so show it as "waiting", and offer bridges or a restart.
    Stalled {
        /// A stable lowercase code, never Arti's message text: `offline`, `filtered`,
        /// `cant_reach_tor`, `clock_skewed`, `cant_bootstrap`, `blocked`, or `bootstrap_failed`.
        reason: String,
    },
}

/// Receives status changes. Implemented in Kotlin or Swift.
///
/// `Send + Sync`: it is called from a runtime thread of the session, or from the thread that called
/// `start`, `stop` or `set_status_listener`. It may call back into the manager.
#[uniffi::export(with_foreign)]
pub trait StatusListener: Send + Sync {
    /// The status changed. Delivery is coalesced: if several changes happen while a call is still
    /// running, only the latest follows.
    fn on_status(&self, status: TorStatus);
}

/// Map Arti's bootstrap state to a [`TorStatus`].
///
/// `blocked` is the kind of Arti's `blocked()` result, if any. `Disabled` only means "not told to
/// bootstrap yet", so it reads as 0 percent, not as a stall.
pub(crate) fn map_bootstrap(ready: bool, blocked: Option<&BlockageKind>, frac: f32) -> TorStatus {
    if ready {
        return TorStatus::Ready;
    }
    match blocked {
        None | Some(BlockageKind::Disabled) => {}
        Some(kind) => {
            let reason = match kind {
                BlockageKind::Offline => "offline",
                BlockageKind::Filtering => "filtered",
                BlockageKind::CantReachTor => "cant_reach_tor",
                BlockageKind::ClockSkewed => "clock_skewed",
                BlockageKind::CantBootstrap => "cant_bootstrap",
                _ => "blocked",
            };
            return TorStatus::Stalled {
                reason: reason.to_string(),
            };
        }
    }
    let pct = (frac.clamp(0.0, 1.0) * 100.0) as u8;
    TorStatus::Bootstrapping { pct: pct.min(99) }
}

struct HubState {
    status: TorStatus,
    listener: Option<Arc<dyn StatusListener>>,
    /// A newer status (or a new listener) has not been delivered yet.
    dirty: bool,
    /// Some thread is inside `on_status`.
    delivering: bool,
}

/// The current status and the listener. Delivery happens outside the lock, one call at a time, and
/// a listener that calls back into the manager from `on_status` cannot deadlock.
pub(crate) struct StatusHub {
    state: Mutex<HubState>,
}

impl StatusHub {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(HubState {
                status: TorStatus::Off,
                listener: None,
                dirty: false,
                delivering: false,
            }),
        })
    }

    // The state holds plain data, so a poisoned lock is still usable.
    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn current(&self) -> TorStatus {
        self.lock().status.clone()
    }

    /// Record a new status and tell the listener if it differs from the current one.
    pub(crate) fn update(&self, status: TorStatus) {
        {
            let mut s = self.lock();
            if s.status == status {
                return;
            }
            s.status = status;
            s.dirty = true;
        }
        self.deliver();
    }

    /// Replace the listener; a new listener is called once with the current status.
    pub(crate) fn set_listener(&self, listener: Option<Arc<dyn StatusListener>>) {
        {
            let mut s = self.lock();
            s.dirty = listener.is_some();
            s.listener = listener;
        }
        self.deliver();
    }

    fn deliver(&self) {
        loop {
            let (status, listener) = {
                let mut s = self.lock();
                if s.delivering || !s.dirty {
                    // Another thread is delivering and will see `dirty` when it is done.
                    return;
                }
                s.dirty = false;
                match s.listener.clone() {
                    Some(l) => {
                        s.delivering = true;
                        (s.status.clone(), l)
                    }
                    None => return,
                }
            };
            // A listener that throws (a foreign exception surfaces as a panic) must not kill the
            // session's status task.
            let _ = catch_unwind(AssertUnwindSafe(|| listener.on_status(status)));
            let mut s = self.lock();
            s.delivering = false;
            if !s.dirty {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder {
        seen: Mutex<Vec<TorStatus>>,
    }
    impl StatusListener for Recorder {
        fn on_status(&self, status: TorStatus) {
            self.seen.lock().unwrap().push(status);
        }
    }
    fn seen(r: &Recorder) -> Vec<TorStatus> {
        r.seen.lock().unwrap().clone()
    }
    fn boot(pct: u8) -> TorStatus {
        TorStatus::Bootstrapping { pct }
    }

    #[test]
    fn mapping_covers_ready_progress_and_stalls() {
        assert_eq!(map_bootstrap(true, None, 1.0), TorStatus::Ready);
        // Ready wins over a stale blockage.
        assert_eq!(
            map_bootstrap(true, Some(&BlockageKind::Offline), 0.3),
            TorStatus::Ready
        );
        assert_eq!(map_bootstrap(false, None, 0.0), boot(0));
        assert_eq!(map_bootstrap(false, None, 0.426), boot(42));
        // Never 100 until ready; out-of-range fractions are clamped.
        assert_eq!(map_bootstrap(false, None, 1.0), boot(99));
        assert_eq!(map_bootstrap(false, None, 7.0), boot(99));
        assert_eq!(map_bootstrap(false, None, -1.0), boot(0));
        // "Not told to bootstrap yet" is progress zero, not a stall.
        assert_eq!(
            map_bootstrap(false, Some(&BlockageKind::Disabled), 0.0),
            boot(0)
        );
        for (kind, code) in [
            (BlockageKind::Offline, "offline"),
            (BlockageKind::Filtering, "filtered"),
            (BlockageKind::CantReachTor, "cant_reach_tor"),
            (BlockageKind::ClockSkewed, "clock_skewed"),
            (BlockageKind::CantBootstrap, "cant_bootstrap"),
        ] {
            assert_eq!(
                map_bootstrap(false, Some(&kind), 0.5),
                TorStatus::Stalled {
                    reason: code.to_string()
                }
            );
        }
    }

    #[test]
    fn listener_sees_each_change_once_in_order() {
        let hub = StatusHub::new();
        let rec = Arc::new(Recorder::default());
        hub.set_listener(Some(rec.clone()));
        // A new listener learns the current status at once.
        assert_eq!(seen(&rec), vec![TorStatus::Off]);

        hub.update(boot(0));
        hub.update(boot(0)); // same value: no call
        hub.update(boot(40));
        hub.update(TorStatus::Stalled {
            reason: "offline".into(),
        });
        hub.update(boot(80));
        hub.update(TorStatus::Ready);
        hub.update(TorStatus::Off);
        assert_eq!(
            seen(&rec),
            vec![
                TorStatus::Off,
                boot(0),
                boot(40),
                TorStatus::Stalled {
                    reason: "offline".into()
                },
                boot(80),
                TorStatus::Ready,
                TorStatus::Off,
            ]
        );
        assert_eq!(hub.current(), TorStatus::Off);
    }

    #[test]
    fn replaced_and_removed_listeners_stop_hearing() {
        let hub = StatusHub::new();
        let first = Arc::new(Recorder::default());
        let second = Arc::new(Recorder::default());
        hub.set_listener(Some(first.clone()));
        hub.update(boot(10));
        hub.set_listener(Some(second.clone()));
        hub.update(TorStatus::Ready);
        hub.set_listener(None);
        hub.update(TorStatus::Off);
        assert_eq!(seen(&first), vec![TorStatus::Off, boot(10)]);
        assert_eq!(seen(&second), vec![boot(10), TorStatus::Ready]);
        assert_eq!(hub.current(), TorStatus::Off);
    }

    struct Reentrant {
        hub: Mutex<Option<Arc<StatusHub>>>,
        seen: Mutex<Vec<TorStatus>>,
    }
    impl StatusListener for Reentrant {
        fn on_status(&self, status: TorStatus) {
            self.seen.lock().unwrap().push(status.clone());
            let hub = self.hub.lock().unwrap().clone().unwrap();
            // Reads the status and pushes a follow-up change from inside the callback.
            let _ = hub.current();
            if status == boot(1) {
                hub.update(boot(2));
            }
        }
    }

    #[test]
    fn a_listener_may_call_back_into_the_hub() {
        let hub = StatusHub::new();
        let l = Arc::new(Reentrant {
            hub: Mutex::new(Some(hub.clone())),
            seen: Mutex::default(),
        });
        hub.set_listener(Some(l.clone()));
        hub.update(boot(1));
        assert_eq!(
            *l.seen.lock().unwrap(),
            vec![TorStatus::Off, boot(1), boot(2)]
        );
        // Break the Arc cycle.
        *l.hub.lock().unwrap() = None;
    }

    struct Panicker(Mutex<u32>);
    impl StatusListener for Panicker {
        fn on_status(&self, _: TorStatus) {
            *self.0.lock().unwrap() += 1;
            panic!("foreign exception");
        }
    }

    #[test]
    fn a_panicking_listener_does_not_break_delivery() {
        let hub = StatusHub::new();
        let p = Arc::new(Panicker(Mutex::new(0)));
        hub.set_listener(Some(p.clone()));
        hub.update(boot(5));
        hub.update(TorStatus::Ready);
        assert_eq!(*p.0.lock().unwrap(), 3);
        assert_eq!(hub.current(), TorStatus::Ready);
    }
}
