//! The closed event table: every code a client may log and the fields each one carries.
//!
//! The table is the whole vocabulary of the log. A line names a code from [`Code`] and gives each
//! field of its row an integer, so no identifier, address, name or message has a place to go. The
//! order of the variants is the ordinal the UniFFI enum and the wasm calls use: append, never
//! insert or reorder.

/// What a field's integer means. The kind fixes its range with the field's `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An ordinal of an enum the app defines, 0 to `max`.
    Enum,
    /// The log2 of a size, a count or a duration, 0 to 40.
    Bucket,
    /// A status the platform already has as a number: an HTTP status, a WebSocket close code, an
    /// errno, a percentage. 0 to 65535.
    Code,
    /// 0 or 1.
    Flag,
}

/// The most a [`Kind::Bucket`] value may be: 2^40 covers a terabyte.
pub const BUCKET_MAX: u16 = 40;

/// One field of an event row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// Which key.
    pub key: Key,
    /// What its value means.
    pub kind: Kind,
    /// The largest value it may hold.
    pub max: u16,
}

const fn en(key: Key, max: u16) -> Field {
    Field {
        key,
        kind: Kind::Enum,
        max,
    }
}
const fn bucket(key: Key) -> Field {
    Field {
        key,
        kind: Kind::Bucket,
        max: BUCKET_MAX,
    }
}
const fn code(key: Key) -> Field {
    Field {
        key,
        kind: Kind::Code,
        max: u16::MAX,
    }
}
const fn flag(key: Key) -> Field {
    Field {
        key,
        kind: Kind::Flag,
        max: 1,
    }
}

macro_rules! keys {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        /// A field name. The same closed list as the codes: a key is never built from text.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(missing_docs)] // the variants are the table's rows, named by `name()`
        #[repr(u16)]
        pub enum Key { $($variant),+ }

        impl Key {
            /// Every key, in ordinal order.
            pub const ALL: &'static [Key] = &[$(Key::$variant),+];

            /// The name written in a line.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Key::$variant => $name),+ }
            }
        }
    };
}

keys! {
    Cold => "cold",
    Locked => "locked",
    Ok => "ok",
    Reason => "reason",
    Err => "err",
    Bucket => "bucket",
    Type => "type",
    Route => "route",
    Close => "close",
    By => "by",
    Kind => "kind",
    Cause => "cause",
    Op => "op",
    Pct => "pct",
    Transport => "transport",
    Provider => "provider",
    Outcome => "outcome",
    Status => "status",
    Size => "size",
    Ice => "ice",
    Dur => "dur",
    Count => "count",
    Attempt => "attempt",
    Stage => "stage",
}

macro_rules! codes {
    ($($variant:ident => $name:literal, $crash:literal, [$($field:expr),*]);+ $(;)?) => {
        /// An event code.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(missing_docs)] // the variants are the table's rows, named by `name()`
        #[repr(u16)]
        pub enum Code { $($variant),+ }

        impl Code {
            /// Every code, in ordinal order.
            pub const ALL: &'static [Code] = &[$(Code::$variant),+];

            /// The name written in a line, such as `ws.close`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Code::$variant => $name),+ }
            }

            /// Whether a line of this code may carry a stack (`st`).
            #[must_use]
            pub const fn is_crash(self) -> bool {
                match self { $(Code::$variant => $crash),+ }
            }

            /// The fields of the row, in the order a line writes them.
            #[must_use]
            pub const fn fields(self) -> &'static [Field] {
                match self { $(Code::$variant => { const ROW: &[Field] = &[$($field),*]; ROW }),+ }
            }
        }
    };
}

codes! {
    AppStart => "app.start", false, [flag(Key::Cold), flag(Key::Locked)];
    LockSet => "lock.set", false, [];
    LockClear => "lock.clear", false, [];
    LockUnlock => "lock.unlock", false, [flag(Key::Ok)];
    LockFail => "lock.fail", false, [en(Key::Reason, 15)];
    DbOpenFail => "db.open_fail", false, [code(Key::Err)];
    ClockSkew => "clock.skew", false, [bucket(Key::Bucket)];
    NetChange => "net.change", false, [en(Key::Type, 7)];
    NetOffline => "net.offline", false, [];
    WsDial => "ws.dial", false, [en(Key::Route, 7)];
    WsOpen => "ws.open", false, [];
    WsAuthRefused => "ws.auth_refused", false, [en(Key::Reason, 31)];
    WsClose => "ws.close", false, [code(Key::Close), flag(Key::By)];
    WsFrameRefused => "ws.frame_refused", false, [en(Key::Kind, 31), en(Key::Reason, 31)];
    WsPingTimeout => "ws.ping_timeout", false, [];
    WsReconnect => "ws.reconnect", false, [bucket(Key::Attempt)];
    SendFail => "send.fail", false, [en(Key::Kind, 15), en(Key::Err, 63), en(Key::Route, 7)];
    SendQueued => "send.queued", false, [bucket(Key::Count)];
    SendRetry => "send.retry", false, [bucket(Key::Attempt)];
    RecvDrop => "recv.drop", false, [en(Key::Reason, 31)];
    RecvDecryptFail => "recv.decrypt_fail", false, [en(Key::Err, 63)];
    RatchetReset => "ratchet.reset", false, [en(Key::Cause, 15)];
    RatchetInitFail => "ratchet.init_fail", false, [en(Key::Err, 15)];
    RatchetSkip => "ratchet.skip", false, [bucket(Key::Count)];
    NaviaErr => "navia.err", false, [en(Key::Op, 255), en(Key::Err, 63)];
    NaviaPanic => "navia.panic", true, [];
    TorBootstrap => "tor.bootstrap", false, [code(Key::Pct), en(Key::Transport, 7)];
    TorFail => "tor.fail", false, [en(Key::Reason, 31)];
    TorCircuitFail => "tor.circuit_fail", false, [en(Key::Reason, 15)];
    PushToken => "push.token", false, [en(Key::Provider, 7), flag(Key::Ok)];
    PushWake => "push.wake", false, [en(Key::Kind, 15), en(Key::Outcome, 15)];
    BlobUp => "blob.up", false, [en(Key::Outcome, 15), code(Key::Status), bucket(Key::Size)];
    BlobDown => "blob.down", false, [en(Key::Outcome, 15), code(Key::Status), bucket(Key::Size)];
    CallSetup => "call.setup", false, [en(Key::Outcome, 15), en(Key::Ice, 7)];
    CallEnd => "call.end", false, [en(Key::Reason, 31), bucket(Key::Dur)];
    PayFund => "pay.fund", false, [en(Key::Outcome, 15), en(Key::Err, 31)];
    BackupExport => "backup.export", false, [en(Key::Outcome, 15)];
    BackupImport => "backup.import", false, [en(Key::Outcome, 15)];
    DeviceLink => "device.link", false, [en(Key::Outcome, 15)];
    DeviceListRefused => "device.list_refused", false, [en(Key::Reason, 15)];
    PrekeyRefill => "prekey.refill", false, [en(Key::Outcome, 15)];
    PrekeyLow => "prekey.low", false, [bucket(Key::Count)];
    DirectoryFail => "directory.fail", false, [code(Key::Status)];
    DbMigrate => "db.migrate", false, [en(Key::Stage, 15), en(Key::Outcome, 15)];
    CrashJvm => "crash.jvm", true, [];
    CrashNative => "crash.native", true, [en(Key::Kind, 31)];
    CrashAnr => "crash.anr", true, [];
    CrashOom => "crash.oom", true, [];
    CrashHang => "crash.hang", true, [];
    DiagDropped => "diag.dropped", false, [code(Key::Count)];
}

impl Code {
    /// The code with this name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Code> {
        Code::ALL.iter().copied().find(|c| c.name() == name)
    }

    /// The code with this ordinal.
    #[must_use]
    pub fn from_ordinal(ordinal: u16) -> Option<Code> {
        Code::ALL.get(usize::from(ordinal)).copied()
    }
}

impl Key {
    /// The key with this name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Key> {
        Key::ALL.iter().copied().find(|k| k.name() == name)
    }

    /// The key with this ordinal.
    #[must_use]
    pub fn from_ordinal(ordinal: u16) -> Option<Key> {
        Key::ALL.get(usize::from(ordinal)).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn names_are_unique_and_ordinals_match_position() {
        let mut seen = HashSet::new();
        for (i, c) in Code::ALL.iter().enumerate() {
            assert!(seen.insert(c.name()), "{} twice", c.name());
            assert_eq!(*c as usize, i);
            assert_eq!(Code::from_name(c.name()), Some(*c));
        }
        for (i, k) in Key::ALL.iter().enumerate() {
            assert_eq!(*k as usize, i);
            assert_eq!(Key::from_name(k.name()), Some(*k));
        }
        assert!(Code::ALL.len() >= 40);
    }

    #[test]
    fn a_row_names_each_key_once_and_a_name_is_plain() {
        for c in Code::ALL {
            let mut keys = HashSet::new();
            for f in c.fields() {
                assert!(keys.insert(f.key), "{} repeats a key", c.name());
                assert!(f.max >= 1);
            }
            assert!(c
                .name()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'));
        }
        for k in Key::ALL {
            assert!(k
                .name()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }
}
