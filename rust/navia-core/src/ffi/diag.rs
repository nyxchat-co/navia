//! UniFFI surface of `navia-diag`: the diagnostic log's line writer, its seal and the panic hook.
//!
//! The app builds an event from a [`DiagCode`] and [`DiagField`]s, so a line has no string
//! parameter an identifier could ride in, and the platform's store keeps the line this module
//! returns. At send time `diag_seal` reads every stored line against the table again, drops
//! what does not fit and returns the fixed-size age file for the support keys. The clock, the ring,
//! the SQLCipher table and the upload belong to the platform; see `navia-diag/src/lib.rs`.
//!
//! Nothing here touches the network or the disk. A panic inside navia is recorded as its
//! crate-relative `file:line` by the hook of `diag_install_panic_hook`, and `diag_take_panics`
//! hands those to the app as the stack of a `navia.panic` event.
//!
//! # Concurrency
//!
//! Every function is free of caller state; the panic ring is one mutex, so any number of threads
//! may call.

use navia_diag::{line, panic as diag_panic, seal, Code, Key, LineError, SealError};

/// An event code. The order is the ordinal of `navia_diag::Code`; the table and the fields each
/// code takes are in `navia-diag/src/codes.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DiagCode {
    /// `app.start`
    AppStart,
    /// `lock.set`
    LockSet,
    /// `lock.clear`
    LockClear,
    /// `lock.unlock`
    LockUnlock,
    /// `lock.fail`
    LockFail,
    /// `db.open_fail`
    DbOpenFail,
    /// `clock.skew`
    ClockSkew,
    /// `net.change`
    NetChange,
    /// `net.offline`
    NetOffline,
    /// `ws.dial`
    WsDial,
    /// `ws.open`
    WsOpen,
    /// `ws.auth_refused`
    WsAuthRefused,
    /// `ws.close`
    WsClose,
    /// `ws.frame_refused`
    WsFrameRefused,
    /// `ws.ping_timeout`
    WsPingTimeout,
    /// `ws.reconnect`
    WsReconnect,
    /// `send.fail`
    SendFail,
    /// `send.queued`
    SendQueued,
    /// `send.retry`
    SendRetry,
    /// `recv.drop`
    RecvDrop,
    /// `recv.decrypt_fail`
    RecvDecryptFail,
    /// `ratchet.reset`
    RatchetReset,
    /// `ratchet.init_fail`
    RatchetInitFail,
    /// `ratchet.skip`
    RatchetSkip,
    /// `navia.err`
    NaviaErr,
    /// `navia.panic`
    NaviaPanic,
    /// `tor.bootstrap`
    TorBootstrap,
    /// `tor.fail`
    TorFail,
    /// `tor.circuit_fail`
    TorCircuitFail,
    /// `push.token`
    PushToken,
    /// `push.wake`
    PushWake,
    /// `blob.up`
    BlobUp,
    /// `blob.down`
    BlobDown,
    /// `call.setup`
    CallSetup,
    /// `call.end`
    CallEnd,
    /// `pay.fund`
    PayFund,
    /// `backup.export`
    BackupExport,
    /// `backup.import`
    BackupImport,
    /// `device.link`
    DeviceLink,
    /// `device.list_refused`
    DeviceListRefused,
    /// `prekey.refill`
    PrekeyRefill,
    /// `prekey.low`
    PrekeyLow,
    /// `directory.fail`
    DirectoryFail,
    /// `db.migrate`
    DbMigrate,
    /// `crash.jvm`
    CrashJvm,
    /// `crash.native`
    CrashNative,
    /// `crash.anr`
    CrashAnr,
    /// `crash.oom`
    CrashOom,
    /// `crash.hang`
    CrashHang,
    /// `diag.dropped`
    DiagDropped,
}

/// A field name. The order is the ordinal of `navia_diag::Key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DiagKey {
    /// `cold`
    Cold,
    /// `locked`
    Locked,
    /// `ok`
    Ok,
    /// `reason`
    Reason,
    /// `err`
    Err,
    /// `bucket`
    Bucket,
    /// `type`
    Type,
    /// `route`
    Route,
    /// `close`
    Close,
    /// `by`
    By,
    /// `kind`
    Kind,
    /// `cause`
    Cause,
    /// `op`
    Op,
    /// `pct`
    Pct,
    /// `transport`
    Transport,
    /// `provider`
    Provider,
    /// `outcome`
    Outcome,
    /// `status`
    Status,
    /// `size`
    Size,
    /// `ice`
    Ice,
    /// `dur`
    Dur,
    /// `count`
    Count,
    /// `attempt`
    Attempt,
    /// `stage`
    Stage,
}

/// One field of an event: a key and an integer. Which keys a code takes, and each value's range,
/// is the table's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DiagField {
    /// The key.
    pub key: DiagKey,
    /// The value, within the range the table gives the key under this code.
    pub value: u16,
}

/// Why a diagnostics call refused. The message of every variant is fixed text; no message
/// repeats the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum DiagError {
    /// The line is not in the canonical shape.
    #[error("not a diag/1 line")]
    Syntax,
    /// The code is not in the table.
    #[error("unknown event code")]
    UnknownCode,
    /// The fields are not the code's: one missing, extra or repeated.
    #[error("fields do not match the code")]
    Fields,
    /// A value is out of range.
    #[error("field value out of range")]
    Range,
    /// A bad timestamp or delta bucket.
    #[error("bad timestamp or delta bucket")]
    Time,
    /// A stack on a code that takes none, or a bad frame.
    #[error("bad stack")]
    Stack,
    /// A header value is out of range.
    #[error("bad report header")]
    Header,
    /// The system has no randomness.
    #[error("no randomness")]
    Random,
}

impl From<LineError> for DiagError {
    fn from(err: LineError) -> Self {
        match err {
            LineError::Syntax => DiagError::Syntax,
            LineError::UnknownCode => DiagError::UnknownCode,
            LineError::Fields => DiagError::Fields,
            LineError::Range => DiagError::Range,
            LineError::Time => DiagError::Time,
            LineError::Stack => DiagError::Stack,
        }
    }
}

impl From<SealError> for DiagError {
    fn from(err: SealError) -> Self {
        match err {
            // The support keys are constants, so a bad recipient cannot come from a caller.
            SealError::Header | SealError::Recipient => DiagError::Header,
            SealError::Random => DiagError::Random,
        }
    }
}

/// What the platform knows of itself, for the report header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DiagMeta {
    /// 0 to 4: the platform's ordinal in the app's table.
    pub platform: u8,
    /// The app's build number.
    pub build: u32,
    /// The OS major version only.
    pub os: u16,
    /// The privacy level, 0 to 2.
    pub level: u8,
    /// Events the store dropped before the seal.
    pub dropped: u32,
}

/// A sealed report.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct DiagSealed {
    /// The report id, 10 Crockford base32 characters: the handle for the PUT and the DELETE.
    pub id: String,
    /// The id as the screen shows it, `XXXXX-XXXXX`.
    pub display_id: String,
    /// The age file, always 131,386 bytes: what the PUT carries.
    pub ciphertext: Vec<u8>,
    /// Lines in the report.
    pub events: u32,
    /// Events dropped, by the store and by the seal.
    pub dropped: u32,
}

impl std::fmt::Debug for DiagSealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagSealed")
            .field("events", &self.events)
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

fn code_of(code: DiagCode) -> Code {
    // The two enums list the same rows; `the_enums_match_the_table` pins it.
    Code::from_ordinal(code as u16).expect("DiagCode and Code list the same rows")
}

fn fields_of(fields: &[DiagField]) -> Vec<(Key, u16)> {
    fields
        .iter()
        .map(|f| {
            (
                Key::from_ordinal(f.key as u16).expect("DiagKey and Key list the same keys"),
                f.value,
            )
        })
        .collect()
}

/// Writes the line of an event as the store keeps it: `n` the sequence number, `t_secs` the UTC
/// time (floored here to 600 seconds), `since_prev_ms` the time since the previous event of the
/// run (kept here as a bucket only) and `run` the process run.
///
/// # Errors
/// `Fields` for a field the code does not take, a missing one or a repeat; `Range` for a value out
/// of its range. A crash code without a stack is valid; use `diag_crash_line` to add one.
#[uniffi::export]
pub fn diag_line(
    code: DiagCode,
    fields: Vec<DiagField>,
    n: u32,
    t_secs: u64,
    since_prev_ms: u64,
    run: u32,
) -> Result<String, DiagError> {
    let code = code_of(code);
    Ok(line::event(
        code,
        &fields_of(&fields),
        &[],
        n,
        t_secs,
        since_prev_ms,
        run,
    )?)
}

/// Writes the line of a crash event with its stack: at most 24 frames, 1,024 bytes, each frame
/// a symbol of letters, digits and `_ . $ < > : + / -` that ends in `:<line>` or `+0x<offset>`.
/// A frame of any other shape fails the whole line, so a host name, DID or message is refused.
///
/// # Errors
/// `Stack` for a code that takes no stack, too many or too long frames, or a bad character; the
/// rest as `diag_line`.
#[uniffi::export]
pub fn diag_crash_line(
    code: DiagCode,
    fields: Vec<DiagField>,
    frames: Vec<String>,
    n: u32,
    t_secs: u64,
    since_prev_ms: u64,
    run: u32,
) -> Result<String, DiagError> {
    let code = code_of(code);
    if !code.is_crash() {
        return Err(DiagError::Stack);
    }
    let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
    Ok(line::event(
        code,
        &fields_of(&fields),
        &frames,
        n,
        t_secs,
        since_prev_ms,
        run,
    )?)
}

/// Whether a line is exactly what `diag_line` writes: the store's sink calls it before it keeps a
/// line it did not just build.
#[uniffi::export]
#[must_use]
pub fn diag_line_valid(line: String) -> bool {
    line::parse(&line).is_ok()
}

/// Seals a report: the header, the stored lines (oldest first) that fit the grammar, renumbered from
/// 0, then padded with spaces to 128 KiB and encrypted to the two support keys as an age file of
/// a constant length. A line that does not fit is dropped and counted in `dropped`; when more lines
/// fit than the report holds, the oldest go. The platform sends the ciphertext only when the user
/// presses the button.
///
/// # Errors
/// `Header` for a platform above 4 or a level above 2; `Random` without system randomness.
#[uniffi::export]
pub fn diag_seal(meta: DiagMeta, lines: Vec<String>) -> Result<DiagSealed, DiagError> {
    let meta = seal::Meta {
        platform: meta.platform,
        build: meta.build,
        os: meta.os,
        level: meta.level,
        dropped: meta.dropped,
    };
    let sealed = seal::seal(&meta, &lines)?;
    Ok(DiagSealed {
        display_id: seal::display_id(&sealed.id),
        id: sealed.id,
        ciphertext: sealed.ciphertext,
        events: sealed.events,
        dropped: sealed.dropped,
    })
}

/// Installs the panic hook that records where navia panics. Call it once at start; a second call
/// does nothing. It chains to the hook that was there, so the platform's crash handler still runs.
#[uniffi::export]
pub fn diag_install_panic_hook() {
    diag_panic::install();
}

/// The `file:line` of each navia panic since the last call, oldest first, and clears them. Log them
/// as the frames of a `NaviaPanic` event with `diag_crash_line`.
#[uniffi::export]
#[must_use]
pub fn diag_take_panics() -> Vec<String> {
    diag_panic::take()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_enums_match_the_table() {
        let all_codes = [
            DiagCode::AppStart,
            DiagCode::LockSet,
            DiagCode::LockClear,
            DiagCode::LockUnlock,
            DiagCode::LockFail,
            DiagCode::DbOpenFail,
            DiagCode::ClockSkew,
            DiagCode::NetChange,
            DiagCode::NetOffline,
            DiagCode::WsDial,
            DiagCode::WsOpen,
            DiagCode::WsAuthRefused,
            DiagCode::WsClose,
            DiagCode::WsFrameRefused,
            DiagCode::WsPingTimeout,
            DiagCode::WsReconnect,
            DiagCode::SendFail,
            DiagCode::SendQueued,
            DiagCode::SendRetry,
            DiagCode::RecvDrop,
            DiagCode::RecvDecryptFail,
            DiagCode::RatchetReset,
            DiagCode::RatchetInitFail,
            DiagCode::RatchetSkip,
            DiagCode::NaviaErr,
            DiagCode::NaviaPanic,
            DiagCode::TorBootstrap,
            DiagCode::TorFail,
            DiagCode::TorCircuitFail,
            DiagCode::PushToken,
            DiagCode::PushWake,
            DiagCode::BlobUp,
            DiagCode::BlobDown,
            DiagCode::CallSetup,
            DiagCode::CallEnd,
            DiagCode::PayFund,
            DiagCode::BackupExport,
            DiagCode::BackupImport,
            DiagCode::DeviceLink,
            DiagCode::DeviceListRefused,
            DiagCode::PrekeyRefill,
            DiagCode::PrekeyLow,
            DiagCode::DirectoryFail,
            DiagCode::DbMigrate,
            DiagCode::CrashJvm,
            DiagCode::CrashNative,
            DiagCode::CrashAnr,
            DiagCode::CrashOom,
            DiagCode::CrashHang,
            DiagCode::DiagDropped,
        ];
        assert_eq!(all_codes.len(), Code::ALL.len());
        for (mine, theirs) in all_codes.iter().zip(Code::ALL) {
            assert_eq!(format!("{mine:?}"), format!("{theirs:?}"));
        }
        let all_keys = [
            DiagKey::Cold,
            DiagKey::Locked,
            DiagKey::Ok,
            DiagKey::Reason,
            DiagKey::Err,
            DiagKey::Bucket,
            DiagKey::Type,
            DiagKey::Route,
            DiagKey::Close,
            DiagKey::By,
            DiagKey::Kind,
            DiagKey::Cause,
            DiagKey::Op,
            DiagKey::Pct,
            DiagKey::Transport,
            DiagKey::Provider,
            DiagKey::Outcome,
            DiagKey::Status,
            DiagKey::Size,
            DiagKey::Ice,
            DiagKey::Dur,
            DiagKey::Count,
            DiagKey::Attempt,
            DiagKey::Stage,
        ];
        assert_eq!(all_keys.len(), Key::ALL.len());
        for (mine, theirs) in all_keys.iter().zip(Key::ALL) {
            assert_eq!(format!("{mine:?}"), format!("{theirs:?}"));
        }
    }

    #[test]
    fn a_line_comes_out_in_the_rows_order_and_a_stranger_is_refused() {
        let fields = vec![
            DiagField {
                key: DiagKey::By,
                value: 1,
            },
            DiagField {
                key: DiagKey::Close,
                value: 1006,
            },
        ];
        let text = diag_line(DiagCode::WsClose, fields, 412, 1_765_540_800, 12_000, 7).unwrap();
        assert_eq!(
            text,
            r#"{"v":1,"n":412,"t":1765540800,"d":4,"r":7,"c":"ws.close","f":{"close":1006,"by":1}}"#
        );
        assert!(diag_line_valid(text));
        assert_eq!(
            diag_line(DiagCode::WsClose, vec![], 0, 0, 0, 0),
            Err(DiagError::Fields)
        );
        assert_eq!(
            diag_crash_line(DiagCode::WsOpen, vec![], vec![], 0, 0, 0, 0),
            Err(DiagError::Stack)
        );
        assert!(diag_line(
            DiagCode::CrashNative,
            vec![DiagField {
                key: DiagKey::Kind,
                value: 1
            }],
            0,
            0,
            0,
            0
        )
        .is_ok());
        assert_eq!(
            diag_crash_line(
                DiagCode::CrashJvm,
                vec![],
                vec!["did:peer:2.abc def".into()],
                0,
                0,
                0,
                0
            ),
            Err(DiagError::Stack)
        );
        assert!(!diag_line_valid("free text".into()));
    }

    #[test]
    fn a_seal_is_the_fixed_length_and_names_its_id() {
        let meta = DiagMeta {
            platform: 0,
            build: 1,
            os: 15,
            level: 1,
            dropped: 0,
        };
        let line = diag_line(DiagCode::WsOpen, vec![], 0, 1_765_540_800, 0, 0).unwrap();
        let sealed = diag_seal(meta, vec![line, "stray".into()]).unwrap();
        assert_eq!(sealed.ciphertext.len(), seal::CIPHERTEXT_LEN);
        assert_eq!((sealed.events, sealed.dropped), (1, 1));
        assert_eq!(sealed.display_id.len(), 11);
        assert_eq!(
            diag_seal(
                DiagMeta {
                    platform: 9,
                    ..meta
                },
                vec![]
            )
            .unwrap_err(),
            DiagError::Header
        );
    }

    #[test]
    fn the_crate_and_the_core_share_a_version() {
        assert_eq!(navia_diag::NAVIA_VERSION, env!("CARGO_PKG_VERSION"));
    }
}
