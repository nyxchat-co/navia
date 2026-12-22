//! The one error type of the crate, with stable codes.
//!
//! No variant carries data: libwebrtc's error text can quote a description or a candidate, so it never reaches a
//! `CallError`, a `Display` or a log line. The `Display` text of every variant is its code, which is the message
//! of the exception a Kotlin caller sees.

/// Why a call failed. Matches over this enum must keep a wildcard arm: variants may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
#[non_exhaustive]
pub enum CallError {
    /// A description does not parse, or has the wrong type for the state of the link.
    #[error("invalid_description")]
    InvalidDescription,
    /// A candidate line does not parse.
    #[error("invalid_candidate")]
    InvalidCandidate,
    /// The configuration holds no usable ICE server, or a URL or key that cannot be used.
    #[error("invalid_config")]
    InvalidConfig,
    /// libwebrtc refused the call.
    #[error("webrtc")]
    Webrtc,
    /// No audio device module, or no such device.
    #[error("audio_device")]
    AudioDevice,
    /// The camera cannot be listed, opened or read, or its permission was refused.
    #[error("camera")]
    Camera,
    /// The system refused screen capture: on macOS the Screen Recording permission is not granted, on Wayland the
    /// portal dialog was cancelled.
    #[error("screen_permission")]
    ScreenPermission,
    /// The screen or window cannot be listed or captured: the source is gone, belongs to this process, or the
    /// capturer cannot start.
    #[error("screen_capture")]
    ScreenCapture,
    /// The room did not accept the join.
    #[error("connect")]
    Connect,
    /// The room is up but its selected candidate pair is not a relay candidate: the call must end.
    #[error("not_relayed")]
    NotRelayed,
    /// The link or room is closed.
    #[error("closed")]
    Closed,
}
