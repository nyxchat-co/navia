//! The one error type of the crate, with stable codes.
//!
//! No variant carries data: Arti's error text can name onion hosts, bridge addresses or relays, so
//! it never reaches a `TorError`, a `Display` or a log line. The `Display` text of every variant is
//! its code, so the exception message a Kotlin or Swift caller sees is the stable code.

/// Why a call failed. Matches over this enum must keep a wildcard arm: variants may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
#[non_exhaustive]
pub enum TorError {
    /// A directory or other config value is unusable. Deterministic: fix the config.
    #[error("invalid_config")]
    InvalidConfig,
    /// An onion host is not a well-formed v3 `.onion` name (length, base32, checksum, version).
    #[error("invalid_onion_host")]
    InvalidOnionHost,
    /// A bridge line does not parse.
    #[error("invalid_bridge_line")]
    InvalidBridgeLine,
    /// A bridge line or PT endpoint names a transport other than `snowflake` or `webtunnel`
    /// (obfs4, meek_lite and plain bridges are refused).
    #[error("unsupported_transport")]
    UnsupportedTransport,
    /// A PT endpoint has port 0 or repeats a transport.
    #[error("invalid_pt_endpoint")]
    InvalidPtEndpoint,
    /// A bridge line uses a transport that has no PT endpoint.
    #[error("missing_pt_endpoint")]
    MissingPtEndpoint,
    /// `start` while a session is running. Call `stop` first.
    #[error("already_started")]
    AlreadyStarted,
    /// A call that needs a running session (`open_port`) while the manager is off, or the session
    /// stopped while the call was in flight.
    #[error("not_started")]
    NotStarted,
    /// Arti could not create its client (state directory unusable or locked by another process).
    #[error("client_init")]
    ClientInit,
    /// The loopback listener could not be bound.
    #[error("listener_failed")]
    ListenerFailed,
    /// The per-session listener cap (64) is reached. Close a port first.
    #[error("too_many_ports")]
    TooManyPorts,
    /// An isolation key is empty or longer than 256 bytes.
    #[error("invalid_isolation_key")]
    InvalidIsolationKey,
    /// Deleting the state or cache directory failed; files may remain.
    #[error("state_io")]
    StateIo,
    /// `wipe` before any `start` or `wipe_paths`: the manager does not know the directories.
    #[error("not_configured")]
    NotConfigured,
    /// A PoW input is out of range (nonce length, empty or oversized DID, bits above the cap).
    #[error("invalid_pow_argument")]
    InvalidPowArgument,
    /// `pow_solve` was cancelled before it found a proof.
    #[error("pow_cancelled")]
    PowCancelled,
    /// A runtime task failed unexpectedly (a panic inside a spawned task, or a thread that could
    /// not start).
    #[error("internal")]
    Internal,
}

impl TorError {
    /// The stable code, identical to the `Display` text.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            TorError::InvalidConfig => "invalid_config",
            TorError::InvalidOnionHost => "invalid_onion_host",
            TorError::InvalidBridgeLine => "invalid_bridge_line",
            TorError::UnsupportedTransport => "unsupported_transport",
            TorError::InvalidPtEndpoint => "invalid_pt_endpoint",
            TorError::MissingPtEndpoint => "missing_pt_endpoint",
            TorError::AlreadyStarted => "already_started",
            TorError::NotStarted => "not_started",
            TorError::ClientInit => "client_init",
            TorError::ListenerFailed => "listener_failed",
            TorError::TooManyPorts => "too_many_ports",
            TorError::InvalidIsolationKey => "invalid_isolation_key",
            TorError::StateIo => "state_io",
            TorError::NotConfigured => "not_configured",
            TorError::InvalidPowArgument => "invalid_pow_argument",
            TorError::PowCancelled => "pow_cancelled",
            TorError::Internal => "internal",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    // Every variant: `code()` is an exhaustive match, so a new variant breaks the build there, and
    // this list is checked against the number of distinct codes.
    const ALL: [TorError; 17] = [
        TorError::InvalidConfig,
        TorError::InvalidOnionHost,
        TorError::InvalidBridgeLine,
        TorError::UnsupportedTransport,
        TorError::InvalidPtEndpoint,
        TorError::MissingPtEndpoint,
        TorError::AlreadyStarted,
        TorError::NotStarted,
        TorError::ClientInit,
        TorError::ListenerFailed,
        TorError::TooManyPorts,
        TorError::InvalidIsolationKey,
        TorError::StateIo,
        TorError::NotConfigured,
        TorError::InvalidPowArgument,
        TorError::PowCancelled,
        TorError::Internal,
    ];

    #[test]
    fn display_is_the_code_and_codes_are_unique() {
        let mut seen = HashSet::new();
        for e in ALL {
            assert_eq!(e.to_string(), e.code());
            assert!(e.code().chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            assert!(seen.insert(e.code()), "duplicate code {}", e.code());
        }
        assert_eq!(seen.len(), ALL.len());
    }
}
