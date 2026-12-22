//! navia-tor: Arti inside navia, exposed to the apps as isolated, allow-listed loopback SOCKS5
//! listeners that demand the session's secret, plus the proof of work the whistle accounts need.
//!
//! Start with [`TorManager`]; see `README.md` for the whole picture and the build notes.
//!
//! Concurrency: every exported type is `Send + Sync`. A `TorManager` runs each session on its own
//! tokio runtime; async exports do not need one in the caller. The crate holds no keys of Nyx; the
//! proxy secret of a session is in memory only.
//!
//! Logging: the crate logs nothing and installs no `tracing` subscriber. Do not install one that
//! prints Arti's events below `warn` in release builds: they can name onion hosts and relays.
//! Panics are caught by UniFFI at every export; a process-wide panic hook keeps their text off stderr.

#![deny(missing_docs)]

pub mod bridges;
pub mod error;
pub mod manager;
pub mod onion;
mod panic_hook;
pub mod pow;
mod secret;
pub mod socks;
pub mod status;
#[cfg(test)]
mod testutil;

pub use bridges::{builtin_snowflake_bridge_lines, PtEndpoint, BUILTIN_SNOWFLAKE_BRIDGE_LINES};
pub use error::TorError;
pub use manager::{TorConfig, TorManager};
pub use pow::{pow_solve, pow_verify, PowCancel};
pub use status::{StatusListener, TorStatus};

uniffi::setup_scaffolding!();
