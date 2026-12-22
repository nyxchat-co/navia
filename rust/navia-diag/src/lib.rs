//! Diagnostics without identity.
//!
//! The vocabulary of a client's diagnostic log and what turns it into a report, in one pure
//! crate every platform shares: the closed event table ([`codes`]), the line grammar ([`line`]),
//! the fixed-size age seal ([`seal`]) and the proof of work of the upload ([`pow`]), plus the panic
//! hook that records where navia itself panicked ([`panic`]).
//!
//! An event is built from a code and integers. Nothing here takes a string that could hold an
//! identifier, and the seal parses every line again, so a line the store let through by mistake
//! is dropped and counted, never sent. Nothing uploads from here: the crate has no network code,
//! and a report goes out only when the user presses the button.

#![deny(missing_docs)]

pub mod codes;
pub mod line;
pub mod panic;
pub mod pow;
pub mod seal;

pub use codes::{Code, Key};
pub use line::{Event, LineError};
pub use seal::{Meta, SealError, Sealed};

/// The version of navia this crate ships in, written in every report header.
pub const NAVIA_VERSION: &str = env!("CARGO_PKG_VERSION");
