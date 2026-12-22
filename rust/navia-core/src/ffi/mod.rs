//! FFI/UniFFI layer - Thin wrapper around core functionality
//!
//! This module contains all UniFFI-specific code including
//! - UniFFI object definitions
//! - FFI-specific types
//! - Conversions between FFI and core types

pub mod conversions;
pub mod devices;
pub mod diag;
pub mod interface;
pub mod pay;
pub mod ratchet;
pub mod types;
mod unpacked;
