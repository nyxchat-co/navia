//! Core business logic - Pure Rust, no FFI dependencies
//!
//! This module contains the core DIDComm functionality without
//! any UniFFI or FFI-specific code. This allows the core logic
//! to be tested and used independently of the FFI layer.

pub mod call_token;
pub mod closing;
pub mod constants;
pub mod devices;
pub mod didcomm;
pub mod health;
pub mod metrics;
pub mod pay;
pub mod validation;
