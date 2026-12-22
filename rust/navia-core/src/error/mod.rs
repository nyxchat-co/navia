//! Error handling module
//!
//! This module defines error types for both the core domain
//! and FFI layer, along with conversions between them.

pub mod ffi;
pub mod specific;
pub mod unified;

pub use self::specific::{
    DidError, PackingError, SerializationError, UnpackingError, ValidationError,
};
pub use self::unified::{NaviaError, NaviaResult};
