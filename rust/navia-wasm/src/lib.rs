//! navia for the operator's browser.
//!
//! DIDComm v2 pack and unpack over `navia-didcomm`, `did:peer` minting and local resolution, and
//! the vault primitives of the organisation's key custody, compiled to `wasm32-unknown-unknown` and
//! exposed with wasm-bindgen (`--target web`). The wasm surface is [`wasm`]; everything under it is
//! plain Rust that the native tests exercise too, so the gateway's and the Android app's own stack
//! can be checked against it.
//!
//! No storage, sockets or sessions here: the worker that owns the module does the I/O, and hands
//! this crate JSON strings and byte arrays.
//!
//! # Secrets
//!
//! The keys of the vault ([`vault::Kek`], [`vault::OperatorKey`],
//! [`vault::Vault`] and [`vault::ContentKey`]) hold their bytes in wiped-on-drop buffers and have no
//! getter for them; the wasm layer hands JS a class handle, never the bytes. No call returns a DID
//! private key or the operator's X25519 private key in any form but sealed. What leaves wasm is
//! sealed or wrapped output, the invite secret (which goes in a link) and public values (an
//! identity, a fingerprint, a signature, an invite's auth token and inviter tag). The vault key is wrapped only to a
//! [`vault::VerifiedOperatorKey`], which has no constructor from bytes alone.
//! Each use of a key takes a subkey under a role label of its own, so a blob sealed for one role
//! does not open in another.

#![deny(missing_docs)]
pub mod blob;
pub mod diag;
pub mod error;
pub mod export;
pub mod messaging;
pub mod ratchet;
pub mod resolver;
pub mod secrets;
pub mod vault;
pub mod wasm;

pub use error::{Error, Result};
