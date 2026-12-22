//! Navia - Secure DIDComm v2 messaging library for mobile applications.
//!
//! Navia provides a high-performance, secure implementation of the DIDComm v2
//! messaging protocol, designed specifically for mobile applications through
//! Kotlin and Swift bindings via UniFFI.
//!
//! # Features
//!
//! - **DIDComm v2 Protocol**: Full implementation of encrypted, authenticated messaging
//! - **Secure Storage**: Encrypted database using Askar with hardware-backed keys
//! - **Peer DID Support**: Generate and manage did:peer identifiers
//! - **Cross-Platform**: Native bindings for Kotlin (Android) and Swift (iOS)
//! - **Async/Await**: Modern async API for all I/O operations
//! - **Batch Operations**: Efficient bulk storage operations
//!
//! # Architecture
//!
//! The library is organized in layers:
//!
//! ```text
//! ┌─────────────────────────────────┐
//! │   Mobile App (Kotlin/Swift)     │
//! ├─────────────────────────────────┤
//! │        UniFFI Bindings          │
//! ├─────────────────────────────────┤
//! │      FFI Layer (types.rs)       │
//! ├─────────────────────────────────┤
//! │    Core Logic (handler.rs)      │
//! ├─────────────────────────────────┤
//! │  Storage (messaging library)    │
//! └─────────────────────────────────┘
//! ```
//!
//! # Quick Start
//!
//! ## Kotlin Example
//!
//! ```kotlin
//! // Initialize
//! val didcomm = DidComInterface("")
//! didcomm.open("/data/navia.db", secureKeyGen())
//!
//! // Generate a DID that names its mediator: the service uri is the mediator's origin and the
//! // routing key is its DID
//! val myDid = didcomm.generateDid("https://mediator.example.com", listOf(mediatorDid))
//!
//! // Send a message to a peer
//! val message = DidCommMessage(
//!     id = UUID.randomUUID().toString(),
//!     msgType = "https://didcomm.org/basicmessage/2.0/message",
//!     body = """{"content": "Hello!"}""",
//!     from = myDid,
//!     to = listOf(recipientDid),
//!     createdTime = null
//! )
//! val packed = didcomm.packRouted(message, myDid, recipientDid)
//! // send packed.frame to the mediator at packed.serviceEndpoint; its ACK or NACK names packed.ackId
//!
//! // Receive: only a message whose sender is proven comes back
//! val received = didcomm.unpack(frame)
//! ```
//!
//! # Security Considerations
//!
//! - **Encryption at Rest**: All stored data is encrypted using Askar
//! - **Key Management**: Private keys never leave secure storage
//! - **Hardware Security**: Integrates with Android Keystore / iOS Keychain
//! - **Message encryption**: messages use static-key DIDComm authcrypt/anoncrypt; forward secrecy
//!   comes from the pairwise ratchet (navia-ratchet), which the app layers inside the message body
//! - **Sealed sender**: a frame for a peer is `anoncrypt(authcrypt)` inside an anoncrypted
//!   forward, so the mediator reads no sender; nothing is signed. `unpack` returns a message only
//!   when its sender is proven and its `created_time` and `expires_time` are current
//!
//! # Performance
//!
//! - **Async I/O**: Non-blocking operations using Tokio
//! - **Batch Operations**: Minimize database transactions
//! - **Native Performance**: Rust core with minimal FFI overhead
//! - **16KB Alignment**: Optimized for Android 15+ requirements

#![deny(missing_docs)]

// Internal modules
pub mod core;
pub mod error;

// FFI layer (only public interface)
pub mod ffi;

// Re-export the FFI interface for UniFFI
pub use ffi::interface::DidComInterface;
pub use ffi::types::DidCommError;

uniffi::setup_scaffolding!();
