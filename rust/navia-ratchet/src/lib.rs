//! Pairwise Olm ratchet for Navia: vodozemac sessions with a post-quantum ratchet around them, as
//! pure functions from encrypted blobs to encrypted blobs, with a versioned ciphertext envelope. No I/O, no threads, no
//! global state; see README.md for the API, the wire format and the error mapping.

#![deny(missing_docs)]
mod engine;
mod envelope;
mod error;
mod handshake;
mod pq;
mod state;

pub use engine::{
    AccountBlob, Bundle, Decrypted, Encrypted, Inbound, PeerBundle, Plaintext, PublicKey,
    RatchetEngine, SessionBlob, KEY_LEN,
};
pub use envelope::{
    is_pre_key, message_kind, pre_key_one_time_key, pre_key_session_id, MessageKind,
};
pub use error::RatchetError;
pub use handshake::KEM_KEY_LEN;
