//! Global constants for the navia library

/// Maximum message size in bytes (1MB)
pub const MAX_MESSAGE_SIZE: usize = 1_048_576;

/// Length in bytes of the seed the database key is derived from: exactly this many, no more, no less
pub const SEED_LEN: usize = 32;

/// Maximum DID string length
pub const MAX_DID_LEN: usize = 2048;

/// Maximum URI string length
pub const MAX_URI_LEN: usize = 2048;

/// Maximum storage key length
pub const MAX_KEY_LEN: usize = 255;

/// Maximum storage category name length
pub const MAX_CATEGORY_LEN: usize = 64;

/// Largest frame the app puts on the mediator's socket, in bytes (4 MiB): the cap the mediator
/// sets with `MAX_MESSAGE_SIZE`, above which it closes the socket. `pack_direct`
/// and `pack_routed` refuse a frame over it, so an oversize message costs an error on the device
/// and not the connection. A body under `MAX_MESSAGE_SIZE` can still reach it: JSON escaping
/// takes a control character to six bytes and the sealed-sender wire has four base64 layers.
pub const MAX_FRAME_SIZE: usize = 4 << 20;
