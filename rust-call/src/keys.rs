use livekit::e2ee::key_provider::{KeyDerivationAlgorithm, KeyProvider, KeyProviderOptions};
use livekit::e2ee::{E2eeOptions, EncryptionType};

/// The trailer at the end of a blank frame the SFU injected itself (a server-injected frame, SIF).
/// When the SFU sends a non-empty `sif_trailer` at join, the SDK replaces these bytes with it, on the phones and here
/// (the patched livekit skips an empty trailer, as livekit-android does). libwebrtc passes a frame with this trailer on
/// undecrypted only if the rest is byte for byte one of LiveKit's fixed blank frames (Opus or PCM silence, the tiny VP8
/// or H.264 black key frame; `IsKnownSifPayload`), and drops any other frame that carries it.
pub const MAGIC: &[u8] = b"NYX-GCALL";
pub const KEY_INDEX: i32 = 0;
pub const RATCHET_WINDOW: i32 = 16;
pub const KEY_RING: i32 = 16;
pub const KEY_BITS: i32 = 256;

/// The options of `LiveKitGroupCallMedia.kt` (nyx-android), field for field: HKDF, 256-bit frame keys, ratchet salt
/// the UTF-8 bytes of the call id, window 16, ring 16, failure tolerance -1, the `NYX-GCALL` magic bytes, and frames
/// dropped while a cryptor has no key. `sharedKey` is false because `KeyProvider::new` is the per-participant provider.
pub fn key_provider_options(call_id: &str) -> KeyProviderOptions {
    KeyProviderOptions {
        ratchet_window_size: RATCHET_WINDOW,
        ratchet_salt: call_id.as_bytes().to_vec(),
        uncrypted_magic_bytes: MAGIC.to_vec(),
        failure_tolerance: -1,
        key_ring_size: KEY_RING,
        discard_frame_when_cryptor_not_ready: true,
        key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
        key_size: KEY_BITS,
    }
}

pub fn key_provider(call_id: &str) -> KeyProvider {
    KeyProvider::new(key_provider_options(call_id))
}

/// livekit 0.13.0 turns data-channel encryption on for `RoomOptions::encryption` and leaves it off for the deprecated
/// `e2ee`. It must stay off: a `key` message encrypted with the key it delivers could not be read, so callers set `e2ee`.
pub fn e2ee_options(provider: KeyProvider) -> E2eeOptions {
    E2eeOptions {
        encryption_type: EncryptionType::Gcm,
        key_provider: provider,
    }
}
