//! Call media for the desktop, behind UniFFI: a relay-only peer link for 1:1 calls ([`PeerLink`]), a LiveKit room
//! for group calls with the phones' per-frame encryption ([`Room`] and [`FrameKeys`]), and the devices of both
//! ([`devices`]), and the screens and windows to share ([`screen_sources`]). Video leaves as RGBA buffers to a
//! [`VideoSink`].
//!
//! `keys` and `secrets` hold what must match the phones byte for byte: the frame key provider and the derivations of
//! a group call's secret. `docs/protocols/group-calls.md` and `group-calls-keywire` in the Android repo are the
//! specification; `tests/vectors/group-calls-vectors.json` is its pinned test file.
//!
//! Concurrency: every exported object is `Send + Sync`; async exports run on a runtime of the crate and need none in
//! the caller. Panics are caught by UniFFI at every export. The crate logs nothing.

mod camera;
pub mod devices;
mod error;
pub mod keys;
mod link;
mod pair;
mod room;
mod runtime;
mod screen;
pub mod sdp;
pub mod secrets;
mod video;

pub use devices::{
    cameras, microphones, select_camera, select_microphone, select_speaker, speakers, Device,
};
pub use error::CallError;
pub use link::{
    Direction, IceCandidate, IceServer, LinkState, PeerLink, PeerLinkEvents, SdpKind, VideoSlot,
};
pub use pair::{CandidateType, SelectedPair};
pub use room::{DropReason, FrameKeys, Room, RoomEvent, RoomListener};
pub use screen::{exclude_windows_from_capture, screen_sources, ScreenKind, ScreenSource};
pub use sdp::VideoCodec;
pub use video::{VideoFrame, VideoSink};

uniffi::setup_scaffolding!();
