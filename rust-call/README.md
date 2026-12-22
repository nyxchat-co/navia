# navia-call

The desktop's call media: the LiveKit Rust SDK and libwebrtc behind a UniFFI library (`navia_call`, a cdylib) that the
Kotlin app loads, with the same per-frame encryption as the phones. It holds the 1:1 peer connection, the group call
room and the device lists. Own workspace and lock, like `rust-tor`. `docs/DESKTOP_INTEGRATION.md` has the API.

| Module | What |
|---|---|
| `link` | `PeerLink`: one relay-only peer connection (offer, answer, ICE, microphone, camera, remote picture) |
| `room` | `Room` and `FrameKeys`: a LiveKit room with the phones' per-frame encryption |
| `devices` | microphones and speakers through libwebrtc's audio device module, cameras through `nokhwa` |
| `camera`, `video` | camera capture into libwebrtc (`nokhwa`, MJPEG through `zune-jpeg`), pictures out as RGBA |
| `screen` | the screens and windows to share (never the process's own) and the capture thread that feeds one into a video source |
| `sdp` | the codec policy: VP8, VP9 and AV1 only, never H.264 or H.265, in what we offer and in what we accept |
| `pair` | the selected candidate pair from the stats, for the relay guard |
| `keys`, `secrets` | the K0 frame key options and the gate's join secret |

`livekit` builds its own peer connections from one shared factory, so a `PeerLink` and a `Room` share one platform
audio device module. A room cannot offer H.264 or H.265 because the patched livekit hands every local offer and remote
description to the filter of `sdp`; a `PeerLink` filters what it creates, sets and receives.

`cargo test` runs the unit tests (SDP policy, selected pairs, pictures, camera decode, the link) and the vector test.
They need no camera, microphone or network.

## Pins

| Crate | Version | Notes |
|---|---|---|
| `livekit` | `=0.13.0` | |
| `libwebrtc` | 0.5.0 | |
| `webrtc-sys` | 0.4.0 | carries the patch below |
| `webrtc-sys-build` | 0.3.22 | downloads the prebuilt libwebrtc `webrtc-a6e4448` |

`webrtc-a6e4448` is `webrtc-sdk/webrtc` at `a6e44487` on `m150_release`, the same M150 line as the phones'
`io.github.webrtc-sdk:android-prefixed:150.7871.10`. Its `KeyProviderOptions` (`api/crypto/frame_crypto_transformer.h`)
has `uncrypted_magic_bytes`, `discard_frame_when_cryptor_not_ready` and `key_size`, so the frame cryptor itself needs
no change.

## What the Rust SDK lacks, and the patch

`livekit::e2ee::key_provider::KeyProviderOptions` exposes the window, salt, failure tolerance, ring size and the
KDF (PBKDF2 or HKDF). Three fields of the libwebrtc struct never reach it, because `webrtc-sys/src/frame_cryptor.cpp`
does not copy them:

| Phone option | Rust 0.13.0 | After `patches/` |
|---|---|---|
| per-participant keys (`sharedKey` false) | yes (`KeyProvider::new`) | yes |
| KDF HKDF | yes | yes |
| ratchet salt = UTF-8 of the call id | yes | yes |
| ratchet window 16, key ring 16, failure tolerance -1 | yes | yes |
| key size 256 bits | **no** (always 128) | `key_size` |
| magic bytes `NYX-GCALL` | **no** | `uncrypted_magic_bytes` |
| discard frame when cryptor not ready | **no** (always false) | `discard_frame_when_cryptor_not_ready` |

The same patches also give libwebrtc's desktop capturer what the SDK keeps private: `Source.pid` (the process that
owns a window, from `CGWindowListCreateDescriptionFromArray`, `GetWindowThreadProcessId` or `_NET_WM_PID`, in
`webrtc-sys/src/window_owner.cpp`), `DesktopCapturer::select_source` (which says whether the source was found),
`set_excluded_window`, and on Wayland a GLib main loop for the portal. `screen` uses them to drop the windows of its own
process before they are listed or captured.

`patches/*.patch` add the three fields to `webrtc-sys` (cxx bridge and `KeyProvider` constructor), `libwebrtc` and
`livekit`. Defaults keep the upstream behaviour (128 bits, no magic, no discard). `scripts/vendor.sh` unpacks the
three crates into `vendor/` and applies them; run it once before any cargo command. Upstream has an open PR for the
key size (livekit/rust-sdks #1807); magic bytes and discard have none.

## Checks

- `cargo test --test vectors`: the derivations, pid and key message of `tests/vectors/group-calls-vectors.json`
  (a copy of `docs/protocols/group-calls-vectors.json` in nyx-android) and the provider options.
- `nyx-call-gate`: joins a room of a mediator (`POST /gcall/join`, relay-only), publishes a tone and reports how
  much of each peer's tone it hears. Two instances with the same keys hear each other; an instance with a wrong key
  hears nothing.

## Phone to desktop

Needs a room that a phone started (its `secret` gives the room, join token and pid key) plus the sender keys, which
reach the desktop in the pairwise ratchet data messages; the gate takes them on the command line instead. See the
PR description for the exact steps.
