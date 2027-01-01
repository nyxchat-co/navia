# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Fixed
- `navia_call`: an offer carries the directions of the call's plan. It went out as send only, so the side that made the
  call heard and saw nothing.
- `navia_call`: a camera without 1280x720 in MJPEG, such as the one of every Mac, opens in the nearest format it has.

## 6.9.0

### Added
- The closing of a DID: `sign_did_closing(did)` signs, with the DID's own `#key-1`, that the DID is closed for ever, and
  `verify_did_closing(blob)` checks it and returns the DID (`docs/protocol.md`, 5.15). A mediator that is handed one
  closes the DID. Test vectors: `closing_kat.json`, and the closing members of `sync_v1.json` (`close` in
  `device-keys`, the items `closings-want` and `closings`).

## 6.8.0

### Changed
- `navia_call` group calls: the room no longer subscribes to anything by itself (`auto_subscribe` is off). A remote
  track is subscribed only when the SFU announced it as GCM-encrypted and its pseudonym is in the new
  `Room.setProven(pids)` list, so a track published with no encryption, or from a participant without a key, is never
  played. `RoomEvent.RemotePresent` and `RoomEvent.RemoteLeft` carry the participant `sid`, so the app can tell a new
  session under the same pseudonym from the old one. `Room.showVideoOf` now also gates the cameras by that list.
- The UniFFI surface of `navia_call` changed (`RemotePresent(pid, sid, existing)`, `RemoteLeft(pid, sid)`,
  `setProven`); the AAR, `navia_core` and `navia_tor` are unchanged.

## 6.7.1

### Fixed
- The iOS static libraries (`libnavia_core.a` in both slices of `navia_coreFFI.xcframework`) no longer export
  the 281 `sqlite3_*` symbols of the SQLite that sqlx bundles. An app that links the archive next to its own SQLite
  (GRDB on SQLCipher) had two definitions of every function, and with `-lnavia_core` first its database bound to
  Navia's plain SQLite and opened unencrypted. The build now links the SQLite and the sqlx-sqlite objects into one
  object and makes the names local (`scripts/hide-bundled-sqlite.sh`); Navia's own storage keeps its SQLite, and
  the app's functions are the only ones its code can reach.
- The builds fail when a library exports a SQLite symbol: the XCFramework slices, the Android `libnavia_core.so`
  of both ABIs and the desktop natives (`scripts/verify-no-sqlite-symbols.sh`). The Android and desktop libraries
  already exported none.

- The UniFFI surface, the Android AAR, `navia_tor`, `navia_call` and the natives are unchanged.

## 6.7.0

### Added
- Screen and window sharing in `navia_call`, for 1:1 and group calls.
  - `screenSources()` lists the displays and windows (`ScreenSource(id, title, kind)`, `kind` `SCREEN` or `WINDOW`)
    without the windows of the app's own process; `excludeWindowsFromCapture(windowIds)` keeps further native
    windows out of the list and out of captures.
  - `PeerLink.setScreenShare(sourceId)` replaces what the video sender sends with the screen, and `null` puts the
    camera back; no renegotiation and no second video section, so a peer that shows the remote video already shows
    the screen. `PeerLinkEvents.onScreenShareEnded()` is called when the screen or window goes away.
  - `Room.setScreenShare(sourceId)` publishes a second video track with LiveKit's `screen_share` source (VP8, no
    simulcast, 15 pictures a second, 1.5 Mbit/s) under the call's `FrameKeys`, and unpublishes it again if the
    room's frame cryptor has not taken it. `Room.setScreenSink(sink, maxEdge)` and `RoomEvent.RemoteScreen(pid,
    sharing)` receive the share of another participant; `RoomEvent.ScreenShareEnded` reports ours going away.
  - `CallException` gains `ScreenPermission` (macOS Screen Recording not granted, or the Wayland portal dialog
    cancelled) and `ScreenCapture` (the source is gone, belongs to this process, or cannot be captured).
  - The capture thread stops and ends on `hangUp()` and `disconnect()`. `docs/DESKTOP_INTEGRATION.md` says what each
    OS needs.

### Changed
- `rust-call` patches `webrtc-sys` and `libwebrtc` further: the capture sources carry the process that owns the
  window (`CGWindowListCreateDescriptionFromArray` on macOS, `GetWindowThreadProcessId` on Windows, `_NET_WM_PID` on
  X11), the capturer can select a source and say whether it was found, and takes an excluded window. On Wayland a
  GLib main loop runs for the portal.
- On Linux `libnavia_call` now depends on `libglib-2.0`, `libgobject-2.0` and `libgio-2.0` (libwebrtc's portal capturer
  calls them); the arm64 cross build links empty stand-ins for them, and `verify-desktop-natives.sh` checks the
  dependency.
- `PeerLinkEvents` has a new method, `onScreenShareEnded`; `RoomEvent` has two new cases, `RemoteScreen` and
  `ScreenShareEnded`.

- The Android AAR, the iOS XCFrameworks, `navia_core`, `navia_tor` and the natives are unchanged.

### Fixed
- `PeerLink` and `Room.setCamera` panicked when called from a thread without a Tokio runtime, which is every call
  from Kotlin: libwebrtc's video source starts a task, so it is now created inside the runtime of the crate.

## 6.6.0

### Added
- The desktop call library, apart from the natives because it carries libwebrtc:
  `navia-call-<os>-<arch>-<version>.zip` (`libnavia_call`, a `SHA256SUMS` of the files and the
  licence texts, libwebrtc's among them) for `macos-arm64`, `macos-x64`, `windows-x64`,
  `linux-x64` and `linux-arm64`, and `navia-call-<version>.jar` (`uniffi.navia_call`, compiled for
  Java 17). Built by `scripts/build-for-desktop.sh --call`; CI builds the five zips and the jar and
  `scripts/verify-desktop-natives.sh` checks them like the natives (CPU, glibc 2.35, no dynamic
  OpenSSL).
- `navia_call` from `rust-call`: `PeerLink` (a relay-only 1:1 peer connection: offer, answer,
  remote description, ICE candidates and servers, microphone and camera with mute, remote and local
  pictures as RGBA), `Room` and `FrameKeys` (a LiveKit group call with the per-frame encryption of
  the phones and a relay guard that ends the call on a non-relay candidate pair), and the lists
  and selection of microphones, speakers and cameras. Only VP8, VP9 and AV1 are offered or
  accepted; H.264 and H.265 are removed from descriptions and codec preferences. See
  `docs/DESKTOP_INTEGRATION.md`.

### Changed
- `rust-call` patches `livekit`, `libwebrtc` and `webrtc-sys` further: a hook that filters the
  descriptions of a room, `set_direction` and `local_description` on the peer connection, and the
  bundle policy, RTCP mux and AES-GCM SRTP settings of the phones. `scripts/vendor.sh` takes
  `--platform` and `--crates-only`.
- `THIRD_PARTY_NOTICES.md` lists the crates of `rust-call` as well.
- The Android AAR, the iOS XCFrameworks, `navia_core`, `navia_tor` and the natives are unchanged.

## 6.5.0

### Added
- Desktop release assets. `navia-desktop-<version>.jar` holds the UniFFI Kotlin classes of
  `navia_core` and `navia_tor` for the JVM (JNA and kotlinx-coroutines come from the app), and
  `navia-natives-<os>-<arch>-<version>.zip` holds the native libraries for `macos-arm64`,
  `macos-x64`, `windows-x64`, `linux-x64` and `linux-arm64`: `libnavia_core`, `libnavia_tor`, the
  pluggable-transport child process `nyx-pt`, a `SHA256SUMS` of the files and the licence texts.
  Built by `scripts/build-for-desktop.sh`; CI builds the five zips on their own OS (Linux arm64
  and macOS x64 cross-compiled) and runs `android/jvm-tests` (`RatchetVectorTest`, the interop
  driver, the `navia_tor` bindings, `tor-socks`) against the jar and the natives on Linux, macOS
  and Windows. See `docs/DESKTOP_INTEGRATION.md`.
- `go-pt/cmd/nyx-pt`: the Snowflake and webtunnel clients of `go-pt` as a child process. It prints
  one JSON line with its two loopback SOCKS5 ports and ends when its stdin closes, so it dies with
  the app. A Go runtime inside the JVM fights over signal handlers, which is why it is a process.
  Still Snowflake and webtunnel only: no obfs4, meek, Lyrebird or IPtProxy.

### Changed
- `THIRD_PARTY_NOTICES.md` and `go-pt/LICENSES.md` cover the desktop targets (the crates only they
  pull in, such as the `windows-*` crates, and `nyx-pt`'s Go modules).
- The Android AAR, the iOS XCFrameworks and the library code are unchanged.

## 6.4.0

### Added
- New crate `navia-diag` (pure Rust, builds for `wasm32-unknown-unknown`): the diagnostics lane N1.
  `codes.rs` is the closed event table (integer fields only, no string parameter), `line.rs` the
  `diag/1` line grammar (canonical form, `t` floored to 600 s, a stack only on crash codes, limited
  to symbol characters), `seal.rs` the report seal (header and lines padded with spaces to 131,072
  bytes, then an age v1 file to two support recipients, always 131,386 bytes), `pow.rs` `pow-v1` (solve and check)
  with `diag:<id>` in the DID slot, `panic.rs` the panic hook (`file:line` only, never the
  message) and `bin/diag-render.rs` (a decrypted report as text, `--ts` for the table as
  TypeScript). Vectors: `navia-diag/tests/vectors/diag-v1.json`, written by an independent Python script.
- UniFFI exports `diag_line`, `diag_crash_line`, `diag_line_valid`, `diag_seal`,
  `diag_install_panic_hook` and `diag_take_panics`, with the enums `DiagCode` and `DiagKey`, and
  the same calls in `navia-wasm` (`diag_codes`, `diag_keys`, `diag_line`, `diag_crash_line`,
  `diag_line_valid`, `diag_seal`, `diag_install_panic_hook`, `diag_take_panics`).
- Nothing uploads from navia: the crate has no network code, and the apps send a sealed report only
  when the user presses the button.

### Changed
- The age file is written by `navia-diag` itself and not by the `age` crate, which adds a random
  "grease" stanza of up to 99 bytes to every file it writes, so its output has no fixed length. The
  format is the same age v1 (`age -d` opens it) and the tests open every file with the `age` crate.

## 6.2.1

### Added
- `pre_key_one_time_key(ct)` in `navia-ratchet`, the FFI `ratchet_pre_key_one_time_key` and the wasm
  `ratchet_pre_key_one_time_key`: the 32-byte one-time key a pre-key message names, read from the
  header. A normal or truncated message is refused with `Malformed`. A receiver checks it against
  the spare it parked before it applies an in-band device list.

### Changed
- `docs/protocol.md` 2.7, 4.10 and 7.6: a device list belongs to one ratchet identity key of its
  root (list generation); the `init` body gains an optional `devices` member; a restore on a new
  phone no longer runs `did-rebind`. `docs/whitepaper.md` follows.

## 6.2.0

### Added
- Signed device lists for linked devices (protocol.md 2.7, 7.6, 7.7). `sign_device_list(root_did,
  version, devices)` and `verify_device_list(blob, expected_root)` on `DidComInterface` (a list
  that names another root is refused), and the free function `device_list_tag(blob)`. Tags are
  base64url strings, so Kotlin compares them by value. The list is `"NYXD" || 0x01 || u32 version || u16 len || root DID || u8
  n || n x (u16 len || device DID || ik[32]) || sig[64]`, signed with the root DID's own `#key-1`
  Ed25519 key under the label `nyx-devices/v1`, with at most four linked devices; its tag is
  `SHA-256(blob)[..8]`. `sign_device_list` fails with `PackingError` when the root's key is not
  in the store (every device but the main one) and with `ValidationError` for a list a receiver
  would refuse. `verify_device_list` resolves the root DID to its key, so it needs no store.
  Records `LinkedDevice` and `VerifiedDeviceList`. `core::devices` has `initial_version` and
  `next_version` for the random version scheme of protocol.md 7.6.
- `tests/fixtures/devices_kat.json`: the known-answer vector, signed outside this crate by
  `make_devices_kat.py`, a pure-Python RFC 8032 Ed25519, with distinct keys for the root and
  each device. `tests/fixtures/sync_v1.json`: body fixtures of `devices`, `spare`, `link`,
  `link-accept`, `sync` and `dl`, and the `elsewhere` reason of `navia-call/1.0/end`. The apps
  replay both.

### Changed
- `docs/protocol.md` and `docs/whitepaper.md` describe linked devices (sections 2.7, 7.6, 7.7 and
  15). Nothing on the wire changes for an account with one device, and the ratchet vectors do not
  change.

## 6.1.0

### Added
- `call_token(own_did, peer_did)` and `call_verifier(own_did, peer_did)` on `DidComInterface`: the
  per-direction ring token of a call and its verifier, which replace the peer DID the mediator was
  given to filter calls. Both sides derive the token from the static X25519 secret their two
  pairwise DIDs share (the `#key-2` secret of `own_did` against the first key agreement key of
  `peer_did`): `token = HKDF-SHA256(ikm = secret, salt = "navia/call-token/1", info = callee_did ||
  0x00 || caller_did, L = 32)` and `verifier = SHA-256("navia/call-verifier/1" || token)`.
  `call_token(a, b)` is the token that rings `b`; `call_verifier(b, a)` is the hash of that same
  token, which `b` gives the mediator. A low-order peer key (an all-zero shared secret), an unknown
  own DID and a peer without an X25519 key agreement key are `PackingError`. The shared secret and
  the token buffers wipe on drop.
- `tests/fixtures/call_token_kat.json`: the known-answer vector, with the RFC 7748 keys, both
  directions in hex and base64url, and the low-order points that must be refused. The apps replay it.

## 6.0.0

### Changed
- **Breaking.** Every DID minted by `generate_peer_did` (navia-core) and `mint_did` /
  `generate_did` (navia-wasm) has an X25519 key-agreement key (`#key-2`, `OKP`/`X25519`) in place
  of the P-256 one, so no long-term secret of ours runs on `p256` any more. The verification key
  stays Ed25519 (`#key-1`). A DID minted before this version cannot authcrypt with a DID minted
  after it: replace every DID of a deployment together. Frames are a little shorter (`epk` has no
  `y`, DIDs are shorter).
- navia-didcomm and navia-messaging 5.0.1.
- The `create_jwk` function is gone; the private JWK of the Ed25519 key is built inside
  `generate_peer_did`.

## 5.2.0

### Added
- Animated images in `navia-wasm`. An `image` item may now claim `image/gif`, `image/webp` or
  `image/apng` (still `image/jpeg` or `image/png`), and its first bytes fit the kind as GIF
  (`GIF87a`, `GIF89a`), WebP (`RIFF`..`WEBP`) or PNG. A descriptor whose animated image states a
  canvas over 50 MP is refused as `dimensions`; 16 384 px a side was already the limit.
- `sanitize_animated(bytes, media_type)` rewrites a GIF, WebP or APNG of at most 10 MiB to the
  parts the attachment protocol keeps, without decoding it, and refuses a broken structure or a
  canvas over 16 384 px a side or 50 MP as `image_refused`.
- `check_organisation_image` also takes a GIF, WebP or APNG of at most 2 MiB that
  `sanitize_animated` leaves unchanged, and its `ImageSize` now carries the `media_type`.
- `DIDCommMessage.created_time` (`Option<u64>`, `createdTime: ULong?`). `pack_direct` stamps a frame
  with it instead of the device clock and sets `expires_time` 30 days after it, so a link that
  follows the mediator's time does not show the skew of the phone's clock. Unset, a frame is
  stamped now as before. The bounds `unpack` applies still hold: a value more than 24 hours ahead
  of the clock fails with `PackingError`. `pack_routed` ignores the field.
- **Breaking** for Rust callers that build a `DIDCommMessage` literal: the new field has to be
  named. Kotlin and Swift callers pass `null` / `nil`.

### Changed
- `sniff_head("image", ...)` reports `fits` for GIF and WebP.
- `BlobDecryptor.for_descriptor_item` holds an image's first bytes to its claimed `media_type` (`image/apng` is PNG bytes).
- `sanitize_animated` returns `undefined` for a PNG without an `acTL` chunk; frames outside the canvas are refused.

## 5.1.0

### Added
- Payment tokens for the subscription: `payVerifyKeysDocument`, `payBlindBatch` and
  `payFinalizeBatch` (Privacy Pass token type 2, blind RSA-2048, RFC 9474 and RFC 9578).
  - `payVerifyKeysDocument(json, directoryPublicKey, minVersion, now)` checks the directory
    signature, the version and the expiry. Any version from 1 up is read; one below `minVersion`
    is refused as `Rollback`, so an old signed document cannot be replayed. The app passes its
    clock as `now` (Unix seconds).
  - `payBlindBatch(json, directoryPublicKey, minVersion, now, epoch, n)` verifies the document
    itself and takes the key of `epoch` out of it, so a key that never went through the
    verification cannot be blinded for. A batch of 1 to 1024 tokens is blinded for one monthly key.
  - `payFinalizeBatch(state, response)` unblinds with the key stored in the blinding state and
    returns tokens only when every signature verifies. The state it is given is wiped when the call
    ends.
  - New errors `Rollback` and `UnknownEpoch`. Stateless and without network code; the vectors are
    those of the issuer.

## 5.0.0 (2026-12-04)

### Changed
- **Breaking**: the ratchet is post-quantum after the handshake too. A sparse post-quantum ratchet
  (SPQR) runs beside Olm: the two sides trade ML-KEM-768 keys and ciphertexts in 32-byte chunks
  inside ordinary frames, and every epoch mixes a fresh KEM secret into the message keys, so a
  session heals after a key compromise even against a quantum attacker. Every message is sealed
  under the post-quantum chain (XChaCha20-Poly1305) before Olm sees it, and the envelope carries a
  32-byte HMAC-SHA-256 tag. `navia-ratchet`'s `README.md` has the construction.
  - Envelope version 3: version 2 is refused as `malformed`. A message is 61 bytes larger than in
    version 2 when it carries no key material, and at most 1 279 more with a full key. The size
    padding of `navia-ratchet` is gone; the frame is padded once, where it is packed.
  - Session blobs carry a post-quantum state section: blobs of 4.x do not open (`bad_pickle`).
    Nothing is migrated: every installation resets its ratchet sessions and its test data.
  - Both sides must run 5.0.0; a 4.x peer's frames are `malformed` and the other way round.
- `ratchet-v3.json` replaces `ratchet-v2.json`; each message step records `epoch`, the receiver's
  `pq_epoch` after it, and the Rust, navia-core, navia-wasm, Kotlin and Swift runners assert it. The
  consumers' copies, and the operator web's, must be replaced.
- navia-core and navia-wasm 5.0.0.

### Added
- `RatchetEngine.session_pq_epoch(session)` (navia-core; `sessionPqEpoch` in Kotlin and Swift) and
  `Engine.pq_epoch(session)` (navia-wasm): the number of completed post-quantum epochs of a session.
  The two sides differ by at most one, and it rises while both keep sending.
- Frame size tests for the post-quantum ratchet in `navia-core/tests/frame_sizes_test.rs` and
  `navia-wasm/tests/frame_sizes.rs`: in each of the five KEM states, a normal frame of any
  plaintext length from 0 to 1 536 bytes stays on the 4 096 rung. The largest inner message of a
  normal frame that stays on 4 096 in every state is 1 868 bytes, and the largest of a pre-key
  frame is 702 (it was 763). The padding ladder is unchanged.

## 4.0.0 (2026-12-03)

### Changed
- **Breaking**: the ratchet handshake is hybrid post-quantum (X25519 plus ML-KEM-768, combined with
  HKDF-SHA-256 over the full transcript) on vodozemac 0.12.0 and libcrux-ml-kem 0.0.12. The UniFFI
  and wasm surfaces of `RatchetEngine` change:
  - `RatchetBundle` gains `kem` (the ML-KEM-768 encapsulation key, 1 184 bytes) and `caps` (the
    capability byte, 0 in this release).
  - `start_outbound(account, peer_ik, peer_otk, peer_kem, peer_caps)`: a `peer_kem` that is not
    1 184 bytes is `invalid_argument`, one that fails the FIPS 203 check is `malformed`.
  - `new_account` can fail (`internal`, no system randomness): it returns a result in Rust, `throws`
    in Kotlin and Swift, and throws in JS.
  - `bundle` mints one X25519 and ML-KEM key pair per call and keeps at most 256 unused records;
    it is also the replenishment.
  - Envelope version 2: a pre-key message carries `caps_A` and the 1 088-byte KEM ciphertext in
    front of the vodozemac message (1 089 bytes more). Version 1 is refused as `malformed`.
  - Account and session blobs are a new format sealed with XChaCha20-Poly1305; blobs of 3.x do not
    open (`bad_pickle`). Nothing is migrated.
- `ratchet-v2.json` replaces `ratchet-v1.json`; the Rust, navia-core, navia-wasm, Kotlin and Swift
  tests replay it and check `kh` against their own SHA-256. A consumer's copy must be
  replaced.
- navia-core and navia-wasm 4.0.0.

### Added
- `ratchet_kem_hash(kem)` (navia-core, navia-wasm): `kh`, the SHA-256 of a bundle's ML-KEM key, which
  a QR code or invite link carries so the scanner can check the key it fetched.
- `size_pins_of_the_hybrid_handshake` in `navia-core/tests/frame_sizes_test.rs`. An `init` that
  carries `kem` and `caps` is 3 078 bytes serialised and packs to the 4 096 rung (it was 1 480 bytes
  on the 2 048 rung for `pack_direct`); a pre-key frame with a 512-byte inner message packs to 4 096;
  the largest inner message of a pre-key frame that still packs to 4 096 is 763 bytes. The padding
  ladder is unchanged.

## 3.0.0 (2026-12-03)

### Added
- navia-wasm 3.0.0: the passkey PRF operator key, keyless invites, child vaults and vault wraps,
  and a signed key-giver trust kind that gates every vault wrap.

### Changed
- **Breaking**: `pack_direct` and `pack_routed` return `PackingError` when the device clock is
  earlier than the library's build time. A receiver drops a frame past its own `expires_time`
  (that expiry is the replay window), so a sender with a clock far behind would only produce
  frames that are dropped on arrival.
- The storage API checks the category and key in `update`, `insert_batch` and `get_batch` as
  `insert` does; `remove` and `import_entries` check the category and a non-empty name without
  control characters.
- `DidComInterface::new` no longer panics when the Tokio runtime cannot be built: the runtime is
  built on first use, and a failure is a `DidCommError::GeneralError`.
- curve25519-dalek 5.1.0 for vodozemac (RUSTSEC-2026-0620). The 4.x copy that askar-crypto and
  the dalek 2 crates pin has no fixed release; its AVX-512 backend is opt-in and no build here
  enables it.

## 2.6.0 (2026-11-28)

No change to the UniFFI behaviour or the DIDComm wire format.

### Changed
- **Breaking**, navia-wasm: a seat's own sealed vault key and an invite's sealed vault key are
  bound to the vault epoch. Both are now 64 bytes, `u32be(epoch) || nonce || ciphertext || tag`,
  and the epoch is also in the associated data (statement kinds `0x07` and `0x05`), so a seal
  made under one epoch does not open as another's. `OperatorKey.seal_vault`, `open_vault`,
  `Vault.seal_invite`, `open_invite` and `VerifiedOperatorKey.from_invite` take the epoch (a
  `u32` of at least 1; across the wasm boundary a JS value that `epoch_of` checks, never a
  `u32` argument). The opens authenticate first and compare the epoch after: a genuine seal of
  another epoch is the new error kind `vault_epoch`, everything else stays
  `vault_unauthenticated` (own seal) or `decrypt` (invite). Seals and invites made by an earlier
  build do not open, and the gateway's web app moves with this change.
- The AAR's `consumer-rules.pro` keeps `uniffi.**` and JNA, the packages the bindings really use;
  the old rule named `com.navia.**`, which matches nothing. The unused `proguard-rules.pro` is gone.
- The docstrings of the exported items no longer carry rustdoc links, which the generated Swift and
  Kotlin showed as literal text; the Swift bindings are regenerated. This moves the UniFFI API
  checksums of 12 exports (`ratchet_is_pre_key`, `ratchetengine_decrypt` and `didcominterface_new`
  in navia_core; `pow_solve`, `pow_verify`, `powcancel_cancel`, `open_port`, `proxy_secret`,
  `start`, `stop`, `wipe` and `wipe_paths` in navia_tor), so take the bindings from the same build
  as the library: a 2.5.0 binding with this library stops at init with an API checksum mismatch.
- navia-wasm: `vault.rs` is split into `vault/{primitives,statement,login,operator,keys}.rs`.
  `VerifiedOperatorKey::new` is still visible only inside `vault`, and `operator_api_surface` scans
  all of the module.
- navia-core: the key and category length limits are the constants `MAX_KEY_LEN` and
  `MAX_CATEGORY_LEN`; `SEED_LENGTH`, `MAX_DID_LENGTH`, `MAX_URI_LENGTH` and `MAX_KEY_LENGTH` are now
  `*_LEN`. `MAX_KEY_LEN` is 255, the limit `validate_storage_key` always enforced; the old
  `MAX_KEY_LENGTH` said 256.

### Removed
- navia-core: the `core::audit` module, which no consumer could turn on, and with it the `uuid`
  dependency; `record_duration`, `time_operation` and the counter and duration metric values.

## 2.5.0 (2026-11-27)

Breaking: every frame is padded to a size ladder, so the length of a frame tells its rung and
nothing else (T23). It needs navia-didcomm 2.1.0 and navia-messaging 3.0.0, and a receiver on this
version refuses a frame from a sender that does not pad, so the apps, the gateway, the SPA and the
mediator move together.

### Changed
- navia-didcomm v2.1.0 and navia-messaging v3.0.0 (`rust/Cargo.toml`). `pack_direct` and `pack_routed`
  of navia-core and navia-wasm pad the message inside the authcrypt to a rung of 2 048, 4 096, 16 384
  and 65 536 bytes, then 32 768 further for each step (at least 2 048 for `pack_direct`, 4 096 for
  `pack_routed`). `unpack` refuses with `malformed` a frame whose sender is proven and whose
  plaintext is not on the ladder; the `pad` member never reaches the caller. A message that has a
  `pad` member of its own is `invalid_argument` at pack. The forward is not padded.
- navia-ratchet: the Olm plaintext is `16 random bytes || u32 length || data` with no rounding up,
  exactly `20 + data` bytes (the `256 * 2^k` and 16 KiB buckets, `MIN_BUCKET`, `POWER_LIMIT` and
  `LARGE_STEP` are gone), because the frame is padded once where it is packed and a bucket here
  would halve what a rung holds. `unpad` requires the exact length: a trailing byte is `malformed`.
  The ciphertext follows the data in 16-byte blocks, so a ciphertext no longer tells a bucket.
  `ratchet-v1.json` is regenerated (sha256 `6af4e23cbbbaf8ba8ee072e0d41d5104a29394af4fa50aa7966623232d5c09b3`): the Kotlin, Swift, wasm and host
  tests replay it, and a consumer's copy must be replaced.
- navia-wasm blobs: Padmé is replaced by size classes, four per octave (1.25, 1.5, 1.75 and 2 times
  `2^E`) with a 64 KiB floor and the 100 MiB cap as the last class: at most 25% over, about 11% on
  average, 65 537 to 81 920, 200 000 to 229 376. `blob::padme` is `blob::buckets::padded_size`,
  `BlobLayout::padme` is `BlobLayout::bucketed` and the JS export `padme(size)` is `padded_size(size)`.
  The format `nyx-blob-1` and what a receiver accepts (`padded_size >= size`) do not change.
- `navia_core::core::didcomm::encryption::default_pack_options()` pads (`PadFloor::Peer`) and
  `default_unpack_options()` requires the ladder, so a caller that packs with the defaults is taken
  by `unpack`.

### Added
- `navia-core/tests/frame_sizes_test.rs` and `navia-wasm/tests/frame_sizes.rs`, with the golden table
  `navia-core/tests/fixtures/frame_sizes.json`: 2 000 messages of every kind (real ratchet bodies,
  pre-key and normal Olm messages at chain index 0, 127, 128 and 20 000, every `init` reason, a
  whistle `open`, the trust-ping, basic messages up to 200 KB) give one forward length, one delivery
  length and one direct length per rung, and navia-wasm packs the same lengths as navia-core and as
  navia-messaging. 1 000 DIDs minted with one uri and routing key have one length.

### Measured: the largest whistle text against the onion frame cap
`navia-core/tests/frame_sizes_test.rs` packs a whistle text of 16 000 four-byte characters through
the real ratchet path (pre-key Olm message, chain index 0) and `pack_routed`: the inner message is
64 142 bytes, the rung 98 304 and the routed frame 241 645 bytes (the delivery inside it 179 882),
20 499 bytes under the 256 KiB (262 144) `ONION_MAX_FRAME`. Rung 131 072 is 319 264 bytes, over the
cap, so the longest inner message that stays on rung 98 304 is 72 507 bytes (72 365 ASCII
characters). A text of 16 000 control characters escapes to 112 142 bytes, rung 163 840, 396 989
bytes: over the cap, and over 384 KiB (393 216) as well. So keep `ONION_MAX_FRAME` at 256 KiB and
keep the whistle text limit at 16 000 characters; a text of ordinary characters stays on rung 98 304,
and the check that already refuses a packed frame over the cap (`WhistleLink.fits`) refuses the
escape-heavy text. Raising the cap to 384 KiB buys nothing for any text the limit allows.

## 2.4.0 (2026-11-27)

navia-tor: the loopback SOCKS5 ports now demand a secret. Additive on the UniFFI surface, but a
client that dials a port without credentials is refused, so the apps must send them (see below).

### Added
- `TorManager.proxy_secret()` (Kotlin `proxySecret()`, Swift `proxySecret()`): the password of the
  session's SOCKS5 ports, 64 lowercase hex characters from the OS CSPRNG, in memory only, new on every
  `start`, zeroized on `stop` and `wipe`. `not_started` without a session. It is the only addition to
  the UniFFI surface (the Swift bindings in `ios/NaviaTor/Generated` are regenerated).
- Isolation by SOCKS username: inside a port, every distinct username is one more isolated Arti
  client, so connections with different usernames never share a circuit (at most 64 usernames per port;
  a new one past that is answered "host unreachable"). Client contract: SOCKS5, username/password
  method (RFC 1929), username = isolation key (1 to 255 bytes), password = `proxy_secret()`. OkHttp
  (`java.net.Authenticator`) and `URLSession` (`ProxyConfiguration.applyCredential`) examples are in
  `ANDROID_INTEGRATION.md` and `docs/IOS_INTEGRATION.md`.

- `builtin_snowflake_bridge_lines()` returns the two Snowflake AMP cache lines (`ampcache=`, broker
  `snowflake-broker.torproject.net`, `front=www.google.com`) of Snowflake v2.15.4's `client/README.md`
  after the two CDN77 lines, so a network that blocks the CDN77 front still has a rendezvous method.
  Four lines instead of two; the list is the same type.

### Changed
- A port refuses, before anything reaches Arti: SOCKS4 and SOCKS4a (closed without a reply), a SOCKS5
  greeting that does not offer username/password (`05 FF`), a wrong password or an empty username
  (`01 01`) and a credentials message of another version (closed without a reply). Before, a port served any local
  client that spoke SOCKS4 or SOCKS5 without authentication.
- Connection caps: the 64-connection cap of a port counts authenticated connections only; connections
  that have not authenticated yet have a separate cap of 64 per port and are cut after 3 s. When all
  64 are held, a new connection takes the place of the oldest one, which is closed, so strangers
  cannot use up the places of the app and silent ones cannot keep a login out. The SOCKS request must arrive within 10 s after the
  credentials, as the whole handshake did before.
- navia-tor depends on `getrandom`, `subtle` and `zeroize` directly (all three were already in its
  lock through Arti and ring).
- `examples/socks_proxy` writes the proxy secret to an owner-only file under its state dir and
  prints `SECRET_FILE=<path>`; `examples/bench`, `tests/network.rs` and
  `rust-tor/tools/ws_socks_echo.py` log in with it (`ws_socks_echo.py` takes the secret as its second
  argument).

## 2.3.0 (2026-11-26)

navia-wasm only: the Kotlin and Swift surfaces of navia-core are unchanged. The org gateway SPA
vendors navia-wasm 2.3.0 for vault rotation.

### Added
- navia-wasm vault rotation, the browser half of a signed key swap:
  - `OperatorKey.wrap_rotation(current_vault, new_vault, recipient, epoch)` wraps the new vault key to a
    `VerifiedOperatorKey` under a new statement kind `0x08` (recipient org, seat and identity, rotator
    identity, epoch, and a rotation link derived from `current_vault`, the vault key being replaced)
    and signs the statement and the wrap with the rotator's Ed25519 key: 156 bytes.
  - `OperatorKey.open_rotation(current_vault, org_id, operator_id, rotator, epoch, wrapped)` opens it
    only if the signature checks under a `VerifiedOperatorKey` for the rotator that the opening browser
    holds and the wrap links to the vault key this seat holds now, so a seat that a rotation removed
    cannot rotate the seats that remain. Every failure (wrong rotator, epoch, outgoing vault key,
    recipient or organisation, a tampered or truncated wrap or signature) is the same
    `vault_unauthenticated`.
  - The epoch is checked in wasm as a whole number from 1 to 4294967295 (`invalid_argument` when
    wrapping, `vault_unauthenticated` when opening), not taken as a wasm-bindgen `u32`, which the call
    would reduce modulo 2^32 (4294967298 would open an epoch-2 wrap).
  - `Vault.reseal_secrets(did, sealed_secrets_json, to)` moves a DID's sealed secrets from one vault key
    to another with the same associated data (`did || 0x00 || kid`); no secret is returned in the
    clear, and any entry that does not open is `decrypt`. The content-key ring and the ratchet state of
    a thread move with the existing `Vault.seal_content_key` and `ContentKey.open` / `seal`.

### Removed
- navia-wasm `OperatorKey.unwrap_vault`, which was left in the crate for tests under `test-support` and
  opened an unsigned wrap from anyone; `open_rotation` replaces it.


## 2.2.0 (2026-11-26)

Additive: the Kotlin, Swift and JavaScript surfaces of navia-core are unchanged. This release is the
first to carry navia-tor and go-pt.

For consumers:
- Android: `com.nyx:navia:2.2.0` now also holds `libnavia_tor.so` (`arm64-v8a`, `x86_64`; 9.2 MiB and
  10.3 MiB uncompressed per ABI), and there is a new artifact `com.nyx:navia-pt:2.2.0` (go-pt's
  `navia-pt.aar`, from the same GitHub Packages repository; `libgojni.so` is 18.3 MB arm64-v8a and
  20.7 MB x86_64 uncompressed, 6.4 and 7.2 MB gzipped). Take it only for Snowflake and webtunnel
  bridges; an app can hold one gomobile library.
- iOS: the release assets gain `navia_torFFI.xcframework-2.2.0.zip` (dynamic, a slice is about
  7.2 MiB), its `.zip.checksum` and `navia_tor-2.2.0.swift`, and `NaviaPT.xcframework-2.2.0.zip`
  (static, 14.7 MB zipped, a slice is about 22.4 MB) with its `.zip.checksum`. NaviaPT has no Swift
  file and is not a target of `Package.swift`; the app adds it.

### Added
- navia-tor (`rust-tor/`, Arti behind isolated loopback SOCKS5 ports, for anonymous whistles) is
  packaged beside navia-core:
  - Android: `libnavia_tor.so` for `arm64-v8a` and `x86_64` in the same AAR, built with cargo-ndk by
    `scripts/build-tor-for-android.sh` (also writes the Kotlin bindings, package `uniffi.navia_tor`).
    `scripts/verify-tor-android-lib.sh` fails the build, the PR Validation job, the assembled AAR
    and the release unless the library has 16 KB aligned LOAD segments, is stripped, needs system
    libraries only, exports the UniFFI symbols and is within its size budget (11 MiB arm64-v8a,
    12 MiB x86_64).
  - iOS: `navia_torFFI.xcframework`, a dynamic framework (device and Apple Silicon simulator,
    iOS 17.0), from `scripts/build-tor-xcframework.sh`, which checks each slice's platform,
    minimum OS, install name, system-libraries-only links, exported symbols and size. The root
    `Package.swift` has a second library product, `NaviaTor`, with the bindings in
    `ios/NaviaTor/Generated`. Both XCFrameworks have to be built before the manifest loads.
  - CI: PR Validation jobs `tor-tests`, `tor-android-build` and the navia-tor steps of the iOS
    build and package jobs and of the Android package job; the artifacts `android-tor-lib-<abi>`,
    `navia-tor-kotlin` and, in `navia-ios-spm`, `navia_torFFI.xcframework.zip`, its `.checksum` and
    `navia_tor.swift`. The release publishes the libraries in the AAR and attaches the iOS files
    as `navia_torFFI.xcframework-<version>.zip`, `.zip.checksum` and `navia_tor-<version>.swift`.
  - The release workflow publishes go-pt too, see below.

- go-pt (`go-pt/`, Go package `naviapt`): the Snowflake (v2.15.4, BSD-3-Clause) and webtunnel
  (v0.0.7, MIT) pluggable transport clients, run inside the app behind a loopback SOCKS5 port that
  navia-tor's bridges use as unmanaged transports (`PtEndpoint`). A small gomobile API
  (`StartSnowflake`, `StartWebtunnel`, `Stop`, `Port`, `State`, `LastError`, an optional log sink,
  off by default) with built-in Snowflake defaults from the Tor Browser configuration. Refuses the
  Snowflake arguments that would end the process through `log.Fatal`. Built as its own artifacts,
  not inside the navia AAR or Swift package:
  - Android: `navia-pt.aar` from `scripts/build-pt-android.sh` (`arm64-v8a` and `x86_64`, API 23,
    16 KB aligned, `-trimpath`), checked by `scripts/verify-pt-android-lib.sh` (stripped, system
    libraries only, JNI exports, no builder paths, size budget).
  - iOS: the static `NaviaPT.xcframework` (arm64 device and arm64 simulator, iOS 17.0) from
    `scripts/build-pt-ios.sh`.
  - `scripts/check-pt-licenses.sh` scans the licence of every module in the build and fails on
    anything outside MIT, BSD, Apache-2.0, ISC and CC0 or on any copyleft notice (GPL, LGPL, AGPL,
    MPL, EPL, CDDL, EUPL, SSPL in the usual wordings, also in a header wrapped over two lines; a grep
    failure fails the scan); `scripts/test-check-pt-licenses.sh` pins each wording on fixtures;
    `go-pt/LICENSES.md` is generated from it. CI job `pt-tests` (module graph check, Go tests with the
    race detector, vet, gofmt, licence check and its tests).
  - Release: PR Validation builds `navia-pt.aar` (job `pt-android-build`, artifact `android-pt-aar`)
    and `NaviaPT.xcframework.zip` with its `.checksum` (in `navia-ios-spm`). `gradlew publish` sends
    the AAR as it is to GitHub Packages as `com.nyx:navia-pt` (`android/build.gradle.kts`,
    publication `pt`), after the release job re-checks `libgojni.so` inside it with
    `scripts/verify-pt-android-lib.sh`; the iOS release job attaches
    `NaviaPT.xcframework-<version>.zip` and `.zip.checksum`. Go is installed at the exact version
    1.27.4 (composite action `setup-go-pt`, which fails when `go-pt/go.mod` says otherwise); the
    build scripts install gomobile and gobind at the x/mobile version of `go-pt/go.mod`.
  - The built-in Snowflake bridge lines of navia-tor (`builtin_snowflake_bridge_lines`) are now the two
    lines of Snowflake v2.15.4's `client/torrc` (cdn77 broker and fronts) instead of the Fastly broker
    line of Arti's example.

## 2.1.0 (2026-11-26)

Breaking for navia-wasm only (the organisation gateway's web app); the Kotlin and Swift surfaces are
unchanged. Nothing is live, so there is no compatibility with 2.0.0's vault calls.

### Added
- navia-wasm `VerifiedOperatorKey`: an opaque handle that only a check can make — the seat's own key
  (`OperatorKey.verified`), a seat this seat invited (`verify_invited`: our grant over the invite key
  and the invitee's claim under it), our inviter (`VerifiedOperatorKey.from_invite`, bound into the
  invite's associated data), a fingerprint a person typed (`from_fingerprint`), or our own earlier
  endorsement (`verify_endorsed`). Each seat has a 64-byte identity (X25519 public key and an Ed25519
  verifying key derived from the same secret). Failed checks are `operator_unverified`.
- `OperatorKey.seal_vault` / `open_vault`: the seat's own copy of the vault key, sealed under a key
  derived from its X25519 secret with the seat bound in the associated data; anything else is
  `vault_unauthenticated`.

### Changed
- `Vault.wrap_to` and `seal_invite` take a `VerifiedOperatorKey`, not bytes (C8).

### Removed
- `OperatorKey.public_key` and the anonymous `OperatorKey.unwrap_vault` (C8b).

## 2.0.0 (2026-11-25)

Breaking: the wire is sealed sender (navia-didcomm and navia-messaging 2.0.0), and the Kotlin, Swift
and JavaScript surfaces change with it. Nothing is live, so there is no compatibility with 1.x frames
or calls.

### Added
- `DidComInterface.pack_direct(msg, from, to) -> String`: authcrypt, no forward and no signature, for
  a party the app talks to directly (the mediator's AUTH, ACK, control and advertise frames).
- `DidComInterface.pack_routed(msg, from, to) -> PackedFrame`: a sealed-sender frame for the
  recipient's mediator (the message authcrypted, anoncrypted to the recipient again, and attached to
  a `routing/2.0/forward` anoncrypted to the routing key of the recipient's DID document). No mediator
  DID is passed. `PackedFrame { frame, ack_id, service_endpoint }`: the forward to send, the id of
  the mediator's ACK or NACK, and the mediator's service uri. Both pack calls set `created_time` to
  now and `expires_time` to 30 days after, refuse a body over 1 MiB and a frame over 4 MiB (the
  largest the mediator's socket takes; JSON escaping and the layers grow a body to about 2.4 times
  its size), a DID that is not well-formed or has a `#fragment`, and a message whose `from` is
  another DID than the sender.
- `UnpackedMessage { id, msg_type, body, from: String, to, created_time, expires_time, channel }`
  and `enum Channel { Bare, Ratchet }`. `unpack` returns only `Bare`.
- `DidCommError.SenderNotProven`, `Expired`, `NotYetValid` and `NotRoutable`, mapped to the same
  variants in Kotlin and Swift. `SenderNotProven` is permanent: acknowledge the frame and drop it.
  `Expired` (`expires_time` passed) is dropped by design, but the verdict is the device clock's, so
  log the drop. `NotYetValid` (`created_time` more than 24 hours ahead) clears as the clock advances:
  leave the frame for redelivery, with a cap per frame, instead of acknowledging it.
  Both come from navia-didcomm's `ErrorKind::Expired` and `ErrorKind::NotYetValid` (through
  navia-messaging), in the FFI and in navia-wasm; neither reads the wording of a message.
- `navia-wasm`: `pack_routed` (returns `PackedFrame { frame, ack_id, service_endpoint }`), the
  `UnpackedMessage` class with the same fields and the `Channel` enum, and the error kinds
  `sender_not_proven`, `expired`, `not_yet_valid` and `not_routable`. The clock is `Date.now()`; wasm32 has no system
  clock for navia-didcomm to read. `pack_direct` and `pack_routed` take `(msg, from, to, sealed_secrets,
  vault)`, the order of `DidComInterface.pack_direct` and `pack_routed`, not `(msg, to, from)`.
  There is no `pack_anon`: no export packs without a sender (anonymous
  whistles use their own account).
- Tests: the forgery matrix (plaintext, a JWS, anoncrypt of a plaintext with a `from`, authcrypt from
  one key whose message names another DID, anoncrypt of a JWS) through the FFI
  (`navia-core/tests/sender_authentication_test.rs`) and through navia-wasm
  (`navia-wasm/tests/forgeries.rs`, native and headless Chrome), each with its control; an expired
  frame; a 1 MiB body packed routed to under 4 MiB.
- `RatchetEngine` (UniFFI object, Kotlin and Swift) over the new `navia-ratchet` crate: pairwise Olm
  sessions (3DH and Double Ratchet, vodozemac 0.11.2) as blob-in, blob-out calls: `new_account`,
  `bundle`, `identity_key`, `start_outbound`, `accept_inbound`, `encrypt`, `decrypt`, `session_id`.
  The constructor takes the 32-byte pickle key and refuses any other length. Results are the records
  `RatchetBundle`, `RatchetInbound`, `RatchetEncrypted` and `RatchetDecrypted` (all `ByteArray`
  fields). `ratchet_message_kind`, `ratchet_is_pre_key` and `ratchet_pre_key_session_id` read the
  envelope header. `RatchetError` is a flat error whose message is the stable code
  (`duplicate`, `gap`, `bad_mac`, `missing_one_time_key`, `mismatched_identity_key`,
  `non_contributory_key`, `malformed`, `bad_pickle`, `internal`) plus `invalid_argument` for a key
  that is not 32 bytes. Nothing uses it yet.
- `navia-wasm` exports the same surface (`RatchetEngine` with `Uint8Array`s, errors thrown as an
  `Error` named `RatchetError` with a `code` property); see `rust/navia-wasm/API.md`.
- `navia-core/tests/ratchet_vectors.rs`, `navia-wasm/tests/ratchet.rs` (native and headless Chrome),
  the Swift `ratchetVectorsThroughTheBindings` test of `ios/SPMSmoke` and `RatchetVectorTest` of
  `android/jvm-tests` replay `navia-ratchet/tests/vectors/ratchet-v1.json` through the bindings' own
  calls. The Kotlin test generates the bindings with `uniffi-bindgen` and runs them on the host JVM
  against the host build of `libnavia_core` (`cd android && ./gradlew -p jvm-tests test`), so it
  covers the JNA marshalling and the `RatchetException` lift, not the Android ABIs. The `android-package`
  job of `pr-validation.yml` checks that the `.so` of each ABI inside the built AAR exports the ratchet
  functions. `ios/Navia/Generated` is regenerated for the new surface.

### Security
- Docs and code comments no longer claim forward secrecy. Messages use static-key DIDComm
  authcrypt/anoncrypt; forward secrecy comes with the pairwise ratchet (navia-ratchet), not yet
  wired into messaging.
- `derive_key_argon2id` now refuses a memory cost under 64 MiB (`m_kib` 65536) and fewer than three
  passes (it took 8 MiB and one pass). The Android backup writer's 128 MiB and the low-RAM 64 MiB
  still work, and so does the PIN KEK's 64 MiB; a caller below the floor, such as a 32 MiB low-RAM
  PIN KEK, gets `ValidationError`, so that cost has to move to 64 MiB in the same bump.
- `DidComInterface.open` takes a seed of exactly 32 bytes (it took 32 to 1024) and returns the
  store-key derivation failure as `DatabaseError` instead of panicking. The seed is wiped on every
  path.
- `generate_did`, `pack_direct` and `pack_routed` run `validate_uri` / `validate_did` on the service
  endpoint, routing keys, sender and recipient, and refuse a bad one (a DID URL with a `#fragment`
  included) with `ValidationError` before any lookup.
- Error logging is off until `set_error_logging_enabled(true)`, and the logged text has every DID
  replaced by `did:<method>:[<8 hex digits>]` (the method and a short hash prefix), so the log, its
  file and `export_error_logs` hold no peer DID.
- `RawEntry.value` is a `NaviaSecretBytes` (a UniFFI custom type over `Vec<u8>` with a hand-written
  converter that copies into the transfer buffer and wipes the original, still a `ByteArray` /
  `Data` in Kotlin and Swift; the name keeps it apart from nyx-ios's own `SecretBytes`): wiped when
  it drops on the Rust side, and `Debug` prints its length only. `generate_peer_did` returns its keys as `PeerDidSecrets`, redacted in `Debug` and wiped on
  drop.

### Removed
- navia-wasm `seal_did_secrets`, the helper that took a DID's private keys from the page as a
  JSON string to seal under the vault. DID secrets enter the module only by being minted in it.
- `DIDCommMessage.authenticated`, `encrypted_from_kid`, `sign_from` and `anonymous_sender`, and the
  `core::didcomm::sender` module with `UnpackingError::SenderMismatch`: `unpack` refuses what they
  described.
- navia-wasm `SenderProof`, `pack_with_routing` (the routing-multi forward with it) and the
  signature `pack_direct` made; `AttachmentKey.from_bytes`, the migration-only constructor, with its
  docs, test and typing.

### Changed
- navia-wasm passphrase export (`age_encrypt_stream_passphrase`): `log_n` from 15 (it was 10) and a
  passphrase of 12 to 1024 bytes (it was 1 to 1024).
- `DidComInterface::new(path, mediator_did)` is `new(path)`: no mediator DID is configured, the
  recipient's DID document names it. `pack` is `pack_routed` and `pack_no_forward` is `pack_direct`;
  both take `(msg, from, to)` with `to` one DID, not a list.
- `unpack` always requires a proven sender (navia-messaging's `unpack_proven`) and returns an
  `UnpackedMessage` instead of a `DIDCommMessage`: `from` is a `String`, never empty. Frames that
  1.x accepted with `authenticated = false` (anoncrypt, signed-only, plaintext, a `from` the key does
  not prove) are errors now, `SenderNotProven`; a frame past its `expires_time` is `Expired`, and
  one created more than 24 hours ahead is `NotYetValid`.
- navia-wasm `unpack` returns the `UnpackedMessage` class instead of `{message, from_proven,
  encrypted_to_kids}`, and `pack_direct` no longer signs.
- navia-wasm `ErrorKind` mapping lists every navia-didcomm kind.

## [1.6.0] - 2026-11-22

### Added
- `DidComInterface.export_entries(category)` (Kotlin `exportEntries`) returns
  every entry of a category, secrets included, as `RawEntry { key, value }`
  records whose value is the stored bytes (Kotlin `ByteArray`, so the caller can
  wipe it). `import_entries(category, entries)` (`importEntries`) stores such
  entries byte for byte, with no JSON re-encoding, so exported secrets work in a
  fresh store. They use `AskarDB::scan_category`, new in navia-messaging 1.1.4,
  which also no longer quotes a stored value in its JSON error messages.
- `derive_key_argon2id(passphrase, salt, m_kib, t, p)` (Kotlin
  `deriveKeyArgon2id`) derives a 32-byte key with Argon2id v0x13. It refuses an
  empty passphrase, a salt under 16 bytes, `m_kib` outside 8192..=262144, `t`
  outside 1..=10 and `p` outside 1..=4, zeroizes the passphrase it is given and the Argon2 memory blocks, and returns an
  error instead of aborting when the memory cannot be allocated.
- iOS as a Swift package. `scripts/build-xcframework.sh` builds
  `navia_coreFFI.xcframework`, `libnavia_core.a` for `aarch64-apple-ios` and
  `aarch64-apple-ios-sim` (iOS 17.0+) with the UniFFI header and module map in
  `Headers/navia_coreFFI/`, zips it, writes its SwiftPM checksum, and
  regenerates `ios/Navia/Generated` from the same build. The root
  `Package.swift` (local path use) has the product `Navia`: that XCFramework
  plus the Swift bindings, compiled in Swift 5 language mode and linked
  against `Security`, `CoreFoundation` and `iconv`.
- `ios/SPMSmoke`, a Swift 6 package whose test links `Navia` through SwiftPM
  and runs open, `generateDid`, `packNoForward` and `unpack` on a simulator.
- PR Validation's `iOS Package & Test` job builds the XCFramework, checks the
  committed bindings, runs the SPMSmoke test on a simulator picked from
  `xcrun simctl list devices available`, links the same test bundle against
  the device slice (`build-for-testing` for `generic/platform=iOS`, unsigned),
  and uploads the `navia-ios-spm` artifact (zip, checksum, `navia_core.swift`).
- Full support for Android 15+ 16KB page size requirements
- Automatic 16KB alignment verification during build process
- Post-build alignment fix tools for native libraries
- CI/CD validation for 16KB alignment on all releases

### Changed
- `navia-core` also builds a `staticlib` (`crate-type = ["cdylib",
  "staticlib", "lib"]`); the Android `cdylib` is unchanged.
- The release takes its iOS files from the PR Validation run's `navia-ios-spm`
  artifact (it fails before tagging when that artifact is missing) and
  attaches `navia_coreFFI.xcframework-<version>.zip`, its `.checksum` and
  `navia_core-<version>.swift` instead of `Navia.xcframework-<version>.zip`.
- Updated minimum Android NDK requirement from r25b to r27c for 16KB support
- Removed cargo-ndk from build process as it interferes with alignment flags
- Updated CI/CD workflows to use NDK r27c and verify alignment
- Enhanced build scripts with automatic alignment fixes

### Removed
- `Navia.podspec`, `ios/Navia.xcodeproj` with its `Navia.framework`,
  `ios/Navia/Navia.h`, `ios/NaviaTests` and `scripts/build-for-ios.sh`. The pod
  did not link, and `Navia.framework` linked `libnavia_core.dylib` by its build
  path without embedding it, so apps stopped at launch. CocoaPods users and
  users of the `Navia.xcframework` of releases up to 1.5.0 move to the Swift
  package.

### Fixed
- Native libraries now properly align all LOAD segments to 16KB boundaries
- Resolved Google Play Store rejection for Android 15+ compatibility

## [1.5.0] - 2026-10-03

### Changed
- `rust/Cargo.lock` pins navia-messaging 1.1.2 (the manifest is unchanged).
  1.1.2 passes navia-didcomm's error kind through instead of wrapping every
  unpack failure in `InvalidState`, and reports a failed key store as
  `IoError`. The FFI classes are unchanged: a store failure still surfaces as
  `DidCommError::DatabaseError` (Kotlin `DidCommException.DatabaseException`)
  and a bad frame as `UnpackingError`; tests pin both, end to end through the
  FFI with a closed store. Only the message text changes: the navia-messaging
  part of the `DidCommError` message now starts with the passed-through kind
  (`Malformed message: Malformed: ...` where 1.1.1 gave `Malformed message:
  Invalid state: ...`), and a store failure reads `Storage operation failed:
  unpack - IO error: ...`.
- `rust/Cargo.lock` pins navia-didcomm 1.3.1 (the manifest is unchanged).
  1.3.1 labels the faults of a frame itself by cause, where 1.3.0 gave most of
  them `InvalidState`, so `DidComInterface.unpack` now throws
  `DidCommError::UnpackingError` (Kotlin `DidCommException.UnpackingException`,
  Swift `DidCommError.UnpackingError`) for frames it used to report as
  `DatabaseError`, and a consumer acknowledges them on the first delivery
  instead of leaving them for redelivery. Truncated JSON in the frame or its
  protected header (an empty frame included), an anoncrypt envelope that
  carries `apu` or is addressed to other keys than the authcrypt inside it, an
  authcrypt tag longer than 124 bytes, a signature or `from_prior` `alg` that
  does not match the signer's or issuer's key type, and an authcrypt sender
  whose DID document carries a Multikey that cannot be decoded surface as
  `UnpackingError::MalformedMessage` (`Malformed message: Malformed: ...`), as
  does a recipient secret in this store whose multicodec prefix cannot be read.
  A recipient key removed from the store while the frame is unpacked surfaces
  as `UnpackingError::RecipientKeyNotFound` (`No matching recipient key found:
  ...`). An authcrypt sender whose DID document has a verification method of a
  type navia-messaging's resolver does not support, and a signer or
  `from_prior` issuer key of a type navia-didcomm does not support, surface as
  `UnpackingError::DecryptionFailed` (`Decryption failed: Unsupported crypto
  or method: ...`). All of these were `DatabaseError`. A sender DID that does
  not resolve (`DIDNotResolved`) and a sender key its DID document does not
  list (`DIDUrlNotFound`) stay `DatabaseError`, like a store or I/O failure, so
  keep the redelivery cap per frame. navia-didcomm still rejects a re-wrapped
  forward whose outer anoncrypt envelope names other keys than the authcrypt
  inside it, a genuine one included; such a frame now fails on the first
  delivery instead of at the cap. `rust/navia-core/tests/error_scenarios.rs`
  pins truncated JSON, anoncrypt `apu`, the tag limit and the sender-resolution
  kinds (a sender DID that does not resolve, a sender kid its DID document does
  not list, a sender key of an unsupported type and one that cannot be
  decoded) end to end through the FFI; the other relabels rest on
  navia-didcomm's and navia-messaging's own tests and the kind mapping in
  `handler.rs`.
- `rust/Cargo.toml` now pins navia-messaging by tag `v1.1.3` instead of branch
  `main` (`rust/Cargo.lock`: 1.1.3 at `f372890`). An authcrypt frame names its
  sender DID in the unauthenticated `skid` / `apu`, and the sender DID is
  resolved before anything is decrypted. 1.1.3's DID resolver resolves only
  did:peer and did:key, refuses every other method as `Unsupported` without
  looking the DID up, and reports a panic of the did:peer or did:key resolver as
  `Malformed`. So `DidComInterface.unpack` now throws
  `UnpackingError::DecryptionFailed` (`Decryption failed: Unsupported crypto or
  method: ... DID method not supported`) for a sender DID of any other method,
  such as `did:web:example.com` or `did:unknown:nobody`, where 1.1.2 threw
  `DatabaseError` (`Storage operation failed: unpack - DID not resolved: ...`)
  for a method the DID cache client does not resolve, fetched the DID document
  of a did:web from the host it names, and panicked on a did:web the DID cache
  client cannot parse (`did:web:a!b`). That panic surfaced as
  `DidCommError::GeneralError` (Kotlin `DidCommException.GeneralException`,
  `task ... panicked with message ...`) off a Tokio runtime and unwound out of
  `unpack` inside one. A did:peer sender DID its resolver panics on, such as
  `did:peer:2` cut off after the numalgo, now throws
  `UnpackingError::MalformedMessage` (`Malformed message: Malformed: ... DID
  resolution failed on a malformed DID`) instead of the same panic. A consumer
  acknowledges both on the first delivery. A did:peer or did:key sender DID
  that does not resolve still throws `DatabaseError` over `DIDNotResolved`, a
  malformed one included unless it panics its method's resolver
  (`did:peer:4nobody`, an unknown did:peer purpose code, key material that is
  not base58 as in `did:key:z0OIl`), and a sender key its DID document does not
  list still throws it over `DIDUrlNotFound`. Unpack resolves three more DIDs a
  frame names before anything is authenticated: the signer DID of a JWS, whose
  kid sits in the unprotected header, a bare-DID `next` of a routing forward
  inside an anoncrypt layer, and the issuer DID of the `from_prior` JWT of a
  bare or anoncrypted plaintext, whose kid sits in the JWT header and is
  resolved before the JWT signature is verified. 1.1.2 panicked on
  `did:web:a!b` there too; 1.1.3 refuses those DIDs as it refuses a sender DID,
  and fails a did:peer one with the kind a sender DID gets (`Malformed` when it
  panics the resolver, `DIDNotResolved` when it does not resolve). `pack` and
  `pack_no_forward` refuse a recipient DID of another method the same way, with
  `PackingError` (`Unsupported crypto or method: ... DID method not
  supported`). No sender, signer, forward `next`, `from_prior` issuer or
  recipient DID makes the resolver fetch anything any more.
  `rust/navia-core/tests/error_scenarios.rs` pins the unpack cases end to end
  through the FFI (the `from_prior` issuer in a bare plaintext), and runs the
  did:web and cut-off did:peer cases both off and inside a Tokio runtime.
  The FFI surface and the UniFFI checksums are unchanged: navia-core changes
  only comments in `handler.rs`, none on the FFI, and the Swift bindings
  generated from this build match the committed `ios/Navia/Generated/`.
- The `DidComInterface.unpack` doc comment (`interface.rs`) says the redelivery
  cap for a `DatabaseError` is per frame, not per `delivery_id`, as `handler.rs`
  and `docs/API.md` have since 1.4.0, and describes the navia-didcomm 1.3.1
  split above: the `UnpackingError` message prefix for each fault of the frame,
  and what still lands in `DatabaseError` besides a store, I/O or DID
  resolution failure (`DIDNotResolved`, `DIDUrlNotFound` and navia-didcomm's
  own `InvalidState`). The doc comment is part of the method's UniFFI checksum,
  so these doc-only edits move it (to 6160); Kotlin and Swift bindings must
  come from the same build as the library they call, or the first FFI call
  fails with `UniFFI API checksum mismatch`.
- The committed Swift bindings in `ios/Navia/Generated/` are regenerated from
  the source (the 1.4.0 copy carried stale `pack`, `pack_no_forward` and
  `unpack` checksums), and `scripts/build-for-ios.sh` generates them with
  `--no-format`, so the output no longer depends on whether the machine has
  swiftformat.
- The GitHub release notes name the published coordinate `com.nyx:navia`, add the JNA dependency and the GitHub Packages
  credentials note, drop the Swift Package Manager snippet (the repository has
  no `Package.swift`), name the `Navia.xcframework-<version>.zip` asset and link
  the iOS guide's known problems. `ANDROID_INTEGRATION.md` gains the same JNA
  line and credentials note as `README.md`.
- `docs/IOS_INTEGRATION.md` drops Swift Package Manager, names the release
  asset, lists what the pod's from-source build needs, and describes the known
  problems of both iOS paths (the pod does not link; the XCFramework may fail
  to load at launch). The README's release steps describe the workflow that
  actually publishes, including the iOS `MARKETING_VERSION`.
- CI: the iOS test job picks an available iPhone simulator for the SDK of the
  runner's Xcode instead of a fixed device, and fails when the committed
  `ios/Navia/Generated/` differs from the bindings the build generated. The
  release workflow takes the Android and iOS binaries from the release PR's own
  PR Validation run (the successful run for the PR's head commit) instead of
  the latest successful run of any PR, and fails before it tags or publishes
  anything when that run or its artifacts are missing.

### Fixed
- A release could publish another PR's binaries: it downloaded the artifacts of
  whichever PR Validation run had succeeded last, with no filter on branch, PR
  or commit.

### Compatibility
- Minor release. FFI signatures, UniFFI records, `DidCommError` variants and the
  DIDComm wire format are unchanged, but the exception class of many unpack
  failures changes (the two behaviour changes below) and the `unpack` method
  checksum moves (to 6160), so consumers rebuild against the 1.5.0 AAR /
  xcframework and take the Kotlin or Swift bindings from the same release.
- A consumer that parses `DidCommError` message text sees the new kind prefix
  described above. The navia-messaging 1.1.2 pin changes no exception class.
- Behaviour change on unpack from the navia-didcomm 1.3.1 pin: the frame faults
  listed above throw `UnpackingException` / `UnpackingError` where they threw
  `DatabaseException` / `DatabaseError`, so a consumer that branches on the
  exception class (nyx-android does) acknowledges them on the first delivery.
  Keep the redelivery cap for `DatabaseError`: a did:peer or did:key sender,
  signer, forward `next` or `from_prior` issuer DID that does not resolve (a
  malformed one its resolver does not panic on included) and a sender key its
  DID document does not list still land there.
- Behaviour change on unpack from the navia-messaging 1.1.3 pin: an authcrypt
  sender DID, a JWS signer DID, a bare-DID forward `next` or a `from_prior`
  issuer DID whose method is neither did:peer nor did:key throws
  `UnpackingException` / `UnpackingError` where it threw `DatabaseException` /
  `DatabaseError` or, for one the DID cache client cannot parse,
  `GeneralException` / `GeneralError`, and so does a did:peer or did:key one its
  resolver panics on. A consumer that branches on the exception class
  acknowledges those frames on the first delivery instead of at the redelivery
  cap. Navia's own DIDs are did:peer, so genuine traffic is unaffected.

## [1.4.0] - 2026-09-29

### Added
- `DIDCommMessage` gains four sender authentication fields that
  `DidComInterface.unpack` fills from navia-didcomm's unpack metadata:
  `authenticated`, `encrypted_from_kid` (Kotlin/Swift `encryptedFromKid`),
  `sign_from` (`signFrom`) and `anonymous_sender` (`anonymousSender`).
  `authenticated` is `true` only when the plaintext `from` is set, navia-didcomm
  authenticated the frame (authcrypt with a resolved sender key, or a verified
  signature), every sender key it used belongs to the `from` DID, and the frame
  is tied to the recipient: it is authcrypt-encrypted, or, when a signature is
  the only proof, every recipient key of its encrypted envelope belongs to a DID
  named in the plaintext `to`. A consumer acts on `from` only when it is `true`.
  The key that proves `from` is `encrypted_from_kid` when it is set and
  `sign_from` otherwise, so `encrypted_from_kid` can be `null` / `nil` on an
  authenticated message; a consumer that accepts only authcrypt proof checks
  `authenticated && encryptedFromKid != null`. The flag says nothing about
  freshness, so consumers still deduplicate by `id`. The kids are the raw key
  IDs (`did#fragment`); `anonymous_sender` is `true` for a frame that arrived in
  an anoncrypt envelope. The fields carry meaning only on a message returned by
  `unpack`: every other path that creates a `DIDCommMessage` sets `false` /
  `None`, and `pack` / `pack_no_forward` ignore them. They have UniFFI defaults
  (`false` / `null` / `nil`), so Kotlin and Swift code that builds a
  `DidCommMessage` without them keeps compiling; Rust struct literals must name
  them. This changes a UniFFI record, so this release is a minor bump to **1.4.0**; consumers rebuild
  against the 1.4.0 AAR / xcframework bindings. Other FFI signatures are
  unchanged. The committed Swift bindings in `ios/Navia/Generated/` are
  regenerated; they also catch up on `mediatorDid`, `packNoForward` and `to:
  [String]`, which the committed copy had missed. (#81)

### Changed
- `DidComInterface.unpack` refuses an authcrypt frame whose plaintext `from`
  names another DID than the DID part of `encrypted_from_kid` (a forged `from`)
  with `DidCommError::UnpackingError` (`Sender mismatch: ...`; the message names
  neither DID). The failure is permanent (Kotlin
  `DidCommException.UnpackingException`, Swift `DidCommError.UnpackingError`): a
  redelivery fails the same way, so a consumer acknowledges the frame and drops
  it. The check runs only when `encrypted_from_kid` is set. Unsigned anoncrypt
  frames carry no sender key and still unpack, with `authenticated = false`; so
  does a frame that is not authcrypt-encrypted and whose signer kid names
  another DID than `from`, and a signed frame that is not authcrypt-encrypted
  and was never encrypted or was re-encrypted to a recipient key whose DID its
  `to` does not name (a message Alice signed for Mallory that Mallory relays to
  Bob). navia-didcomm does not compare `to` with the envelope's recipient keys,
  and it lists every recipient key of the envelope, so every one of them has to
  belong to a DID in `to`. (#81)
- The classifier docs (`handler.rs`, `docs/API.md`) describe the redelivery cap a
  consumer applies to a `DatabaseError` as per frame (the stored payload with the
  mediator's `delivery_id` left out), since the mediator mints a new `delivery_id`
  for every delivery and accepts an ACK for any of them (#81).

### Compatibility
- Minor release: the UniFFI record `DIDCommMessage` gains `authenticated`,
  `encryptedFromKid`, `signFrom` and `anonymousSender`, so the generated Kotlin
  and Swift bindings change (the `unpack` method checksum changes as well, since
  its docstring is part of it); consumers rebuild against the 1.4.0 AAR /
  xcframework. The new fields carry UniFFI defaults, so Kotlin and Swift code
  that builds a `DidCommMessage` by name keeps compiling; Rust struct literals
  must name them. Every other FFI signature is unchanged.
- The DIDComm wire format is unchanged; the mediator and the organisation gateway need no
  update, and 1.3.3 and 1.4.0 clients interoperate.
- Behaviour change: an authcrypt frame whose plaintext `from` names another DID
  than the DID of `encryptedFromKid` now fails to unpack with
  `UnpackingException` / `UnpackingError` (permanent; acknowledge and drop).
  Genuine Navia traffic is unaffected: navia-didcomm refuses to pack a message
  whose plaintext `from` is not the DID whose key encrypts, so every frame `pack`
  produces already satisfies the check.

## [1.3.3] - 2026-09-28

### Fixed
- `unpack` keeps a JSON-string body as plain text again; regression since 1.3.2. A body such as `hello` reaches Kotlin/Swift as `hello`, not `"hello"`, so plain text survives a pack/unpack round trip byte for byte. Object and array bodies arrive as compact JSON text as before; number, bool and null bodies arrive as their JSON text (`42`, `true`, `null`). The body rule is documented in `rust/navia-core/src/ffi/conversions.rs`. (#78)

### Changed
- `DidComInterface.unpack` now tells a frame that can never be unpacked apart from a failure a later attempt can get past. A malformed frame (a wrong signature included), one addressed to keys this store does not hold, one with an illegal argument, or one in unsupported or incompatible crypto still throws `DidCommException.UnpackingException` (Swift `DidCommError.UnpackingError`). A store, I/O or DID-resolution failure now throws `DidCommException.DatabaseException` (Swift `DidCommError.DatabaseError`) instead, so a consumer acknowledges only the former to the mediator and leaves the latter for redelivery. The kind is read by type from the navia-didcomm error that navia-messaging wraps. navia-didcomm 1.3.0 still reports some faults of the frame itself as `InvalidState`: truncated JSON in the envelope or protected header (an empty frame included), because serde_json's `Eof` maps to `InvalidState`; a wrong skid; an anoncrypt/authcrypt recipient mismatch; a JWS signature kid that does not match. It reports a sender kid missing from its DID document as `DIDUrlNotFound`. These surface as `DatabaseException` too and fail the same way on every redelivery, so a consumer should still cap redeliveries per `delivery_id`. `DidCommError` keeps its variants, and FFI signatures are unchanged. (#79)
- CI pins the Rust toolchain to 1.98.1 through the `setup-rust-env` composite (the target cache key carries the version), moves to the Node 24 action majors (`actions/checkout@v5`, `actions/cache@v5`, `actions/setup-java@v5`, `actions/upload-artifact@v6`, `actions/download-artifact@v7`) and to `android-actions/setup-android@v4`, fails the Android packaging job when either `libnavia_core.so` is missing, and runs the full Rust and Android matrix for a change under `.github/`. (#78, #80)
- `rust/Cargo.lock` moves the transitive crates that have a fixed release on the pinned line by exact version (bytes 1.11.1, crossbeam-epoch 0.9.20, h2 0.4.16, rustls 0.23.45, rustls-webpki 0.103.15, time 0.3.47) so `cargo audit` in Quality Checks passes; the four advisories with no fix under `ssi 0.12` / `reqwest 0.11` (rustls-webpki 0.101, h2 0.3) are listed in `rust/.cargo/audit.toml` with the reason. (#82)

### Compatibility
- Patch release: FFI signatures are unchanged, `DidCommError` keeps its variants, and the DIDComm wire format is unchanged. the mediator and the organisation gateway need no update; 1.3.2 and 1.3.3 clients interoperate (a 1.3.2 receiver keeps showing string bodies with JSON quotes until it updates).
- Behaviour change on unpack: a store, I/O or DID-resolution failure now throws `DidCommException.DatabaseException` (Swift `DidCommError.DatabaseError`) where 1.3.2 threw `UnpackingException`. A consumer that acknowledges every unpack failure to the mediator keeps working; one that wants redelivery for transient faults can now tell them apart, and should still cap redeliveries per `delivery_id` for the frame faults navia-didcomm 1.3.0 reports as `InvalidState`.
- Messages a 1.3.2 client already stored keep their literal quotes; the fix applies to messages unpacked from 1.3.3 on.

## [1.1.11] - 2024-07-27

### Changed
- Updated version for 16KB alignment support release

## [1.1.10] - Previous releases...