# Desktop integration (JVM)

How to put Navia 6.9.0 in a JVM desktop app on macOS, Windows or Linux. The calls are the ones of
the [API guide](API.md); only the packaging differs from [Android](ANDROID_INTEGRATION.md).

## Assets

Every release has these assets, next to `SHA256SUMS`:

| Asset | Holds |
|---|---|
| `navia-desktop-6.9.0.jar` | `uniffi.navia_core` and `uniffi.navia_tor`, the Kotlin classes, compiled for Java 17. The same on every OS. |
| `navia-natives-macos-arm64-6.9.0.zip` | the libraries and `nyx-pt` for Apple Silicon (macOS 12 and later) |
| `navia-natives-macos-x64-6.9.0.zip` | the same for Intel Macs |
| `navia-natives-windows-x64-6.9.0.zip` | the same for Windows 10 and later, x64 |
| `navia-natives-linux-x64-6.9.0.zip` | the same for Linux x64, glibc 2.35 and later |
| `navia-natives-linux-arm64-6.9.0.zip` | the same for Linux arm64, glibc 2.35 and later |

Each zip is flat: `libnavia_core` and `libnavia_tor` (`.dylib`, `.so`; `navia_core.dll` and
`navia_tor.dll` on Windows), `nyx-pt` (`nyx-pt.exe`), `SHA256SUMS` over the files, `LICENSE`,
`THIRD_PARTY_NOTICES.md`, `go-pt-LICENSES.md` and `go-pt-LICENSE-TEXTS.txt`. Check the zip against
the release's `SHA256SUMS`, and the files against the zip's own.

The call library is released apart, because it carries libwebrtc and is several times the size of the rest:

| Asset | Holds |
|---|---|
| `navia-call-6.9.0.jar` | `uniffi.navia_call`, the Kotlin classes of the call library, compiled for Java 17. The same on every OS. |
| `navia-call-macos-arm64-6.9.0.zip`, `navia-call-macos-x64-6.9.0.zip`, `navia-call-windows-x64-6.9.0.zip`, `navia-call-linux-x64-6.9.0.zip`, `navia-call-linux-arm64-6.9.0.zip` | `libnavia_call` (`navia_call.dll` on Windows) for that platform, `SHA256SUMS`, `LICENSE`, `THIRD_PARTY_NOTICES.md` and libwebrtc's own `libwebrtc-LICENSE.md` |

The jar and the zip of the call library go together and are loaded the way the others are, see Loading.

## Loading

The jar needs JNA 5.17.0 (`net.java.dev.jna:jna`) and kotlinx-coroutines 1.10.2 on the class path.
JNA finds a library by the name of the component, so point it at the directory the zip was unpacked
into, before the first call into `uniffi.navia_core` or `uniffi.navia_tor`:

```kotlin
System.setProperty("jna.library.path", natives.absolutePath)
```

Ship the libraries as files of the app and load them by path; do not unpack them to a temporary
directory at start. `libnavia_core` and `libnavia_tor` are two libraries in one process, as on Android.

## Pluggable transports: nyx-pt

Tor reaches Snowflake and webtunnel through `nyx-pt`, the Go clients of `go-pt` as a child process
(a Go runtime inside the JVM fights over signal handlers). Start it with no arguments, read one line
of JSON from its stdout and hand the ports to `TorConfig` as unmanaged transports, as the Android
app does with the in-process library:

```json
{"v":1,"snowflake":51234,"webtunnel":51235}
```

`-no-snowflake` and `-no-webtunnel` leave one out (its port is then absent). On failure the line is
`{"v":1,"error":"listen_failed"}` and the exit status is 1. `nyx-pt` ends when its stdin closes,
which includes the death of the app. It writes nothing else and logs nothing: stderr is pointed at the null device before anything starts (the WebRTC stack under Snowflake logs ICE candidate addresses there by default) and stdout after the line, and it drops any `PION_LOG_*` setting. There is no obfs4, meek, Lyrebird or IPtProxy in it, and there will not be: those are GPL.

Start it with an allow-listed environment, not the app's own: pass only what the process needs, and on Windows keep `SYSTEMROOT` (the Go runtime and the network stack fail without it). Never pass `PION_LOG_*`, proxy settings, or variables that hold secrets.

## Calls

`uniffi.navia_call` has four parts: the devices, the screens and windows to share, `PeerLink` for a call between
two people and `Room` for a group call. Everything that waits on the network or on libwebrtc is a `suspend fun`; the rest returns at once. Errors are
`CallException` (no payload, so no address or key reaches a log): `InvalidDescription`, `InvalidCandidate`,
`InvalidConfig`, `Webrtc`, `AudioDevice`, `Camera`, `ScreenPermission`, `ScreenCapture`, `Connect`, `NotRelayed`,
`Closed`.

Codecs: Opus for audio, and for video VP8, VP9 and AV1 only (`VideoCodec.VP8`, `VP9`, `AV1`). H.264 and H.265 are
never offered and never accepted: they are removed from the codec preferences and from every description the library
creates, sets or receives, so a peer that offers only H.264 gets a video section that is declined. Pass the codecs
the call may use in order of preference; the phones use `VP8` alone.

### Devices

```kotlin
fun microphones(): List<Device>        // Device(id: String, name: String)
fun speakers(): List<Device>
fun cameras(): List<Device>
fun selectMicrophone(id: String)
fun selectSpeaker(id: String)
fun selectCamera(id: String)           // takes effect at the next camera start
```

Microphone and speaker ids are stable; a camera's id is its place in the list and can change when a camera is
plugged in or out, so list again before showing a menu. The choice applies to every `PeerLink` and `Room` of the
process and to a call that is running. On macOS the first camera start asks for the camera permission, and the
first microphone use asks for the microphone permission. The app bundle needs `NSCameraUsageDescription` and
`NSMicrophoneUsageDescription` in its `Info.plist`, and a signed app with the hardened runtime needs the entitlements
`com.apple.security.device.camera` and `com.apple.security.device.audio-input`; without them macOS ends the process
at the first access.

### Screen sharing

```kotlin
fun screenSources(): List<ScreenSource>      // ScreenSource(id: String, title: String, kind: ScreenKind)
fun excludeWindowsFromCapture(windowIds: List<ULong>)

enum class ScreenKind { SCREEN, WINDOW }
```

`screenSources()` lists the displays and the windows that can be shared; `id` is opaque and good only while the
screen or window exists, so list again before each picker. It never lists a window of the app's own process: the
patched `webrtc-sys` reports the owning process of every window and the library drops the ones that are ours, and
again refuses such an id when a capture starts (`ScreenCapture`). `excludeWindowsFromCapture` adds native window
handles that must also stay out of the list and out of window captures (the `HWND` on Windows, the window number on
macOS, the X11 window on Linux), for windows that belong to another process, such as a helper. A whole-screen
picture shows whatever is on the screen: only macOS 12 and 13 leave the first handle of that list out of it, because
libwebrtc's other screen capturers cannot. The app therefore sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
on its own windows on Windows, and on macOS sets `NSWindow.sharingType = .none` (ScreenCaptureKit on macOS 15 and later
may ignore it) or offers windows rather than screens.

A share is started with `PeerLink.setScreenShare(sourceId)` or `Room.setScreenShare(sourceId)` and ended with `null`.
The capture runs on a thread of its own at 15 pictures a second, no side longer than 1920 pixels, and stops when
the share is replaced or ended, on `hangUp()` and on `disconnect()`; the thread has ended by the time they return.
When the screen or window goes away under a running share (a closed window, a display unplugged), the capture ends
and `PeerLinkEvents.onScreenShareEnded()` or `RoomEvent.ScreenShareEnded` says so; call `setScreenShare(null)` from
elsewhere to take the share down.

| OS | Capturer | What the person sees |
|---|---|---|
| macOS 12 and later | CoreGraphics on 12 and 13, ScreenCaptureKit from 14; displays are listed through CoreGraphics | The first `screenSources()` asks for Screen Recording; until it is granted (System Settings, Privacy and Security, Screen & System Audio Recording, then restart the app) every call fails with `ScreenPermission`. The bundle needs no extra key. |
| Windows 10 1903 and later | Windows Graphics Capture for screens and windows, DXGI duplication as the fallback | No permission. Windows of this process are not even enumerated. |
| Linux, X11 | X11 capture | No permission. Titles come from the window manager. |
| Linux, Wayland | PipeWire through `xdg-desktop-portal` | The system dialog picks the screen or window: `screenSources()` has one entry that starts it (`Screen 1`; the dialog decides what is shared), and cancelling the dialog fails with `ScreenPermission`. The portal needs a running `xdg-desktop-portal` with a backend for the compositor. |

On Linux `libnavia_call` depends on `libglib-2.0.so.0`, `libgobject-2.0.so.0` and `libgio-2.0.so.0`, which every
desktop with GTK or Qt has; a minimal server image needs `libglib2.0-0`.

The macOS and Windows paths are libwebrtc's own capturers (the same ones Chromium uses). The library is built for all five
desktop targets (Linux and Windows in CI, macOS by `scripts/build-mac-assets.sh`); CI runs the unit tests of the list
filter, the id and error mapping and the track handling; no screen is captured in CI, and the Wayland portal path has
not run on a live compositor.

### One-to-one call: PeerLink

```kotlin
class PeerLink(iceServers: List<IceServer>, videoCodecs: List<VideoCodec>, events: PeerLinkEvents)

suspend fun createOffer(iceRestart: Boolean): String
suspend fun createAnswer(): String
suspend fun setLocalDescription(kind: SdpKind, sdp: String)
suspend fun setRemoteDescription(kind: SdpKind, sdp: String)
fun localDescription(): String?
suspend fun addRemoteCandidate(candidate: IceCandidate): Boolean
fun setIceServers(iceServers: List<IceServer>): Boolean
fun applyPlan(audio: Direction, video: Direction)
suspend fun setCameraEnabled(enabled: Boolean)
suspend fun setScreenShare(sourceId: String?)
fun setMicrophoneEnabled(enabled: Boolean)
suspend fun selectedPair(): SelectedPair?
fun setVideoSink(slot: VideoSlot, sink: VideoSink?, maxEdge: UInt)
fun hangUp()

interface PeerLinkEvents {
    fun onLocalCandidate(candidate: IceCandidate)
    fun onGatheringComplete()
    fun onState(state: LinkState)
    fun onSelectedPairChanged()
    fun onScreenShareEnded()
}
```

Records and enums: `IceServer(urls, username, credential)`, `IceCandidate(candidate, sdpMid, sdpMlineIndex)`,
`SdpKind` (`OFFER`, `ANSWER`, `ROLLBACK`), `Direction` (`SEND_RECV`, `SEND_ONLY`, `RECV_ONLY`, `INACTIVE`),
`LinkState` (`NEW`, `CONNECTING`, `CONNECTED`, `DISCONNECTED`, `FAILED`, `CLOSED`), `VideoSlot` (`LOCAL`, `REMOTE`),
`CandidateType` (`HOST`, `SRFLX`, `PRFLX`, `RELAY`, `UNKNOWN`) and
`SelectedPair(localType, localRelayProtocol, localAddress, remoteType, remoteAddress)`.

The link is relay-only: it gathers relay candidates and nothing else, so give it TURN servers. The caller
- calls `applyPlan` once the roles are known (before `createOffer`, or after `setRemoteDescription` of the offer on the
  answering side) with the direction of audio and of video, then `createOffer` or `createAnswer`, then
  `setLocalDescription` with the result;
- sends each `onLocalCandidate` to the peer and feeds the peer's into `addRemoteCandidate`, which returns false for a
  candidate libwebrtc refused, such as one that arrives before the remote description is set: hold those back;
- ends the call when `selectedPair()` is not a `RELAY` pair with a `localRelayProtocol` (the peer's side may be
  `PRFLX` at an address the peer signalled), as the phones do;
- restarts ICE with `createOffer(true)` after `setIceServers` with fresh TURN credentials, and looks at the pair again
  at `onSelectedPairChanged`;
- turns the camera on with `setCameraEnabled(true)` (it sends on the video transceiver that `applyPlan` set up) and
  mutes with `setMicrophoneEnabled(false)`, neither needing a renegotiation;
- shares a screen with `setScreenShare(id)`: the picture takes the camera's place on the same video sender, with no
  renegotiation and no second video section, so a peer that already shows the remote video shows the screen in the
  same tile. The video section must send (`SEND_RECV` or `SEND_ONLY` in `applyPlan`), or the call fails with
  `Webrtc`. `setScreenShare(null)` puts the camera track back; the camera keeps its own on or off state meanwhile.
  The library has no in-band flag for "this is a screen": the app tells the peer over its call-state message, and
  the phones then show the tile fitted instead of cropped and allow pinch-zoom.

Pictures arrive as RGBA through a `VideoSink`: `VideoSink.onFrame(frame: VideoFrame)` with
`VideoFrame(width: UInt, height: UInt, rotation: UShort, rgba: ByteArray)`, four bytes per pixel in the order red,
green, blue, alpha, row after row. Turn it by `rotation` degrees clockwise before showing it. `maxEdge` scales a
picture down to at most that many pixels on its longer side (0 keeps it). The callbacks run on a thread of the
library and a slow sink sees the newest frames only; neither the sink nor `PeerLinkEvents` may call back into the
`PeerLink` from there. `hangUp()` ends the call; `close()` of the Kotlin object (and of `Room`) then frees it.

### Group call: Room and FrameKeys

```kotlin
class FrameKeys(callId: String)
fun setKey(pid: String, key: ByteArray, index: Int): Boolean
fun ratchet(pid: String, index: Int): ByteArray?

suspend fun Room.connect(url: String, token: String, iceServers: List<IceServer>,
                         keys: FrameKeys, listener: RoomListener): Room
suspend fun setMicrophone(enabled: Boolean)
suspend fun setCamera(enabled: Boolean)
suspend fun setScreenShare(sourceId: String?)
suspend fun sendData(pid: String, payload: ByteArray): Boolean
fun setProven(pids: List<String>)
fun showVideoOf(visible: List<String>, focused: String?)
fun setVideoSink(pid: String?, sink: VideoSink?, maxEdge: UInt)   // pid null: our own camera
fun setScreenSink(sink: VideoSink?, maxEdge: UInt)                // the screen another participant shares
suspend fun disconnect()

interface RoomListener { fun onEvent(event: RoomEvent) }
```

`RoomEvent`: `Reconnecting`, `Reconnected`, `Dropped(reason: DropReason)` with `DropReason` `UNAVAILABLE` or
`NOT_RELAYED`, `RemotePresent(pid, sid, existing)`, `RemoteLeft(pid, sid)`, `Data(pid, payload)` (the raw ratchet ciphertext of
a data message), `Speakers(pids)`, `RemoteState(pid, muted, camera)` (a field that did not change is null) and
`RemoteScreen(pid, sharing)` (a participant started or stopped sharing a screen), `ScreenShareEnded` (our own share went
away) and `FrameFailure(pid, failing)`.

Make the `FrameKeys` of the call first and put the sender keys of the participants in with `setKey` as the pairwise
ratchet messages bring them, before and after `Room.connect`; `ratchet` steps a sender's key and returns the new one.
The key provider has the options of the phones: HKDF, 256-bit keys, the call id as ratchet salt, a ratchet window and
key ring of 16, failure tolerance unlimited, frames dropped while no key is there, and the magic bytes `NYX-GCALL`.
`Room.connect` uses only relay candidates; it looks at the selected pair for up to 15 seconds and fails with
`NotRelayed` (`Connect` when the SFU cannot be reached) when it is not a relay pair, and a room that later
reconnects onto a non-relay pair ends with `Dropped(NOT_RELAYED)`.

The room subscribes to nothing by itself. A remote track is subscribed only when the SFU announced it as GCM-encrypted
and its pseudonym is in the list of `setProven`, the pseudonyms the app holds a key for (call it whenever the list
changes, and after `Room.connect`; a pseudonym that leaves the list loses its subscriptions at once). A track published
with no encryption is never subscribed: the SDK would play it as it comes. `showVideoOf` adds that a camera is
subscribed only while it is on screen, `focused` in the high layer and the others in the low one. The SFU keys
participants by identity, so a second session under a pseudonym can replace the first in place: `RemotePresent` and
`RemoteLeft` carry the SFU's `sid` of the session, a `sid` other than the one seen before for a pseudonym is the old
session leaving and a new one joining, and a `RemoteLeft` whose `sid` is not the last one seen is no leave.
A participant that leaves is dropped from the list of `setProven` at once, so a session that replaces it is not played before
the app has proven it: call `setProven` again after its `RemotePresent`. After a full reconnect of the SDK every participant
leaves and joins again with the same sid, right after `Reconnecting`.

`setScreenShare(id)` publishes the screen as a second video track of the participant with LiveKit's `screen_share`
source, VP8, no simulcast, at most 15 pictures a second and 1.5 Mbit/s, under the same `FrameKeys` as the camera: the
room's frame cryptor takes every published track, and the call fails with `Webrtc` and unpublishes the track again
if the cryptor has not taken it, so no picture leaves unencrypted. A new share replaces ours; the room carries one
share at a time, so the app does not offer the picker while another participant shares. A remote share is subscribed under the rule
above (it is not under `showVideoOf`) and arrives through `setScreenSink`, one sink for whoever shares now;
`RemoteScreen` says who and when. The phones show the shared screen as its own large tile, apart from the camera
tiles, with pinch-zoom.

## Building

`scripts/build-for-desktop.sh [--target TRIPLE] [--jar]` builds the natives of one target, and with
`--jar` the jar, on that OS. See its header for the targets and the cross-compiled ones. With `--call` it builds the
call library and `navia-call-<version>.jar` instead: it downloads the pinned crates and the pinned libwebrtc of the
target (`rust-call/scripts/vendor.sh`, every download checked against a SHA-256) and needs clang 21 on Linux.
`android/jvm-tests` runs against the released files with
`-Pnavia.desktopJar=<jar> -Pnavia.natives=<unpacked zip>`.
