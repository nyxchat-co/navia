# iOS integration

How to put Navia 6.8.0 in a Swift app: the XCFramework and SwiftPM first, then the calls. For the
calls themselves see the [API guide](API.md); for what each error means see
[Error handling](ERROR_HANDLING.md).

## Installation

Navia reaches iOS as a Swift package: the root `Package.swift` of this
repository. Its library product `Navia` is made of two targets:

- `navia_coreFFI`, a binary target: `navia_coreFFI.xcframework`, the Rust
  library as a static library (`libnavia_core.a`) with an `arm64` device slice
  and an `arm64` simulator slice (Apple Silicon simulators only), each with the
  C header and module map UniFFI generates. It needs iOS 17.0 or later.
- `Navia`, the UniFFI Swift bindings (`ios/Navia/Generated/navia_core.swift`),
  compiled in Swift 5 language mode and linked against the system frameworks
  and libraries the static library needs (`Security`, `CoreFoundation`,
  `libiconv`).

The XCFramework is a build output and is not committed, so the package works
by local path only: a dependency on this repository by git URL finds no
XCFramework. Build it from source, or wrap the files of a CI run or a release
in a package of your own.

The same package has a second library product, `NaviaTor`, for anonymous
whistles: see [Tor (anonymous whistles)](#tor-anonymous-whistles). SwiftPM needs
both XCFrameworks to load the manifest, so build both even when an app uses only
`Navia`.

The Swift bindings and the XCFramework must come from the same build. At the
first call the bindings compare their UniFFI API checksums with the library's,
and stop the app with `UniFFI API checksum mismatch` when they differ.

### Build from source (local path)

```bash
scripts/build-xcframework.sh     # or: make build-ios
scripts/build-tor-xcframework.sh # or: make build-tor-ios
```

The machine that builds needs:

- Xcode with the iOS SDKs (the command-line tools alone do not have them)
- `rustup`; the script adds the `aarch64-apple-ios` and `aarch64-apple-ios-sim`
  targets to the active toolchain when they are missing
- Git credentials cargo can use for the git dependencies (navia-didcomm and the messaging
  library), for example `net.git-fetch-with-cli = true` in `~/.cargo/config.toml`. With `CARGO_NET_OFFLINE=true` it builds from
  the dependencies cargo has already fetched.

It writes:

| Path | Contents |
|---|---|
| `ios/build/navia_coreFFI.xcframework` | The XCFramework `Package.swift` uses |
| `ios/build/navia_coreFFI.xcframework.zip` | The XCFramework, zipped |
| `ios/build/navia_coreFFI.xcframework.zip.checksum` | The zip's SwiftPM checksum (`swift package compute-checksum`) |
| `ios/build/navia_core.swift` | The Swift bindings of this build |

`scripts/build-tor-xcframework.sh` writes the same four files for navia-tor,
named `navia_torFFI.xcframework`, `.zip`, `.zip.checksum` and `navia_tor.swift`.

The script also regenerates `ios/Navia/Generated` (bindings, header and module map) from
the same build; the navia-tor script regenerates `ios/NaviaTor/Generated`.
Commit both with every Rust change to the FFI: CI fails when a committed copy
differs from what the build generates.

Then add the checkout as a local package: in Xcode, **File > Add Package
Dependencies… > Add Local…**, or in a manifest:

```swift
dependencies: [
    .package(name: "Navia", path: "../navia"),
],
targets: [
    .target(name: "MyApp", dependencies: [.product(name: "Navia", package: "Navia")]),
]
```

`ios/SPMSmoke` is such a package. Its test opens a store, generates a DID,
packs a message and unpacks it on a simulator; run it after a build:

```bash
cd ios/SPMSmoke
xcodebuild test -scheme SPMSmoke -destination 'platform=iOS Simulator,name=iPhone 17'
```

(any iPhone simulator on iOS 17 or later; `xcrun simctl list devices available`
lists them).

That links only the simulator slice. To link the same test against the device
slice, without a device or signing:

```bash
xcodebuild build-for-testing -scheme SPMSmoke -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO
```

CI runs both.

### From a CI build or a release

Every release attaches the files of one build, and a consumer needs all of them from that one
build. For the core:

- `navia_coreFFI.xcframework-<version>.zip`, the XCFramework
- `navia_coreFFI.xcframework-<version>.zip.checksum`, its SwiftPM checksum
- `navia_core-<version>.swift`, the UniFFI bindings

For navia-tor the same three (`navia_torFFI.xcframework-<version>.zip`, its `.checksum`,
`navia_tor-<version>.swift`), and for go-pt `NaviaPT.xcframework-<version>.zip` with its
`.checksum`. A `SHA256SUMS` file covers every asset. The files are at
`https://github.com/nyxchat-co/navia/releases/download/v<version>/<file>`; `curl` is enough and no
account is needed. Releases before 2.2.0 have no navia-tor or go-pt files.

### Fetching a build

Build the files once, or download them, and keep them out of version control: the app's package
refers to the XCFrameworks by path and the bindings sit in its own `Sources/`. A fetch script for an
app does four things:

1. Downloads the eight files of one release, or runs `scripts/build-xcframework.sh`,
   `scripts/build-tor-xcframework.sh` and `scripts/build-pt-ios.sh` in a checkout for a local build.
2. Checks every zip against its `.checksum` (`swift package compute-checksum <zip>`) and against
   `SHA256SUMS`.
3. Unzips the XCFrameworks to the folder the package's `.binaryTarget(path:)` names and copies
   `navia_core.swift` and `navia_tor.swift` into the Swift targets.
4. Writes a lock file with the version, the commit and the checksums, and commits it, so every
   machine and CI run installs the same build and a changed release asset is noticed.

The bindings check their UniFFI API checksums against the library at the first call, so a script
that also compares the two before it installs anything turns a runtime stop into a build error.
Nyx's iOS app does exactly this with `scripts/navia/fetch.sh`, which takes `--release <version>`,
`--local <checkout>` or `--artifact <run-id>` and refuses a build that differs from its lock unless
`--update-lock` is given.

```bash
V=6.8.0
B=https://github.com/nyxchat-co/navia/releases/download/v$V
curl -fsSLO $B/navia_coreFFI.xcframework-$V.zip
curl -fsSLO $B/navia_coreFFI.xcframework-$V.zip.checksum
curl -fsSLO $B/navia_core-$V.swift
test "$(swift package compute-checksum navia_coreFFI.xcframework-$V.zip)" = "$(cat navia_coreFFI.xcframework-$V.zip.checksum)"
```

Wrap the files in a package of your own, with the same settings as the root
`Package.swift`:

```swift
targets: [
    // The unzipped XCFramework, or the zip by URL with the checksum file's
    // contents: .binaryTarget(name: "navia_coreFFI", url: "…", checksum: "…")
    .binaryTarget(name: "navia_coreFFI", path: "navia_coreFFI.xcframework"),
    .target(
        name: "Navia",
        dependencies: ["navia_coreFFI"],
        path: "Sources/Navia", // navia_core.swift
        swiftSettings: [.swiftLanguageMode(.v5)],
        linkerSettings: [
            .linkedFramework("Security"),
            .linkedFramework("CoreFoundation"),
            .linkedLibrary("iconv"),
        ]
    ),
]
```

### Tor (anonymous whistles)

`NaviaTor` is the Swift side of navia-tor (`rust-tor/`; its API, SOCKS port
rules and bridges are in [rust-tor/README.md](../rust-tor/README.md)): Arti, the
Rust Tor client, behind isolated loopback SOCKS5 ports that the app's own
`URLSession` uses. It is made of two targets:

- `navia_torFFI`, a binary target: `navia_torFFI.xcframework`, a **dynamic**
  framework (`navia_torFFI.framework`, install name
  `@rpath/navia_torFFI.framework/navia_torFFI`) with an `arm64` device slice
  and an `arm64` simulator slice, each with the C header, a framework module map
  and an `Info.plist` (`MinimumOSVersion` 17.0, the minimum of `Navia`).
- `NaviaTor`, the UniFFI Swift bindings (`ios/NaviaTor/Generated/navia_tor.swift`),
  compiled in Swift 5 language mode.

Why a dynamic framework and not a second static library: an app already links
`libnavia_core.a`, and two Rust static libraries in one binary duplicate the
Rust standard library's symbols and SQLite (Arti's directory manager bundles its
own SQLite, a different version from navia-core's). Inside the dylib they stay
private. The build script checks that each slice is built for its platform and
for iOS 17, has the install name above, links system libraries only, exports
nothing but the `navia_tor` UniFFI symbols, stays within its size budget (9 MiB;
a slice is about 7.2 MiB) and has its `Info.plist`, header and module map.

Xcode embeds and signs the framework in an app target that depends on the
`NaviaTor` product (it is a dynamic framework of a package dependency), so it
ends up in the app's `Frameworks` folder. As with `Navia`, the bindings and the
framework must come from one build (`UniFFI API checksum mismatch` otherwise).

Whistle traffic is foreground-only: Tor runs inside the app process, and a
background `URLSession` runs out of process and cannot use the loopback port.
The app needs a `NSExceptionDomains` entry with cleartext allowed for exactly
the onion hosts (`ws://<onion>/ws`, `http://<onion>/...`), and keeps Tor's state
directory out of backups.

#### The port wants a password

Any app on the phone can connect to a loopback port, so every port accepts only SOCKS5 with
username/password authentication (RFC 1929) and the session's secret as the password.
`TorManager.proxySecret()` returns it (64 lowercase hex characters, new on every `start`, wiped on
`stop`; `TorError.NotStarted` without a session). The **username is the isolation key** (1 to 255 bytes):
connections with different usernames never share a circuit. A client that sends no credentials,
offers only "no authentication", speaks SOCKS4, or sends a wrong secret is refused before Arti is
involved. Keep the secret in memory; do not log or persist it.

With `URLSession` (iOS 17, the minimum of `NaviaTor`), a `ProxyConfiguration` carries the
credentials:

```swift
import Network

func session(manager: TorManager, isolationKey: String) async throws -> URLSession {
    let port = try await manager.openPort(isolationKey: isolationKey)
    guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw URLError(.cannotConnectToHost) }
    var proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: "127.0.0.1", port: nwPort))
    proxy.applyCredential(username: isolationKey, password: try manager.proxySecret())
    proxy.allowFailover = false // never fall back to a direct connection
    let configuration = URLSessionConfiguration.ephemeral
    configuration.proxyConfigurations = [proxy]
    return URLSession(configuration: configuration)
}
```

- The username is the isolation key as the app uses it (the same text it passes to `openPort`, in
  UTF-8, at most 255 bytes). Another username on the same port is another set of circuits.
- The secret changes on every `start`: build new sessions after a restart; a session that still
  holds the old secret is refused.
- This repository does not run `URLSession` against a navia-tor listener (the tests here are Rust
  and a JDK client); check it in your own app.

### Pluggable transports (go-pt)

Snowflake and webtunnel bridges need the transports running inside the app: navia-tor reaches each
as an unmanaged transport on a loopback SOCKS5 port (`PtEndpoint(transport:port:)` in `TorConfig`;
see [rust-tor/README.md](../rust-tor/README.md#bridges)). They are Go, in `go-pt/`
([README](../go-pt/README.md)), built with gomobile into `NaviaPT.xcframework`. It is **not** a
target of `Package.swift`: the consuming app adds the XCFramework itself, from the release asset
`NaviaPT.xcframework-<version>.zip` (unzipped, or by URL as a binary target with the checksum
file's contents) or from the `navia-ios-spm` artifact. The zip is made with
`ditto -c -k --sequesterRsrc --keepParent` and the checksum is `swift package compute-checksum`,
like navia_torFFI's. The files are published from 2.2.0.

```bash
scripts/build-pt-ios.sh                  # go-pt/build/ios/NaviaPT.xcframework
scripts/build-pt-ios.sh --output DIR     # DIR/NaviaPT.xcframework
```

It needs macOS with Xcode, Go (the version in `go-pt/go.mod`) and the Go module proxy.

- **Layout:** a static framework with an `ios-arm64` and an `ios-arm64-simulator` slice (no x86_64
  simulator), iOS 17.0. A slice is about 22.4 MB; the app's linker drops what it does not reach.
  gomobile writes `MinimumOSVersion 100.0` into the framework's `Info.plist` on purpose (a SwiftPM
  workaround); do not change it.
- **API:** `import NaviaPT`. Functions `NaviaptStartSnowflake(cfg, &port, &error)`,
  `NaviaptStartWebtunnel(&port, &error)`, `NaviaptStop(_)`, `NaviaptStopAll()`, `NaviaptPort(_)`,
  `NaviaptState(_)`, `NaviaptLastError(_)`, `NaviaptSetLogSink(_)` and the class
  `NaviaptSnowflakeConfig`. Start a transport first, pass the port to navia-tor as the endpoint of
  the same transport name, then start the Tor manager. A restart gives a new port and needs a Tor
  manager restart with it.
- **Linking:** the app links `resolv`. (To confirm when the framework is first linked into an app:
  `Security` and `CoreFoundation` may be needed too.)
- **Suspension:** iOS may close a listening socket while the app is suspended; `NaviaptState` then
  returns `failed` and the app restarts the transport and Tor on resume.
- **Logging:** nothing is logged unless the app sets a sink; a sink is for debugging.
- **Licences:** the modules in [go-pt/LICENSES.md](../go-pt/LICENSES.md) belong in the app's open-source
  notices.

### Swift 6 apps

UniFFI 0.28's generated Swift is not concurrency-clean under the Swift 6
language mode, so the `Navia` target compiles it in Swift 5 mode. A Swift 6
module imports it with `@preconcurrency import Navia`. None of the generated
types are `Sendable`: keep each `DidComInterface` inside one isolation domain,
such as one actor. `ios/SPMSmoke` is a Swift 6 consumer.

## Use it

Keep one `DidComInterface` for the life of the process, inside one isolation domain such as an
actor: the generated types are not `Sendable`.

```swift
import Navia

actor NaviaStore {
    private let interface = DidComInterface(path: "")     // the path argument is unused

    func open() async throws {
        let dir = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                              appropriateFor: nil, create: true)
            .appendingPathComponent("navia", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var excluded = dir
        try excluded.setResourceValues(values)
        try await interface.open(path: dir.appendingPathComponent("navia.db").path,
                                 seed: try Seed.load())
    }
}
```

### The seed

`open` takes exactly 32 bytes and needs the same 32 bytes on every launch: they encrypt the store.
Make them once with `SecRandomCopyBytes` and keep them in the Keychain, readable after the first
unlock (so a background wake can open the store) and never moved to another device.

```swift
enum Seed {
    static func load() throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "navia-seed",
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data {
            return data
        }
        var seed = Data(count: 32)
        let status = seed.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        let add = query.merging([
            kSecValueData as String: seed,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]) { $1 }.filter { $0.key != kSecReturnData as String }
        let added = SecItemAdd(add as CFDictionary, nil)
        guard added == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(added)) }
        return seed
    }
}
```

Lose the seed and the store cannot be opened again. Do not log it.

### Identity, send, receive

```swift
// A DID that names its mediator: the uri is the mediator's origin, the routing key its DID.
let myDid = try await interface.generateDid(uri: "https://mediator.example", routingKeys: [mediatorDid])

func send(to peerDid: String, text: String) async throws -> PackedFrame {
    let body = String(data: try JSONSerialization.data(withJSONObject: ["content": text]), encoding: .utf8)!
    let message = DidCommMessage(
        id: UUID().uuidString,
        msgType: "https://didcomm.org/basicmessage/2.0/message",
        body: body,
        from: myDid,
        to: [peerDid],
        createdTime: nil
    )
    return try await interface.packRouted(msg: message, from: myDid, to: peerDid)
    // Send packed.frame to packed.serviceEndpoint; its ACK or NACK names packed.ackId.
}

func receive(_ frame: String) async throws -> UnpackedMessage? {
    do {
        return try await interface.unpack(msg: frame)     // from is proven; deduplicate by id
    } catch DidCommError.SenderNotProven, DidCommError.Expired {
        return nil                                         // permanent: acknowledge and drop
    }                                                      // NotYetValid and the rest propagate
}
```

`packDirect(msg:from:to:)` is for the mediator itself: authcrypt, no forward. The generated
`DidCommError` has one case per variant, each with a `message` string; see
[Error handling](ERROR_HANDLING.md) for what the app does with each.

### Storage

`insert`, `get`, `update`, `remove`, `insertBatch` and `getBatch` keep entries in the encrypted
store by category and name. Both use letters, digits, `-` and `_` only, so key a contact by an id
of your own, not by its DID. `get` returns an empty string when there is no such entry.

### Ratchet sessions

`RatchetEngine` keeps forward secrecy: a hybrid X25519 and ML-KEM-768 handshake, then a Double
Ratchet with a sparse post-quantum ratchet beside it. It is designed to heal a session after a key
compromise, against a quantum attacker too. Envelope version 3. Accounts and sessions are opaque
`Data` blobs: a call takes the ones it needs and returns new ones, and the app stores each returned
blob before it uses it. Serialise calls per account and per session; one engine may be shared by
every thread.

```swift
// 32 random bytes in the Keychain (ThisDeviceOnly), never in a backup.
let engine = try RatchetEngine(pickleKey: pickleKey)
let bob = try engine.bundle(account: engine.newAccount())     // store bob.account; publish ik, otk, kem, caps
let session = try engine.startOutbound(account: aliceAccount, peerIk: bob.ik, peerOtk: bob.otk,
                                       peerKem: bob.kem, peerCaps: bob.caps)
let sent = try engine.encrypt(session: session, plaintext: Data("hello".utf8))   // store sent.session, send sent.ct
let inbound = try engine.acceptInbound(account: bob.account, pinnedPeerIk: nil, ct: sent.ct)
let reply = try engine.encrypt(session: inbound.session, plaintext: Data("hi".utf8))
let got = try engine.decrypt(session: sent.session, ct: reply.ct)                // store got.session
```

A QR code or link carries only `ik`, `otk`, `caps` and `kh = ratchetKemHash(kem: kem)`; the app
fetches `kem` from the mediator and checks it against `kh` before it starts a session. Every
failure is a `RatchetError` whose message is a stable code (`duplicate`, `gap`, `bad_mac`, ...). A
failing call changes nothing. [rust/navia-ratchet/README.md](../rust/navia-ratchet/README.md) has the
semantics of each call and the envelope.

### Background work

Navia runs its own runtime, so its calls do not need the main actor. A background wake can open the
store only if the seed's Keychain item is readable after first unlock, as above. Tor is
foreground-only (see the Tor section).

### Health and error logs

`isHealthy()` is a quick storage check and never throws; `checkHealth()` returns a JSON report.
Error logging is off until you call `setErrorLoggingEnabled(enabled: true)`; `exportErrorLogs()`
then returns a JSON array with peer DIDs reduced to their method and a short hash prefix.

### Testing

`ios/SPMSmoke` is a Swift 6 package that opens a store, generates a DID, packs a message and
unpacks it on a simulator; copy its shape for your own tests. Point `open` at a file in a temporary
directory for a throwaway store.
