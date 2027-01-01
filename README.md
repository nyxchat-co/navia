# Navia

Navia is the cryptographic and messaging core of the Nyx messenger, as a library for Android and iOS.
It is written in Rust and exposed to Kotlin and Swift through UniFFI. It gives an app DIDComm v2
sealed-sender messaging, an encrypted store, pairwise ratchet sessions with a post-quantum
handshake, an embedded Tor client, and the token cryptography behind Nyx subscriptions.

**Licence.** GNU Affero General Public License, version 3 (`AGPL-3.0-only`), with an additional
permission for linking Google Play services, listed in `NOTICE`. `rust/navia-ratchet` is under the
Apache License 2.0, and the DIDComm library it builds on, `navia-didcomm`, is under Apache 2.0 too.

**Status.** Navia is the core of the Nyx apps and is under active development. It has not been
audited by an external party; an independent review of the cryptography is planned, and [SECURITY.md](SECURITY.md) will
link the report when it exists. Report vulnerabilities to the address in that file, not in a public
issue.

**Build and test.**

```bash
git clone https://github.com/nyxchat-co/navia.git && cd navia
cd rust/navia-core && cargo test --all-features    # the core, on the host
cd ../navia-ratchet && cargo test                  # the ratchet
cd ../../rust-tor && cargo test --locked           # navia-tor, offline tests
scripts/build-for-android.sh --package             # AAR; needs the NDK
scripts/build-xcframework.sh                       # iOS XCFramework; needs macOS and Xcode
```

Cargo needs Rust 1.92 or later. The [building from source](#building-from-source) section has the
platform prerequisites.

## What is in it

| Part | Path | What it is |
|---|---|---|
| `navia-core` | `rust/navia-core` | `DidComInterface` (store, DIDs, pack and unpack), `RatchetEngine`, payment-token functions, Argon2id |
| `navia-ratchet` | `rust/navia-ratchet` | The ratchet, as a plain Rust crate that `navia-core` and `navia-wasm` wrap |
| `navia-tor` | `rust-tor` | Arti behind isolated loopback SOCKS5 ports, plus the proof of work |
| `navia-wasm` | `rust/navia-wasm` | The browser build used by the web app |
| `go-pt` | `go-pt` | Snowflake and webtunnel clients, built with gomobile |

## Documentation

- [API guide](docs/API.md): the calls, with Kotlin and Swift examples
- [Android integration](docs/ANDROID_INTEGRATION.md): the AAR, JNA, 16 KB pages, Tor
- [iOS integration](docs/IOS_INTEGRATION.md): the XCFramework, SwiftPM, fetching a build, Tor
- [Error handling](docs/ERROR_HANDLING.md): what each error means and what the app does
- [Troubleshooting](docs/TROUBLESHOOTING.md): build and runtime problems
- [Desktop integration](docs/DESKTOP_INTEGRATION.md): the desktop natives
- [Post-quantum ratchet](docs/POST_QUANTUM.md): PQXDH, SPQR and the epoch API
- [Protocol](docs/protocol.md) and [whitepaper](docs/whitepaper.md): the wire protocol and the threat model
- [Examples](examples/): runnable Rust examples

## Quick Start

### Installation

#### Android

Add to your app's `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.nyx:navia:6.9.0@aar")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    // Snowflake and webtunnel bridges only (go-pt, a separate gomobile AAR):
    implementation("com.nyx:navia-pt:6.9.0@aar")
}
```

Navia is published as assets of its GitHub releases, which anyone can download without an
account. Add the release repository to `settings.gradle.kts`, limited to the `com.nyx` group:

```kotlin
dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository {
                ivy {
                    name = "NaviaReleases"
                    url = uri("https://github.com/nyxchat-co/navia/releases/download")
                    patternLayout { artifact("v[revision]/[artifact]-[revision].[ext]") }
                    metadataSources { artifact() }
                }
            }
            filter { includeGroup("com.nyx") }
        }
    }
}
```

There is no POM, so request the AAR itself and pin it: each release carries a `SHA256SUMS` file
(see [Troubleshooting](docs/TROUBLESHOOTING.md#failed-to-resolve-comnyxnaviaxxx)). To build Navia yourself instead, run
`scripts/build-for-android.sh --package`, then
`./gradlew publishAllPublicationsToLocalDirRepository` in `android/`, and point a Maven
repository at `android/build/repo`.

#### iOS

Navia is a Swift package (`Package.swift` at the repository root, iOS 17+)
over a static XCFramework that you build first, then add by local path:

```bash
scripts/build-xcframework.sh   # builds ios/build/navia_coreFFI.xcframework
```

```swift
.package(name: "Navia", path: "../navia")
```

Releases provide the XCFramework zip and its Swift bindings too.
See [Installation in the iOS Integration Guide](docs/IOS_INTEGRATION.md#installation);
the CocoaPods pod and the `Navia.xcframework` of releases up to 1.5.0 are
retired.

#### Tor (anonymous whistles)

`navia-tor` (`rust-tor/`, API in [rust-tor/README.md](rust-tor/README.md)) ships beside navia-core:

- **Android:** `libnavia_tor.so` for arm64-v8a and x86_64 is inside the same AAR; the Kotlin
  bindings (`uniffi.navia_tor`) are built from source or taken from CI, like navia-core's. See
  [Tor for Anonymous Whistles in the Android Integration Guide](docs/ANDROID_INTEGRATION.md#tor-for-anonymous-whistles-navia-tor).
- **iOS:** the library product `NaviaTor` of the same Swift package, over the dynamic
  `navia_torFFI.xcframework` (`scripts/build-tor-xcframework.sh`). See
  [Tor in the iOS Integration Guide](docs/IOS_INTEGRATION.md#tor-anonymous-whistles).

#### Pluggable transports (go-pt)

`go-pt/` ([README](go-pt/README.md)) runs the Snowflake and webtunnel clients inside the app, behind a
loopback SOCKS5 port that navia-tor's bridges use as unmanaged transports. It is Go, built with
gomobile, and ships as its own artifacts, not inside the navia AAR or Swift package:

- **Android:** `navia-pt.aar` (`scripts/build-pt-android.sh`), class
  `com.nyx.navia.pt.naviapt.Naviapt`. See
  [Pluggable transports in the Android Integration Guide](docs/ANDROID_INTEGRATION.md#pluggable-transports-go-pt).
- **iOS:** the static `NaviaPT.xcframework` (`scripts/build-pt-ios.sh`). See
  [Pluggable transports in the iOS Integration Guide](docs/IOS_INTEGRATION.md#pluggable-transports-go-pt).

### Basic Usage

#### Android (Kotlin)

```kotlin
import uniffi.navia_core.*

// Initialize
val didcomm = DidComInterface("")
val seed = generateSecure32ByteSeed()
didcomm.open("/path/to/database", seed)

// Generate DID
val myDid = didcomm.generateDid(
    "https://mediator.example",
    listOf(mediatorDid)
)

// Send encrypted message
val message = DidCommMessage(
    id = UUID.randomUUID().toString(),
    msgType = "https://didcomm.org/basicmessage/2.0/message",
    body = """{"content": "Hello, secure world!"}""",
    from = myDid,
    to = listOf(recipientDid),
    createdTime = null
)

// Sealed sender for the recipient's mediator: send packed.frame to packed.serviceEndpoint
// and wait for the ACK or NACK of packed.ackId. packDirect(message, myDid, peerDid) packs
// a frame with no forward, for a party you talk to directly.
val packed = didcomm.packRouted(message, myDid, recipientDid)

// Receive: unpack returns a message only when its sender is proven
val received = didcomm.unpack(incomingFrame)
handleMessageFrom(received.from, received)
```

#### iOS (Swift)

```swift
import Navia

// Initialize
let didcomm = DidComInterface(path: "/path/to/database")
let seed: Data = generateSecure32ByteSeed()
try await didcomm.open(path: "/path/to/database", seed: seed)

// Generate DID
let myDid = try await didcomm.generateDid(
    uri: "https://mediator.example",
    routingKeys: [mediatorDid]
)

// Send encrypted message
let message = DidCommMessage(
    id: UUID().uuidString,
    msgType: "https://didcomm.org/basicmessage/2.0/message",
    body: #"{"content": "Hello, secure world!"}"#,
    from: myDid,
    to: [recipientDid],
    createdTime: nil
)

// Sealed sender for the recipient's mediator: send packed.frame to packed.serviceEndpoint
// and wait for the ACK or NACK of packed.ackId. packDirect(msg:from:to:) packs a frame
// with no forward, for a party you talk to directly.
let packed = try await didcomm.packRouted(msg: message, from: myDid, to: recipientDid)

// Receive: unpack returns a message only when its sender is proven
let received = try await didcomm.unpack(msg: incomingFrame)
handleMessage(from: received.from, received)
```

`unpack` returns a message only when its sender is proven: the frame has an authcrypt layer,
its plaintext `from` is the DID of the key that authcrypted it, and `created_time` and
`expires_time` are set and current. Anything else is an error (`SenderNotProven`, `Expired`,
`NotYetValid`, `UnpackingError`), never a message with a flag. `packRouted` throws `NotRoutable` for a
recipient whose DID document names no routing key. See
[UnpackedMessage](docs/API.md#unpackedmessage).

For detailed integration instructions, see the [Android Integration Guide](docs/ANDROID_INTEGRATION.md) or [iOS Integration Guide](docs/IOS_INTEGRATION.md).

## Building from Source

### Prerequisites

1. **Rust toolchain** with mobile targets:
```bash
# Android targets
rustup target add aarch64-linux-android x86_64-linux-android

# iOS targets (macOS only)
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

2. **Platform-specific tools**:
   - **Android**: NDK r27c or r28 (required for 16KB page size support)
     - Set `ANDROID_NDK_HOME` or install in standard location
     - ⚠️ **Important**: NDK r27+ is required for Android 15+ compatibility
   - **iOS**: Xcode 16+ with the iOS SDKs (macOS only)

### Build Process

```bash
# Clone the repository
git clone https://github.com/nyxchat-co/navia.git
cd navia

# Build for Android (all architectures)
cd scripts
./build-for-android.sh --package

# Build for iOS (macOS only): navia_coreFFI.xcframework and its Swift bindings
./build-xcframework.sh

# navia-tor (Arti, anonymous whistles; needs cargo-ndk for Android)
./build-tor-for-android.sh   # libnavia_tor.so for arm64-v8a and x86_64 + Kotlin bindings
./build-tor-xcframework.sh   # navia_torFFI.xcframework (dynamic) + Swift bindings

# go-pt (Snowflake and webtunnel clients; needs Go, an NDK and, for iOS, Xcode)
./build-pt-android.sh        # go-pt/build/android/navia-pt.aar
./build-pt-ios.sh            # go-pt/build/ios/NaviaPT.xcframework

# Or use Make
cd ..
make build-android  # Builds Android package
make build-ios      # Builds the iOS XCFramework
make build-tor-android  # Builds navia-tor for Android
make build-tor-ios      # Builds navia-tor's dynamic XCFramework
make build-pt-android   # Builds go-pt's navia-pt.aar
make build-pt-ios       # Builds go-pt's NaviaPT.xcframework
make test-pt            # Runs go-pt's tests
```

Android build modes:
- **Local** (default): Builds only for current architecture (connected device/emulator)
- **All** (`--all`): Builds for all architectures locally
- **Package** (`--package`): Full build for distribution

The iOS build always builds the device and simulator slices in release mode;
see [Installation in the iOS Integration Guide](docs/IOS_INTEGRATION.md#installation)
for what it writes.

See [Troubleshooting](docs/TROUBLESHOOTING.md) for build issues.

### Android 15+ Compatibility (16KB Page Size)

Starting with Android 15, devices require native libraries to have 16KB-aligned LOAD segments. Google Play enforces this requirement starting November 1, 2025.

**Navia is fully compatible with Android 15+ devices:**

- ✅ `build.rs` links with `-z max-page-size=16384`, so the LOAD segments of `libnavia_core.so` are 16KB-aligned
- ✅ Every build is checked with `scripts/verify-16kb-alignment.sh`
- ✅ CI checks alignment on every release

No additional configuration is needed: the build script handles it.

## Development

### Quick Start

```bash
git clone https://github.com/nyxchat-co/navia.git
cd navia
make setup  # Installs git hooks and checks environment
```

That's it! The pre-commit hook will automatically format your code.

### Testing

```bash
cd rust/navia-core
cargo test --all-features     # unit, integration and doc tests
cargo run --example message_flow
cargo doc --no-deps           # the API reference; an undocumented export fails CI
```

### CI/CD

The project uses GitHub Actions with three workflows:

1. **PR Validation** (`pr-validation.yml`): runs on pull requests
   - Rust tests and clippy for navia-core, navia-ratchet (with the Kotlin ratchet tests), navia-tor
     and navia-wasm, the Go tests of go-pt (`pt-tests`), and a reproducible-build check of the `.wasm`
   - Android: `libnavia_core.so` and `libnavia_tor.so` per ABI with the 16 KB alignment,
     stripping and size checks, `navia-pt.aar`, and the assembled AAR with the same checks
   - Desktop and call libraries for Linux; a run started by hand with `all_platforms` adds Windows.
     macOS and iOS are built on a maintainer's Mac, see [macOS and iOS files](#macos-and-ios-files)
   - Security audit

2. **PR Checks** (`pr-checks.yml`): changed dependencies and their licences, `unsafe` code, TODO comments

3. **Release and Publish** (`release-and-publish.yml`): automated releases
   - Triggers on a push to `main` that changes `rust/navia-core/Cargo.toml`
   - Tags `v<version>` itself, and skips the release when that tag already exists
   - Takes the binaries and the Kotlin bindings (`uniffi.navia_core`, `uniffi.navia_tor`) from the release PR's own PR Validation run, and the macOS and iOS files from the draft release of the commit
   - Assembles the AAR from them without rebuilding anything and stages it, with `com.nyx:navia-pt`, as `navia-<version>.aar` and `navia-pt-<version>.aar`
   - Creates the GitHub release and attaches `navia_coreFFI.xcframework-<version>.zip`,
     its `.checksum` and the Swift bindings `navia_core-<version>.swift`, and the same three
     files for navia-tor (`navia_torFFI.xcframework-<version>.zip`, `.checksum`,
     `navia_tor-<version>.swift`)
   - Builds navia-wasm at the new tag (`wasm-build` and `wasm-publish` jobs) and attaches
     `navia-wasm-<version>.tgz` and `navia-wasm-<version>.sha384`
   - Attaches `SHA256SUMS` over every asset of the release, as the last step

### Publishing New Version

Bump every version in one release commit:

1. `rust/navia-core/Cargo.toml` `version`, and the `navia-core` entry in `rust/Cargo.lock`
2. The install snippets in `README.md`, `docs/ANDROID_INTEGRATION.md` and
   `docs/TROUBLESHOOTING.md`
3. `CHANGELOG.md`: the section for the new version

`android/gradle.properties` is not part of it: the release passes `-PVERSION_NAME` to Gradle.

Then merge the commit to `main` through a pull request. The push that changes
`rust/navia-core/Cargo.toml` starts the release; do not tag by hand, since the
workflow skips a version whose tag already exists.

The release does not build the libraries itself. It publishes the Android, Linux and
Windows binaries of a PR Validation run started with `all_platforms` for the release
PR's head commit (or for the commit on `main`), never those of another PR. So:

- Run PR Validation by hand with `all_platforms` on the PR's final commit, and release
  within 7 days of that run, when its artifacts expire.
- A run of the PR's head counts only when its tree is the tree on `main`: if `main`
  has moved since, update the PR branch and run validation again.

The macOS and iOS files come from the draft release `mac-assets-<commit>` of the very
commit on `main` being released, which exists only after the merge. So the run that the
merge starts fails, before it tags or publishes anything. Build and upload the files of
that commit, then re-run that run, which keeps its commit and its release notes:

```bash
gh run list --workflow release-and-publish.yml --commit <commit>
gh run rerun <run-id> --failed
```

Files whose macos-x64 natives were never run (`--skip-x64-tests`) are refused. To release
them anyway, name their commit before the re-run:
`gh variable set ALLOW_UNTESTED_MAC_X64 --env release --body <commit>`.

### macOS and iOS files

No runner of this repository is a Mac: GitHub's hosted macOS runners are not available
to it, and a self-hosted runner must not run a stranger's pull request. A maintainer
builds them on an Apple silicon Mac, from a clean checkout of the commit on `main`:

```bash
scripts/build-mac-assets.sh            # builds and tests, into desktop/dist/mac-assets
                                       # --dry-run takes a commit that is not on main
scripts/publish-mac-assets.sh desktop/dist/mac-assets
```

The second command needs `gh` with write access and may run on another machine with a
copy of the folder. The draft creates no tag, only people with write access see it, and
the release deletes it when it is complete. `--help` of the build script lists what the
Mac needs.

A Swift change can be checked before the merge with `scripts/build-xcframework.sh`,
`scripts/build-tor-xcframework.sh`, `scripts/check-swift-bindings.sh` and
`scripts/test-spm-smoke.sh`.

### navia-wasm release

The browser build the operator web uses (`rust/navia-wasm`) is released with every navia release,
at the same version as `rust/navia-core/Cargo.toml`. After the tag exists, the `wasm-build` job
checks out the tag, builds with `rust/navia-wasm/build.sh` (pinned Rust, wasm-pack and
wasm-bindgen, so the `.wasm` is reproducible) and `rust/navia-wasm/package.sh <version>` turns
`pkg/` into the package. Nothing committed is edited: `package.sh` sets the name
`@nyxchat-co/navia-wasm`, the version, `license` (`AGPL-3.0-only`) and `repository` (`nyxchat-co/navia`)
in the generated `pkg/package.json`.

- The package is not published to a registry. The tarball is a release asset; take it from there.
- The release gets `navia-wasm-<version>.tgz` (the `npm pack` output) and
  `navia-wasm-<version>.sha384`: one `sha384-<base64>  <file>` line for `navia_wasm_bg.wasm`,
  `navia_wasm.js` and `loader.mjs`. The `sri` in the operator web's `integrity.json` is the
  `.wasm` line.
- `wasm-build` has a read-only token and runs the toolchain; `wasm-publish` has `contents: write`,
  runs no Rust and attaches the assets.
- If a job fails, the run fails and the release is incomplete. Re-run it: assets are overwritten.
  For a release whose later step failed
  after the tag, run the workflow by hand (workflow_dispatch) with `wasm_tag` set to `vX.Y.Z`: it
  then only builds and attaches navia-wasm for that tag.
- PR Validation (`wasm-reproducible`) runs `build.sh` twice, the second time from a copy of the repo
  at another path with a fresh `CARGO_TARGET_DIR`, and fails unless both `.wasm` are byte-identical.

## Architecture

```
┌─────────────────────────────────┐
│     Kotlin/Android App          │
├─────────────────────────────────┤
│      UniFFI Bindings            │  ← Auto-generated
├─────────────────────────────────┤
│      Rust Library (JNA)         │  ← Core implementation
├─────────────────────────────────┤
│      Aries Askar                │  ← Secure storage
└─────────────────────────────────┘
```

## License

GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). See `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES.md`. `rust/navia-ratchet` is under the Apache License 2.0.

## Support

Open an issue for a bug or a question, and read [CONTRIBUTING.md](CONTRIBUTING.md) before you send a pull request; it includes the contributor licence agreement. Report vulnerabilities to security@nyxchat.co, as [SECURITY.md](SECURITY.md) describes, not in a public issue.