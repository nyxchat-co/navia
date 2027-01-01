# Navia API guide

Navia 6.9.1 gives a Kotlin or Swift app three things through UniFFI: an encrypted store and DIDComm
v2 messaging (`DidComInterface`), pairwise ratchet sessions (`RatchetEngine`), payment tokens, and a
few free functions. This page is the short tour. Every export has full rustdoc (arguments, errors, edge
cases) in `rust/navia-core/src/ffi/`; run `cargo doc --no-deps --open` in `rust/` to read it.

| Guide | Read it for |
|---|---|
| [Android integration](ANDROID_INTEGRATION.md) | Gradle, the Keystore seed, Tor, pluggable transports |
| [iOS integration](IOS_INTEGRATION.md) | XCFramework, SwiftPM, Keychain, Tor |
| [Error handling](ERROR_HANDLING.md) | What each error means and what the app does |
| [Troubleshooting](TROUBLESHOOTING.md) | Build and runtime problems |
| [rust-tor/README.md](../rust-tor/README.md) | The Tor client API (`TorManager`) |
| [rust/navia-ratchet/README.md](../rust/navia-ratchet/README.md) | Ratchet semantics and the envelope |

## How the bindings read

| Rust | Kotlin | Swift |
|---|---|---|
| `pack_routed` | `packRouted` | `packRouted` |
| `async fn` | `suspend fun` | `async throws` |
| `Vec<u8>` | `ByteArray` | `Data` |
| `Option<T>` | `T?` | `T?` |
| `u64` / `u32` | `ULong` / `UInt` | `UInt64` / `UInt32` |
| `DIDCommMessage` | `DidCommMessage` | `DidCommMessage` |
| `DidCommError::ValidationError` | `DidCommException.ValidationException` | `DidCommError.ValidationError` |

Errors that end in `Error` get `Exception` in Kotlin; the others (`SenderNotProven`, `Expired`,
`NotYetValid`, `NotRoutable`) keep their name. Each carries its text in `message`.

The bindings come from the same build as the native library. A mismatch stops the first call with
`UniFFI API checksum mismatch`.

## DidComInterface

One instance per process. Create it, then `open` it; every other call needs an open store.

```kotlin
val navia = DidComInterface("")                 // the path argument is unused
navia.open(dbPath, seed)                        // seed: exactly 32 bytes
```

```swift
let navia = DidComInterface(path: "")
try await navia.open(path: dbPath, seed: seed)
```

| Call | What it does |
|---|---|
| `open(path, seed)` | Opens or creates the encrypted store. The seed is exactly 32 bytes (31 or 33 are refused) and the same on every launch. It is wiped after the call. |
| `generateDid(uri, routingKeys)` | Makes a `did:peer` with an Ed25519 signing key and an X25519 key-agreement key, stores the private keys, and returns the DID. `uri` is the mediator's `http(s)` origin; `routingKeys` holds the mediator's DID. |
| `packRouted(msg, from, to)` | Seals a message for a peer: authcrypt, anoncrypt, then a forward to the recipient's mediator. Returns a `PackedFrame`. |
| `packDirect(msg, from, to)` | Authcrypts for a party you talk to directly, such as the mediator. No forward. Returns the frame as a `String`. A `createdTime` on `msg` replaces the device clock in the frame. |
| `callToken(ownDid, peerDid)` | The 32-byte token that rings `peerDid`: HKDF-SHA-256 of the X25519 secret the two DIDs share. Send it base64url, without padding, in `call-relay`. |
| `callVerifier(ownDid, peerDid)` | The verifier of the token that rings `ownDid`: `SHA-256("navia/call-verifier/1" \|\| token)`. Give it to the mediator as `call_auth`. `callToken(a, b)` hashes to `callVerifier(b, a)`. |
| `signDeviceList(rootDid, version, devices)` | Signs the list of linked devices of `rootDid` with its own `#key-1` key (main device only). `devices` is a list of `LinkedDevice(did, ik)`, at most four. Returns the blob. |
| `verifyDeviceList(blob)` | Checks a list against the key of the root DID it names. Returns a `VerifiedDeviceList(version, rootDid, devices, tag)`. Pinning, the version check and the retired set stay with the app. |
| `deviceListTag(blob)` | The 8-byte tag of a list, the `dl` of an inner message. A free function, no store needed. |
| `signDidClosing(did)` | Signs the closing of `did` with its own `#key-1` key: a statement that the DID is closed for ever, for the mediator (protocol 5.15). Returns the blob. It cannot be taken back, so keep it like a key. |
| `verifyDidClosing(blob)` | Checks a closing against the key of the DID it names and returns that DID. Whose DID it is stays with the app. |
| `unpack(msg)` | Opens a frame. Returns an `UnpackedMessage` only when the sender is proven and the time fields are current. |
| `insert`, `get`, `update`, `remove` | Entries in the encrypted store, by category and name. |
| `insertBatch`, `getBatch` | The same for many entries at once. |
| `exportEntries`, `importEntries` | Raw entries of a category, for backup and restore. |
| `checkHealth`, `isHealthy` | A JSON health report, or a quick boolean. |
| `setErrorLoggingEnabled`, `initErrorLogging`, `exportErrorLogs`, `clearErrorLogs` | An opt-in error log with peer DIDs redacted. |

### Send

```kotlin
val message = DidCommMessage(
    id = UUID.randomUUID().toString(),
    msgType = "https://didcomm.org/basicmessage/2.0/message",
    body = """{"content": "Hello"}""",
    from = myDid,
    to = listOf(peerDid),
    createdTime = null,
)
val packed = navia.packRouted(message, myDid, peerDid)
// Send packed.frame to the mediator at packed.serviceEndpoint.
// Its ACK or NACK names packed.ackId.
```

```swift
let message = DidCommMessage(
    id: UUID().uuidString,
    msgType: "https://didcomm.org/basicmessage/2.0/message",
    body: #"{"content": "Hello"}"#,
    from: myDid,
    to: [peerDid],
    createdTime: nil
)
let packed = try await navia.packRouted(msg: message, from: myDid, to: peerDid)
```

`createdTime` has no default in the generated bindings: pass `null` (`nil` in Swift) unless you use `packDirect` with the mediator's clock. `from` and `to` may be left unset or empty; the pack call fills them in. A `from` that names another
DID than the call's is a `ValidationError`. A body that starts with `{` or `[` and parses as JSON
travels as that JSON; anything else travels as a JSON string. The packed frame may not exceed 4 MiB.

### Receive

```kotlin
try {
    val m = navia.unpack(frame)
    // m.from is the proven sender. Deduplicate by m.id: a genuine frame can arrive twice.
} catch (e: DidCommException.SenderNotProven) {
    // permanent: acknowledge the frame and drop it
}
```

```swift
do {
    let m = try await navia.unpack(msg: frame)
} catch DidCommError.SenderNotProven {
    // permanent: acknowledge the frame and drop it
}
```

There is no half-trusted result: an unproven, expired or not-yet-valid frame is an error, never a
message with a flag. A signature never proves a sender. See [Error handling](ERROR_HANDLING.md) for
what to do with each error.

### Store

```kotlin
navia.insert("contacts", "alice", """{"did": "$aliceDid"}""")
val json = navia.get("contacts", "alice")       // "" when there is no such entry
```

Category and name use letters, digits, `-` and `_` only (a DID, with its colons, is not a valid
name). Categories are at most 64 characters, names at most 255. `insertBatch` and `importEntries`
are not atomic: entries before a failure stay stored.

## Types

### DidCommMessage

| Field | Type | Meaning |
|---|---|---|
| `id` | `String` | Unique message id |
| `msgType` | `String` | Protocol message type URI |
| `body` | `String` | JSON text for an object or array, plain text otherwise |
| `from` | `String?` | Sender DID; filled in by the pack call |
| `to` | `[String]` | Recipient DIDs; filled in by the pack call |
| `createdTime` | `ULong?` | `packDirect` stamps this instead of the device clock and sets `expiresTime` 30 days after it; unset stamps now. It has to be at most 24 hours ahead of the clock, or the pack fails with `PackingError`. `packRouted` ignores it. |

### UnpackedMessage

What `unpack` returns. It exists only for a proven sender, so nothing here needs a flag.

| Field | Type | Meaning |
|---|---|---|
| `id`, `msgType`, `to` | | As sent |
| `body` | `String` | A string body verbatim, anything else as compact JSON text |
| `from` | `String` | The proven sender DID: the key that authcrypted the frame, checked against the message's own `from` |
| `createdTime`, `expiresTime` | `ULong` | Seconds since the Unix epoch; `expiresTime` is in the future |
| `channel` | `Channel` | `Bare` from `unpack`. `Ratchet` marks a message the app opened from a ratchet session, so the app can refuse a message type that must travel inside the ratchet when it arrives bare. |

### PackedFrame

| Field | Meaning |
|---|---|
| `frame` | The forward, to send to the mediator |
| `ackId` | The id of the forward; the mediator's ACK or NACK names it |
| `serviceEndpoint` | The service URI in the recipient's DID document: the mediator to send to |

### KeyValue and RawEntry

`KeyValue(key, value, metadata)` is one entry for the batch calls; `metadata` is unused and may be
null. `RawEntry(key, value)` is one stored entry as bytes, for `exportEntries` and
`importEntries`. Its values include key material: write them out encrypted and wipe the byte array.

## RatchetEngine

Forward secrecy lives in a separate object. A ratchet session is a 3DH handshake (X25519 and
ML-KEM-768) followed by a Double Ratchet, with a sparse post-quantum ratchet beside it. The ratchet
is designed to heal after a key compromise, even against a quantum attacker. Envelope version 3.

The engine is a function from blobs to blobs. An account and a session are opaque byte arrays,
sealed under a 32-byte pickle key. Every call returns the new blob; the app stores it before it
does anything else, and serialises calls per account and per session. A failing call changes
nothing.

```kotlin
val engine = RatchetEngine(pickleKey)                   // 32 bytes, device-bound, not in backups
val bob = engine.bundle(engine.newAccount())            // store bob.account; publish ik, otk, kem, caps
val session = engine.startOutbound(aliceAccount, bob.ik, bob.otk, bob.kem, bob.caps)
val sent = engine.encrypt(session, "hello".toByteArray())   // store sent.session, send sent.ct
val inbound = engine.acceptInbound(bob.account, null, sent.ct)  // store account and session together
val reply = engine.encrypt(inbound.session, "hi".toByteArray())
val got = engine.decrypt(sent.session, reply.ct)        // store got.session
```

```swift
let engine = try RatchetEngine(pickleKey: pickleKey)
let bob = try engine.bundle(account: engine.newAccount())
let session = try engine.startOutbound(account: aliceAccount, peerIk: bob.ik, peerOtk: bob.otk,
                                       peerKem: bob.kem, peerCaps: bob.caps)
let sent = try engine.encrypt(session: session, plaintext: Data("hello".utf8))
let inbound = try engine.acceptInbound(account: bob.account, pinnedPeerIk: nil, ct: sent.ct)
```

| Call | What it does |
|---|---|
| `newAccount()` | A fresh account with identity keys and no one-time keys |
| `bundle(account)` | Mints a one-time key pair; returns the new account and the public bundle (`ik`, `otk`, `kem`, `caps`) |
| `identityKey(account)` | The account's 32-byte identity key |
| `startOutbound(...)` | A session towards a peer's bundle; nothing is sent until the first `encrypt` |
| `acceptInbound(account, pinnedPeerIk, ct)` | Builds the receiving session from a pre-key message and decrypts it |
| `encrypt(session, plaintext)` | The ciphertext envelope to carry in the DIDComm body |
| `decrypt(session, ct)` | The plaintext, with framing removed |
| `sessionId(session)`, `sessionPqEpoch(session)` | The session id both sides share; the completed post-quantum epochs |

Free functions read an envelope header without a session: `ratchetMessageKind`, `ratchetIsPreKey`,
`ratchetPreKeySessionId`, `ratchetPreKeyOneTimeKey` (the 32-byte one-time key a pre-key message names). `ratchetKemHash(kem)` gives the 32-byte `kh` that a QR code or invite
link carries so the scanner can check the KEM key it fetched.

## Payment tokens

A subscriber pays for the right to send with Privacy Pass tokens (RFC 9578 token type 2, blind
RSA-2048 over RFC 9474 `RSABSSA-SHA384-PSS-Deterministic`): the issuer signs a batch of tokens
without seeing them, and the mediator later accepts one under the key of a signed keys document.
Three free functions do the cryptography; they are stateless and have no network code, so the app
fetches the document and posts to the issuer's onion address itself, on an isolation key of its own.
The clock is the app's: every call that checks an expiry takes `now` in Unix seconds.

```kotlin
val keys = payVerifyKeysDocument(json, directoryPublicKey, minVersion, now)  // sig, version, expiry
// store keys.version as the new minVersion
val blinded = payBlindBatch(json, directoryPublicKey, minVersion, now, "2027-01", keys.batch)
// store blinded.state, then send blinded.request; later:
val tokens = payFinalizeBatch(blinded.state, response)                       // 354 bytes each; all or nothing
```

| Call | What it does |
|---|---|
| `payVerifyKeysDocument(json, directoryPublicKey, minVersion, now)` | The directory signature (Ed25519 over the JCS form, as the organisation directory), then the version and `expires_at`; returns the version, the batch size and one key per epoch |
| `payBlindBatch(keysJson, directoryPublicKey, minVersion, now, epoch, n)` | Verifies the document the same way, takes the key of `epoch` (`YYYY-MM`) out of it and blinds `n` (1 to 1024) tokens; returns the 259-byte requests and the blinding state. Pass the document's `batch` as `n` |
| `payFinalizeBatch(state, response)` | Unblinds the issuer's `n` signatures in order under the key the state carries and verifies each; one bad signature fails the batch |

The blinding call never takes a key from its caller, so a key that skipped the directory signature
cannot reach it. Any document version from 1 up is read; `minVersion` is the highest version the
app has accepted (0 the first time), and a lower one is refused as `Rollback`, so an old signed
document cannot be replayed. A document is valid until its `expires_at`.

The state holds the blinding secrets and the key: store it in the key-gated database before the
request is sent, delete it after finalizing, and zero the arrays after use. The Rust side wipes
the state it is given when `payFinalizeBatch` returns. Errors are `MalformedDocument`, `NotSigned`,
`Rollback`, `Expired`, `UnknownEpoch`, `InvalidArgument`, `BadState`, `BadResponse` and `Internal`.

## Free functions

`deriveKeyArgon2id(passphrase, salt, mKib, t, p)` derives a 32-byte key from a passphrase with
Argon2id (memory 65 536 to 262 144 KiB, 3 to 10 passes, 1 to 4 lanes, salt of at least 16 bytes).
Use it for a key that a passphrase protects, such as a backup. It needs no open store and no
`DidComInterface`. It blocks for as long as the derivation takes and allocates the whole memory
cost, so call it off the main thread. The caller wipes the returned key after use.

```kotlin
val key = deriveKeyArgon2id(passphraseBytes, salt, 65536u, 3u, 1u)   // ByteArray, 32 bytes
```

```swift
let key = try deriveKeyArgon2id(passphrase: passphraseData, salt: salt, mKib: 65536, t: 3, p: 1)
```

## Tor and proof of work

The `navia_tor` bindings (Kotlin package `uniffi.navia_tor`, Swift module `NaviaTor`) hold an
embedded Tor client and the proof of work that anonymous accounts show the mediator. Every error is
a `TorError`, whose message is a stable lower-case code. The full API, the port rules and the bridge
options are in [rust-tor/README.md](../rust-tor/README.md); the platform guides cover the SOCKS
credentials.

```kotlin
val manager = TorManager()
manager.setStatusListener(object : StatusListener {
    override fun onStatus(status: TorStatus) { /* Off, Bootstrapping(pct), Ready, Stalled(reason) */ }
})
manager.start(TorConfig(stateDir, cacheDir, onionHosts, bridgeLines, ptEndpoints))
val port = manager.openPort(isolationKey).toInt()    // loopback SOCKS5 port, one per isolation key
val secret = manager.proxySecret()                   // the SOCKS5 password; the username is the key
// ... later
manager.closePort(isolationKey)
manager.stop()                                       // keeps state on disk
manager.wipe()                                       // stops, then deletes state and cache

val cancel = PowCancel()
val n = powSolve(nonce, did, bits.toUInt(), cancel)  // suspends; cancel.cancel() stops it
```

```swift
let manager = TorManager()
manager.setStatusListener(listener: myListener)      // an object that implements StatusListener
try await manager.start(config: TorConfig(stateDir: stateDir, cacheDir: cacheDir,
                                          onionHosts: onionHosts, bridgeLines: bridgeLines,
                                          ptEndpoints: ptEndpoints))
let port = try await manager.openPort(isolationKey: isolationKey)
let secret = try manager.proxySecret()

let n = try await powSolve(nonce: nonce, did: did, bits: 20, cancel: PowCancel())
```

`start` returns once the client exists; bootstrapping continues in the background and shows in the
status. Keep the Kotlin `StatusListener` object reachable for as long as it is set: the native side
holds only a pointer to it. A manager is `Send + Sync`; its calls may come from any thread.

## What is not here

- Transports and platform wiring: [rust-tor/README.md](../rust-tor/README.md), and the Android and
  iOS guides.
- The WebAssembly build for the web app: `rust/navia-wasm/API.md`.

## Keeping the reference complete

`navia-core`, `navia-ratchet`, `navia-wasm` and `navia-tor` build with `#![deny(missing_docs)]`, so
an undocumented public item fails every build. CI also runs `cargo doc` for `navia-core` and
`navia-tor` with `-D warnings -D missing_docs`.
