# Error handling

Navia throws four error types, one per exported area. `DidCommError` comes from `DidComInterface`
and the free function `deriveKeyArgon2id`; `RatchetError` from `RatchetEngine` and the `ratchet*`
functions; `PayError` from the `pay*` functions; `TorError` from `TorManager` and the proof-of-work
functions of `navia_tor`. All four are flat: each variant carries a text, nothing else. Branch on
the variant, never on the text.

| | Kotlin | Swift |
|---|---|---|
| Type | `DidCommException`, `RatchetException`, `PayException`, `TorException` | `DidCommError`, `RatchetError`, `PayError`, `TorError` |
| A variant | `DidCommException.ValidationException` | `DidCommError.ValidationError(message:)` |
| Text | `e.message` | the `message` value, or `String(describing:)` |

A variant whose name ends in `Error` ends in `Exception` in Kotlin. The others keep their name:
`SenderNotProven`, `Expired`, `NotYetValid`, `NotRoutable`, and every variant of the other three
types. (`Expired` exists in both `DidCommException` and `PayException`.)

The texts are English, for developers and logs. Do not show them to users and do not parse them.
A bug that panics inside the library is caught at the boundary and reaches you as UniFFI's own
internal error, not as one of these types; treat it as a crash report.

## DidCommError

| Variant | Raised by | Means | The app |
|---|---|---|---|
| `ValidationError` | any call | The input is wrong: a seed that is not 32 bytes, a malformed DID or URI, a category or name with a bad character, a body over the cap, a frame over 4 MiB, a `from` that is not the call's `from`, a bad Argon2 parameter | Fix the input. A retry fails the same way. |
| `DatabaseError` | store calls, `unpack` | The store failed, an entry already exists (`importEntries`), or a DID the frame names did not resolve | See the `unpack` table. For a store call, retry once, then report. |
| `ParsingError` | internal JSON | Data was not the expected format | Report it. |
| `DidGenerationError` | `generateDid` | Key generation or storing the keys failed | Retry once; then report. |
| `PackingError` | `packDirect`, `packRouted` | No sender keys in the store, the recipient could not be resolved, encryption failed, more than one routing key, or the device clock is earlier than the library's build | Fix the input or the clock. Nothing was packed. |
| `NotRoutable` | `packRouted` | The recipient's DID document names no routing key or no service, so no mediator can take the frame | Permanent for that DID document. |
| `UnpackingError` | `unpack` | The frame can never be opened | Permanent: acknowledge and drop. |
| `SenderNotProven` | `unpack` | No authcrypt layer, no `from`, or a `from` that is not the DID of the key that authcrypted it | Permanent: acknowledge and drop. |
| `Expired` | `unpack` | `expires_time` has passed on this device's clock | Permanent: acknowledge, count, do not show. |
| `NotYetValid` | `unpack` | `created_time` is more than 24 hours ahead of this device's clock | Clock-dependent: leave for redelivery, with a cap per frame. |
| `GeneralError` | any call | The store was never opened (`Not initialized`), the runtime could not start, a task failed, or Argon2 ran out of memory | Open the store first; otherwise report. |

### Receiving a frame

`unpack` is where the decision matters, because a mediator redelivers a frame until the app
acknowledges it. The rule: acknowledge what can never succeed, keep what may.

| Error | Redelivery would | Do |
|---|---|---|
| none (a message) | | Deduplicate by `id`, handle, acknowledge |
| `SenderNotProven` | fail the same way | Acknowledge and drop |
| `UnpackingError` | fail the same way | Acknowledge and drop |
| `Expired` | fail the same way | Acknowledge, count and log; never show as a message |
| `NotYetValid` | succeed once the clock catches up | Do not acknowledge; cap redeliveries per frame |
| `DatabaseError` | may succeed (store or I/O failure) | Do not acknowledge; cap redeliveries per frame |
| `GeneralError` | may succeed (store not open yet) | Open the store, then retry |

Two causes arrive as `DatabaseError` although they are faults of the frame, because their kind
cannot be told apart from a store failure: a DID the frame names that does not resolve, and a key
the frame names that its DID document does not list. They fail the same way on every delivery, so
the per-frame cap is what stops them. Count the redeliveries by the payload with the mediator's
`delivery_id` left out, since the mediator mints a new one for each delivery.

`Expired` is decided by the local clock. A device whose clock is set ahead expires every frame, so
a burst of `Expired` is a reason to look at the clock, not at the sender. A frame from a sender whose
clock is more than 30 days behind arrives expired too, which the receiver cannot tell from a frame
that waited in the queue that long.

```kotlin
enum class Verdict { Acknowledge, KeepForRedelivery }

suspend fun handle(frame: String): Verdict = try {
    deliver(navia.unpack(frame))
    Verdict.Acknowledge
} catch (e: DidCommException) {
    when (e) {
        is DidCommException.SenderNotProven,
        is DidCommException.UnpackingException -> Verdict.Acknowledge
        is DidCommException.Expired -> { countExpired(); Verdict.Acknowledge }
        is DidCommException.NotYetValid,
        is DidCommException.DatabaseException -> Verdict.KeepForRedelivery   // with a cap
        else -> throw e
    }
}
```

```swift
func handle(_ frame: String) async throws -> Verdict {
    do {
        deliver(try await navia.unpack(msg: frame))
        return .acknowledge
    } catch DidCommError.SenderNotProven, DidCommError.UnpackingError, DidCommError.Expired {
        return .acknowledge
    } catch DidCommError.NotYetValid, DidCommError.DatabaseError {
        return .keepForRedelivery                                   // with a cap
    }
}
```

### Sending a frame

`packRouted` and `packDirect` fail before anything leaves the device, so there is no half-sent
state. `ValidationError` and `PackingError` mean the input or the clock; `NotRoutable` means the
peer's DID document cannot be delivered to. Show the user "could not send" and keep the message in
your outbox; do not retry automatically on these. A frame that was packed but not acknowledged by
the mediator is a transport problem, not a Navia error: resend the same frame.

### Opening the store

| Error | Cause |
|---|---|
| `ValidationError` | The seed is not exactly 32 bytes |
| `DatabaseError` | The store could not be created or opened, the store key could not be derived from the seed, or the file system refused |
| `GeneralError` | The DID resolver could not start |

Keep the seed in the Keystore or Keychain and never regenerate it while the store exists; the
platform guides show how.

## RatchetError

The message of each variant is its stable lower-case code. It never carries key material or
content.

| Variant | Code | Means | The app |
|---|---|---|---|
| `Duplicate` | `duplicate` | The message key is already used or discarded | Try the peer's other sessions; drop if none takes it |
| `Gap` | `gap` | The message is more than 2000 ahead of its chain, or its post-quantum chain is too far ahead | Same |
| `BadMac` | `bad_mac` | The message does not authenticate under this session | Same |
| `MissingOneTimeKey` | `missing_one_time_key` | A pre-key message names a one-time key the account no longer holds. A replayed pre-key message gives this too. | Drop the message |
| `MismatchedIdentityKey` | `mismatched_identity_key` | The sender's identity key differs from the pinned one | Refuse; a pinned key changes only through a proven new invite |
| `NonContributoryKey` | `non_contributory_key` | A key is a low-order point | Drop the input |
| `Malformed` | `malformed` | A bad envelope, a version 2 envelope, a KEM key that fails validation, or broken framing | Drop the input |
| `BadPickle` | `bad_pickle` | A blob does not open under the pickle key: a wrong key or a corrupt row. A blob from before 5.0.0 gives this. | A local fault, not the peer's; do not reset on it |
| `InvalidArgument` | `invalid_argument` | A key of the wrong length | Fix the call |
| `Internal` | `internal` | The system had no randomness, or a key could not be made | Retry; then report |

`Duplicate`, `Gap` and `BadMac` are decided without proof against the session. With several sessions
per peer, read them as "not this session" and try the next; reset only when none decrypts the frame.

A failing ratchet call changes nothing: the blob you hold stays valid. Both sides must run 5.0.0 or later;
a 4.x peer's frames are `malformed`. [rust/navia-ratchet/README.md](../rust/navia-ratchet/README.md)
has the full table and what each call does.

## PayError

Raised by `payVerifyKeysDocument`, `payBlindBatch` and `payFinalizeBatch`. The message of each
variant is its stable lower-case code. No call has network code and none keeps state, so a failed
call changed nothing.

| Variant | Code | Means | The app |
|---|---|---|---|
| `MalformedDocument` | `malformed_document` | The keys document is not JSON, has a fractional number, the wrong shape or a version of 0 | Discard the document; fetch it again later |
| `NotSigned` | `not_signed` | No signature, another algorithm, or one that does not verify under the directory key | Discard the document; do not retry the same bytes |
| `Rollback` | `rollback` | The document's version is below `minVersion` | Discard it; an old document is being replayed |
| `Expired` | `expired` | `expires_at` is not after `now` | Fetch a newer document |
| `UnknownEpoch` | `unknown_epoch` | The document has no key for the epoch | Pick an epoch the document lists, or fetch a newer one |
| `InvalidArgument` | `invalid_argument` | A directory key that is not a valid 32-byte Ed25519 key, or `n` outside 1 to 1024 | Fix the call |
| `BadState` | `bad_state` | The state is not what `payBlindBatch` returned | Drop the state and start the batch again |
| `BadResponse` | `bad_response` | The issuer's response has the wrong length, or one signature does not verify | Drop the response; the batch yields no tokens |
| `Internal` | `internal` | No system clock or no randomness, or a code this version does not know | Retry; then report |

## TorError

Raised by `TorManager`, `powSolve` and `powVerify`. The message of each variant is its stable
lower-case code. No variant carries Arti's own text, because that can name onion hosts, bridge
addresses or relays. The enum can grow in a minor release: keep a wildcard branch.

| Variant | Code | Means | The app |
|---|---|---|---|
| `InvalidConfig` | `invalid_config` | A directory or other config value is unusable | Fix the config |
| `InvalidOnionHost` | `invalid_onion_host` | An onion host is not a well-formed v3 name | Fix the config |
| `InvalidBridgeLine` | `invalid_bridge_line` | A bridge line does not parse | Fix the line |
| `UnsupportedTransport` | `unsupported_transport` | A transport other than `snowflake` or `webtunnel` | Fix the config |
| `InvalidPtEndpoint` | `invalid_pt_endpoint` | A transport endpoint with port 0 or a transport named twice | Fix the config |
| `MissingPtEndpoint` | `missing_pt_endpoint` | A bridge line whose transport has no endpoint | Start the transport first, then pass its port |
| `AlreadyStarted` | `already_started` | `start` while a session runs | `stop` first |
| `NotStarted` | `not_started` | A call that needs a session, with none running, or the session stopped during the call | `start` first |
| `ClientInit` | `client_init` | Arti could not open its state directory, or another process holds it | Check the directory; retry once |
| `ListenerFailed` | `listener_failed` | The loopback listener could not bind | Retry |
| `TooManyPorts` | `too_many_ports` | 64 listeners are open | `closePort` one first |
| `InvalidIsolationKey` | `invalid_isolation_key` | The key is empty or over 256 bytes | Fix the call |
| `StateIo` | `state_io` | Deleting the state or cache directory failed; files may remain | Retry the wipe |
| `NotConfigured` | `not_configured` | `wipe` before any `start` or `wipePaths` | Use `wipePaths` |
| `InvalidPowArgument` | `invalid_pow_argument` | A nonce that is not 16 bytes, an empty or over-long DID, or `bits` above 32 | Fix the call |
| `PowCancelled` | `pow_cancelled` | `cancel` was called before a proof was found | Expected after a cancel |
| `Internal` | `internal` | A runtime task failed, or a thread could not start | Retry; then report |

## Logging

Error logging is off by default. In a debug build, or when the user agrees to send a crash report:

```kotlin
navia.setErrorLoggingEnabled(true)
// later, with consent:
val json = navia.exportErrorLogs()
```

The log keeps the last 1 000 errors; `initErrorLogging(path)` also writes them to a file.
Peer DIDs are replaced by `did:<method>:[<8 hex digits>]` when the error is recorded. Do not add
your own logging of frames, message bodies, seeds or keys.

`isHealthy()` never throws and returns `false` before `open`. `checkHealth()` returns a JSON report
and throws `GeneralError` when the store is not open.
