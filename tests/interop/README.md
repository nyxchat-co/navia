# Cross-runtime ratchet interop

Runs every ordered pair of the Rust, Kotlin/JVM (UniFFI), Swift (UniFFI) and wasm (Node) bindings
of the ratchet through a handshake and real traffic, one OS process per side.

    tests/interop/build.sh [rust kotlin swift wasm]   # drivers into tests/interop/out
    node tests/interop/run.mjs [rust kotlin swift wasm]

`CARGO_TARGET_DIR` moves the cargo output. Kotlin and Swift run on the host (a host build of
`libnavia_core`, no emulator or simulator).

Per pair, in order:

1. handshake, then alternating traffic until both `pq_epoch` values rose by at least 2;
2. the initiator is pickled, its process killed and a new one restored from the blob; again +2;
3. the same for the responder;
4. a burst of 6 frames delivered shuffled, a replay (must be `duplicate`), both directions; +2;
5. ten rounds of 3-frame bursts delivered in reverse across epoch changes; +2.

Every plaintext must round-trip, and no epoch may go down. A 1600-byte plaintext is mixed in.
The engine has no re-bind call: sessions are blobs the caller owns, so a restore is the whole story.

## Driver protocol

A driver reads one JSON request per line on stdin and writes one JSON response per line on stdout;
binary values are standard base64. On failure the response is `{"error": "<ratchet error code>"}`.

| op | request | response |
|---|---|---|
| `new` | `key` (32-byte pickle key) | `{}` |
| `account` | | `ik` |
| `bundle` | | `ik`, `otk`, `kem`, `caps` |
| `start` | `ik`, `otk`, `kem`, `caps` | `{}` |
| `encrypt` | `pt` (text) | `ct`, `epoch` |
| `decrypt` | `ct`, optional `peer_ik`; with no session yet it is `accept_inbound` | `pt`, `epoch` |
| `epoch` | | `epoch` |
| `pickle` | | `session`, `account` (sealed blobs, or null) |
| `restore` | `session`, `account` | `{}` |
