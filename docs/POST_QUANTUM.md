# Post-quantum ratchet: integration note

navia 5.0.0 ships SPQR: PQXDH (X25519 plus ML-KEM-768) from the first message, and a chunked
ML-KEM-768 ratchet over the Olm ratchet. See `SECURITY.md` for the claim and its limits, and
`rust/navia-ratchet/README.md` for the construction.

## `session_pq_epoch`

`RatchetEngine.sessionPqEpoch(session)` (Kotlin, Swift), `session_pq_epoch` (Rust FFI) and
`Engine.pq_epoch(session)` (wasm) return the number of completed post-quantum epochs of a session as
an unsigned integer. It is a diagnostic: use it in tests and debug screens to see that the ratchet
advances. Do not branch product logic on it. The epoch rises with traffic in both directions, about
every two exchanges, and never goes down.

## Sessions are opaque blobs

The engine has no re-bind call. A session is a sealed blob the caller owns: every `encrypt` and
`decrypt` returns the new blob, and the caller must persist it before it acknowledges the message.
Restoring from the latest blob is the whole story; the post-quantum state is inside it. Blobs of
navia 4.x do not open (`bad_pickle`) and envelope version 2 is refused, so sessions start fresh on
5.0.0.

## Running `tests/interop`

    tests/interop/build.sh [rust kotlin swift wasm]   # build the drivers into tests/interop/out
    node tests/interop/run.mjs [rust kotlin swift wasm]

It runs every ordered pair of the chosen runtimes (all four by default, 12 pairs) through handshake,
restore of either side, shuffled bursts with a duplicate, and reversed bursts across epoch changes.
Kotlin and Swift run on the host, with no emulator or simulator. `CARGO_TARGET_DIR` moves the cargo
output. The driver protocol is described in `tests/interop/README.md`.
