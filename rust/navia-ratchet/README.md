# navia-ratchet

Pairwise Olm for Navia with a hybrid post-quantum handshake (three X25519 exchanges plus one
ML-KEM-768 encapsulation, combined with HKDF-SHA-256 over the full transcript) seeding a Double
Ratchet, and a sparse post-quantum ratchet (SPQR) around it that mixes a fresh ML-KEM-768 secret
into the message keys every few messages. The Double Ratchet is [vodozemac](https://crates.io/crates/vodozemac) pinned at `=0.12.0` (`low-level-api`),
with ML-KEM from `libcrux-ml-kem =0.0.12`. Pure and synchronous: no I/O, no threads, no global state. Every state is a
blob that goes in and a new blob that comes out. The crate is a workspace member of `rust/`, not a
default member. `navia-core` wraps it as the UniFFI object `RatchetEngine` (`src/ffi/ratchet.rs`) and
`navia-wasm` as a wasm-bindgen class of the same name (`src/ratchet/`, with this crate's `wasm`
feature); neither adds logic beyond key-length checks and the error mapping.

## API

`RatchetEngine::new(pickle_key: [u8; 32])` holds the pickle key (zeroized on drop). It has no other
state, so it is `Send + Sync` and immutable. The caller serialises calls per account and per
session and stores each returned blob before using it for anything else.

| Call | Does |
|---|---|
| `new_account() -> AccountBlob` | A new account with a fresh identity key and no prekeys. |
| `bundle(&AccountBlob) -> Bundle { account, ik, otk, kem, caps }` | Mints one X25519 one-time key and one ML-KEM-768 key together and returns the public halves (`kem` is 1184 bytes) with the identity key and the capability byte. The new account holds both secrets as one record. |
| `identity_key(&AccountBlob) -> [u8; 32]` | The account's identity key. |
| `start_outbound(&AccountBlob, &PeerBundle { ik, otk, kem, caps }) -> SessionBlob` | Runs the hybrid handshake towards a peer's bundle. A `kem` of the wrong length or one that fails the FIPS 203 check is `Malformed`; there is no call without it. The account does not change. |
| `accept_inbound(&AccountBlob, pinned_peer_ik: Option<[u8; 32]>, ct) -> Inbound { account, session, peer_ik, plaintext }` | Builds the receiving session from a pre-key message and decrypts it. The prekey record it used is removed from the returned account, and only then. With a pinned key, a different key in the message is `MismatchedIdentityKey`. |
| `encrypt(&SessionBlob, plaintext) -> Encrypted { session, ct }` | Encrypts under the post-quantum chain, then under Olm, and tags the envelope. Store `session` before sending `ct`. |
| `decrypt(&SessionBlob, ct) -> Decrypted { session, plaintext }` | Decrypts a pre-key or a normal message. |
| `session_id(&SessionBlob) -> String` | The id both sides compute alike. |
| `pq_epoch(&SessionBlob) -> u32` | The number of completed post-quantum epochs. Both sides differ by at most one; it rises while both sides keep sending. |
| `message_kind(ct)`, `is_pre_key(ct)`, `pre_key_session_id(ct)`, `pre_key_one_time_key(ct)` | Free functions that read the envelope header only. |

A failing call changes nothing: the blobs the caller holds stay valid.

`accept_inbound` returns two blobs, the account without the used prekey record and the new session. The caller must commit both atomically (one transaction): storing only the session leaves the record in the account, and storing only the account loses the session.

**Blobs** (`AccountBlob`, `SessionBlob`) are opaque bytes: `0x02 || kind ('A' or 'S') || nonce (24)
|| XChaCha20-Poly1305(key, nonce, state, aad = the first two bytes)`, with
`key = HKDF-SHA-256(pickle_key, info = "navia-ratchet/blob/v2")`. A wrong key, garbage, a flipped or
truncated blob or a blob of the other kind is `BadPickle`. Every blob has a fresh random nonce. `Debug`
prints the length only. The key is 32 random bytes meant to be device-bound and kept out of every
backup. An older blob is as valid as a newer one, so refusing a rolled-back state is up to the app.

The account state is `ik_sk (32) || u16 count || count * (otk_sk (32) || kem_seed (64) || caps (1))`.
The session state is tagged sections: `0x01` the vodozemac `SessionPickle` as JSON, `0x02` the
pending KEM ciphertext with `caps_A`, which an outbound session repeats in front of every pre-key
message until its first successful `decrypt`, `0x03` the post-quantum ratchet (always present;
layout below). An unknown or repeated tag, or a missing `0x01` or `0x03`, is `BadPickle`: a session
blob of the previous version has no `0x03` and is refused. The engine owns the account state;
vodozemac's `Account` is not used.

**Handshake.** `IKM = 0xFF*32 || DH1 || DH2 || DH3 || SS` with `DH1 = X25519(IK_A, OTK_B)`,
`DH2 = X25519(EK_A, IK_B)`, `DH3 = X25519(EK_A, OTK_B)` and `SS` the ML-KEM-768 secret; zero salt;
`info = "NYX-PQXDH-v2 X25519 ML-KEM-768 HKDF-SHA-256 OLM" || 0x00 || caps_A || caps_B || IK_A || IK_B
|| EK_A || OTK_B || SHA-256(KEK_B) || SHA-256(kem_ct)`; the output is 96 bytes: `root_key = OKM[0..32]`,
`chain_key = OKM[32..64]`, `auth_key = OKM[64..96]`, the seed of the post-quantum ratchet. The first two keys become the active sender chain of a vodozemac session
(`Session::from_root_key_material`, inbound twin `from_root_key_material_inbound`) with a fresh
random ratchet key. Decapsulation never fails (implicit rejection): a wrong ciphertext, a changed
`caps` byte or another party's KEM key give different keys and `BadMac` on the first message. `caps`
bytes are copied into `info` as received, unknown bits included; no bit is assigned (the post-quantum
ratchet is unconditional, so there is nothing to negotiate) and this build sends 0. The `info` layout
is frozen with the vector file.

**Session config.** Sessions use vodozemac's v2 config (`SessionConfig::version_2`, behind the
`experimental-session-config` feature): messages carry the whole 32-byte HMAC-SHA256. A v1 inner
message in a pre-key envelope is refused with `Malformed`.

**Plaintexts** returned to the caller are `Zeroizing<Vec<u8>>`, and the engine zeroizes its own
inner buffers. `Debug` of results prints lengths, never content.

**Prekeys.** An account keeps at most 256 unused records (97 bytes each) and drops the oldest
beyond that, so a bundle stops working after 256 newer ones. There is no last-resort key and no
signed prekey. A pre-key message naming a missing key is `MissingOneTimeKey`, which also covers a
replay. A record leaves the account only in the blob a successful `accept_inbound` returns.

## Ciphertext envelope

```
byte 0        version, 3 (versions 1 and 2 are refused as Malformed)
byte 1        message type: 0 pre-key, 1 normal
type 1:       byte 2..len-32       vodozemac Message bytes
type 0:       byte 2               caps_A
              byte 3..1091         ML-KEM-768 ciphertext, 1088 bytes
              byte 1091..len-32    vodozemac PreKeyMessage bytes
last 32       HMAC-SHA-256 over every byte before it, keyed with the message's `tag` key
```

A type-1 envelope needs more than 34 bytes, a type-0 envelope more than 1123. Anything else (other
version, other type, too short, a body that does not decode as that type) is `Malformed`.
`accept_inbound` takes type 0 only. `decrypt` takes both: a second pre-key message of a session that
already exists goes through `decrypt`.

## Post-quantum ratchet

Olm alone is classical after the handshake. Every message therefore also passes through a second
ratchet whose secrets come from ML-KEM-768 (module `pq`): `encrypt` takes a key `k_aead` and a tag key
`k_tag` from the post-quantum chain, seals the plaintext with XChaCha20-Poly1305 under `k_aead`, hands
the result to Olm as its plaintext, and tags the finished envelope with HMAC-SHA-256 under `k_tag`.
`decrypt` goes the other way: the Olm MAC gates everything, then the chain key is looked up, the
envelope tag is checked in constant time, the AEAD opened, and only then is the part the peer attached
applied. A failure anywhere returns its error and changes nothing.

Confidentiality holds if either chain is unknown to the adversary. The tag covers the Olm header and
the handshake fields, so an adversary who has broken X25519 cannot re-wrap a real inner message into
an Olm message of its own: the tag fails and the Olm state is not committed.

**Inner message** (the Olm plaintext):

```
0 .. 24         nonce
24 .. 28        epoch of the chain the message key comes from (u32)
28 .. 32        message number n in that chain (u32)
32              kind: 0 none, 1 key chunks, 2 ciphertext chunks; anything else is Malformed
kind 0:         33 ..    sealed
kind 1, 2:      33       start index (u8)
                34       count (u8), 1..=38 for key chunks, 1..=35 for ciphertext chunks
                35 ..    count * 32 bytes of chunks, then sealed
sealed          plaintext || 16-byte Poly1305 tag; aad = bytes 24 .. start of sealed
```

The random nonce is the first Olm plaintext block, so a rolled-back state cannot repeat a CBC prefix or
an AEAD key and nonce pair. A pre-key message never carries a chunk.

**Epochs.** One side sends an ML-KEM-768 encapsulation key in 32-byte chunks (an erasure code over
GF(2^8), 38 chunks, any 38 distinct rebuild it) and the other answers with a ciphertext (35 chunks);
the shared secret enters the root through HKDF, and the two sides swap roles for the next epoch. A
frame fills its free space up to 1536 plaintext bytes with chunks, at least one while there is
something to send, so with short messages an epoch takes three frames. The responder sends the first
key. Both sides always send under the chain of the epoch before the one being negotiated. The key and
ciphertext objects carry a MAC under the previous and the new epoch's key. Limits equal Olm's: a gap of
2000 messages, 40 skipped keys per chain, and the receive chains of the five previous epochs are kept.
A pair where only one side ever sends stays on its last epoch; the content is still under the
handshake.

**State section `0x03`** is `Pq::encode`: role, epoch, root, MAC key, the send chain, the next send
chain while the ciphertext is being sent, up to six receive chains with their skipped keys, and the
state of the key exchange (the seed of a key in flight, received chunks, a received key or the
ciphertext in flight). At most 10 248 bytes, typically 0.4 to 1.6 KB. The encoding is canonical and
`decode` refuses anything else with `BadPickle`.

**Overhead.** A message with no chunk is 81 bytes larger than its plaintext (24 nonce, 9 header, 16
AEAD tag, 32 envelope tag; 61 more than version 2), and at most 1279 more with a full key. The frame is padded once, where it is packed, to a rung of navia-didcomm's ladder
(`pack_encrypted` with `PackEncryptedOptions.pad`), so this layer adds no size class of its own and the
number of chunks never moves a frame to another rung (checked in `navia-core/tests/frame_sizes_test.rs`).

## Errors

`RatchetError` is a flat enum without payloads (no secrets in messages), with a stable lower-case
`code()`. It is not `#[non_exhaustive]`: a wrapper that matches it without a wildcard stops
compiling when a variant is added.

| Variant | `code()` | From vodozemac | Suggested action |
|---|---|---|---|
| `Duplicate` | `duplicate` | `MissingMessageKey`, a spent or too old key of the post-quantum chain | Used or discarded key of this session: if no other session of the peer decrypts the frame, mark it done, no `init`. |
| `Gap` | `gap` | `TooBigMessageGap` (more than 2000 ahead), a post-quantum chain too far ahead or an epoch not derived yet | Treat like `BadMac`: try the peer's other sessions; reset (`init {reason: failed}`, rate-limited) only if none decrypts. |
| `BadMac` | `bad_mac` | `InvalidMAC`, `InvalidMACLength`; the envelope tag, the inner AEAD or a post-quantum object MAC | Try the peer's other sessions; if none decrypt, `init {reason: failed}`. |
| `MissingOneTimeKey` | `missing_one_time_key` | no record for the one-time key | `init {reason: failed}`; also what a replayed pre-key message gives. |
| `MismatchedIdentityKey` | `mismatched_identity_key` | pinned key differs | Refuse; the identity key changes only through a proven `init`. |
| `NonContributoryKey` | `non_contributory_key` | `NonContributoryKey` (handshake, encrypt, decrypt) | Refuse the frame or the bundle. |
| `Malformed` | `malformed` | `DecodeError` (all), `InvalidPadding`; bad envelope, inner header, KEM key or inner message version here | Drop; deterministic. |
| `BadPickle` | `bad_pickle` | blob that does not open (state module) | A local fault (wrong key, corrupt row), not a peer's. |
| `Internal` | `internal` | – | Allocation failure or no system randomness. |

`Duplicate` and `Gap` are decided before the MAC is checked (vodozemac looks the message key up
first), and a frame whose ratchet key the session does not know is measured from index 0 of a new
chain. Normal messages carry no session id, so with several sessions per pair the app trial-decrypts
across them and reads `Duplicate` and `Gap` as "not this session" until all have failed
(`tests/engine.rs`, `gap_is_decided_before_the_mac_so_another_sessions_frame_gets_gap`).

Every vodozemac error is matched by name with no wildcard arm, so a vodozemac bump that adds a
variant fails to compile instead of falling into a catch-all. No input panics: arbitrary bytes as
ciphertext, envelope body or blob return an error (property tests in `tests/model.rs`).

A post-quantum protocol failure is `BadMac` on purpose: a ratchet that stalls must reset, not
degrade silently.

## Tests and vectors

`cargo test -p navia-ratchet --offline --locked` runs everything. `tests/vectors/ratchet-v3.json`
is the known-answer file that `navia-core/tests/ratchet_vectors.rs` (the UniFFI calls),
`navia-wasm/tests/ratchet.rs` (native and headless Chrome), the Swift `RatchetVectorTests` of
`ios/SPMSmoke` and the Kotlin `RatchetVectorTest` of `android/jvm-tests` replay too: the pickle key, Alice's and Bob's accounts and sessions, the
messages in delivery order (two pre-key frames, three epochs with the roles swapped, a 1600-byte
plaintext, two frames delivered out of order across an epoch change) each with the receiver's state
blob just before it and the receiver's `pq_epoch` just after it, `bob_kem`, `bob_caps` and `kh`, and
thirteen negative cases with the expected error code. All binary values are standard base64 with padding. Regenerate only on purpose, since every run
mints new keys:

```
cargo test -p navia-ratchet --offline --locked --test vectors -- --ignored generate_vectors
```

For the wasm build, `cargo check -p navia-ratchet --target wasm32-unknown-unknown --features wasm`
enables vodozemac's `wasm_js` feature (getrandom's browser backend).

## Security properties

- **Hybrid.** The session secret mixes three X25519 outputs with an ML-KEM-768 shared secret through
  HKDF-SHA-256. An attacker has to break both X25519 and ML-KEM-768 to recover it.
- **Harvest now, decrypt later.** A recorded handshake and first messages stay unreadable to a
  future quantum computer, because the ML-KEM secret is part of the root key.
- **Post-compromise security is post-quantum too.** After a full state leak a passive adversary sees
  the epoch's key and ciphertext but not its ML-KEM secret, so the root and everything after it stay
  unknown to a quantum adversary, after about two exchanges. The construction nests the post-quantum
  chain inside Olm and binds both with the envelope tag; it is ours and no proof covers it. Not
  covered: an active adversary that holds a leaked state, and pairs where only one side sends.
- **Authentication is not post-quantum.** The identity key is X25519, and there are no signatures.
  A quantum attacker who can run Shor's algorithm in real time could impersonate a party; recorded
  traffic is still safe.
- **Delivery of the KEM key is the app's job.** The engine trusts the bundle it is given. Apps that
  take a bundle from a QR code or link carry a SHA-256 fingerprint of the KEM key (`kh`) in the code
  and compare it with the key fetched from the mediator before they call `start_outbound`.

## Not in scope

This crate has no idea which sessions exist. These belong to the app layer and, for the
gateway, to its own layer:

- choosing a session: at most 4 per pair, send on the one that most recently decrypted, else the newest;
- pinning peer identity keys, `ratchet_*` tables, the `init` frame (`navia-ratchet/1.0/init`), its
  rate limits and `created_time` rules, and the recovery actions in the table above;
- the DIDComm body (`{v: 1, ct: b64(envelope)}`), inbox journal, ACK order and resend;
- inner `from`/`to` checks against the proven sender;
- the app-side use of the FFI exports: a panic inside a call is caught by UniFFI and
  reaches Kotlin or Swift as its internal error, and no input panics.
