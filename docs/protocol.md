# Nyx Protocol Specification

Version of 2026-12-12. It describes navia 6.9.1, navia-didcomm and navia-messaging 5.0.1, the
mediator 1.11.1 (payment marks as of 1.19.0, closed DIDs as of 1.27.0), the token issuer 0.4.0, ratchet envelope version 3,
and the Android and iOS apps of the same date.

This document states what Nyx clients, the mediator, the payment issuer and the organisation
gateway put on the wire, in enough detail to write a client that interoperates. It states
mechanisms only. The security claims, the threat model and their limits are in the whitepaper.

Where this text and the code disagree, the code and its test vectors are normative.

Three things a reader should know first:

- The composition of the hybrid ratchet (section 4) has not been reviewed by an outside
  cryptographer, and no independent audit of any part of Nyx has taken place.
- There is one protocol version and nothing is negotiated between peers (section 14). A peer
  that does not understand a frame drops it.
- A frame that no person sent can wake a phone. Automatic `profile` and `group-info` frames
  therefore wait for a frame that does, as `delivered` receipts do (7.3). The setup frames of
  7.3 are the exceptions.

## Contents

1. Notation and primitives
2. Identities
3. Envelope
4. Session setup and the ratchet
5. Mediator protocol
6. Contact establishment
7. Application frames
8. Groups
9. Attachments
10. Calls
11. Whistles
12. Backup and transfer
13. Payments
14. Versioning
15. Constants

## 1. Notation and primitives

### 1.1 Conventions

- "MUST", "MUST NOT", "SHOULD" and "MAY" are used as in RFC 2119.
- A JSON member that a section does not list MUST be ignored, unless the section says the body
  is exact.
- `b64url` is base64url without padding (RFC 4648 section 5). `b64` is standard base64 with
  padding.
- Times are Unix time. The DIDComm headers `created_time` and `expires_time` are seconds.
  Application members (`at`, `until`, `received_at`, `sent_at`, `have_until`, `device_epoch`
  and the `created_time` of an inner message, 4.9) are milliseconds.
- Type URIs are written in short form. `navia/1.0/x` means `https://didcomm.org/navia/1.0/x`,
  and likewise for `navia-ratchet/1.0/`, `navia-media/1.0/`, `navia-whistle/1.0/`,
  `navia-whistle/2.0/`, `navia-call/1.0/` and `routing/2.0/`. The text message type is the
  literal `https://example.org/protocols/basic/1.0/message`.
- Integers in binary layouts are big-endian unless stated. `u16`, `u32` and `u64` are unsigned.
- `||` is concatenation. `X[a..b]` is bytes `a` up to, not including, `b`.
- "The account" is the mediator account a socket authenticated as. "A user frame" is a frame
  that leaves because of something the user did.

### 1.2 Primitives

| Use | Primitive and parameters |
|---|---|
| DID verification key (`#key-1`) | Ed25519. Present in every DID; no Nyx frame is signed with it |
| DID key agreement key (`#key-2`) | X25519 |
| Envelope, authcrypt | JWE `ECDH-1PU+A256KW` on X25519, content encryption `A256CBC-HS512` |
| Envelope, anoncrypt | JWE `ECDH-ES+A256KW` on X25519, content encryption `XC20P` |
| Handshake (PQXDH) | X25519; ML-KEM-768 (FIPS 203: encapsulation key 1184 bytes, ciphertext 1088, key-generation seed 64, shared secret 32); HKDF-SHA-256 |
| Double Ratchet | Olm as implemented by vodozemac 0.12.0, session config version 2: AES-256-CBC and an untruncated 32-byte HMAC-SHA-256 |
| Post-quantum ratchet | ML-KEM-768; HKDF-SHA-256; HMAC-SHA-256 (32 bytes, constant-time compare); XChaCha20-Poly1305 (24-byte nonce); Reed-Solomon over GF(2^8), polynomial 0x11D |
| Call ring token | static X25519; HKDF-SHA-256; SHA-256 |
| Attachment blobs | AES-256-GCM in 65 536-byte chunks; HKDF-SHA-256 |
| Push wake payload | AES-256-GCM, 12-byte nonce |
| Wake-log tags | HMAC-SHA-256, first 8 bytes |
| Word codes | Argon2id version 0x13, m = 65 536 KiB, t = 3, p = 1, 32 bytes out; SHA-256; HMAC-SHA-256; AES-256-GCM |
| Contact recognition and proofs | HMAC-SHA-256; SHA-256; AES-256-GCM |
| Onion proof of work | SHA-256, leading zero bits |
| Signed documents (directory, payment keys) | Ed25519 over the RFC 8785 (JCS) form of the document without `sig` |
| Payment tokens | RFC 9578 token type 0x0002: blind RSA-2048, RFC 9474 `RSABSSA-SHA384-PSS-Deterministic` |
| Backup archive | Argon2id (m = 131 072 KiB, or 65 536 KiB on a low-memory device; t = 3; p = 1); AES-256-GCM-HKDF streaming AEAD in 1 MiB segments; HMAC-SHA-256 |
| Device transfer | ephemeral X25519; HKDF-SHA-256; HMAC-SHA-256 |

"No salt" for HKDF means the RFC 5869 default of 32 zero bytes. Every X25519 output that is
all zero (a low-order peer key) MUST be refused.

## 2. Identities

### 2.1 DIDs

Every identifier is a `did:peer:2` DID (peer DID method, numalgo 2). A DID encodes its own
document:

- one Ed25519 verification key, element `.Vz…`, key id `#key-1`;
- one X25519 key agreement key, element `.Ez…`, key id `#key-2`;
- one service, element `.S…`, of type `didcomm/v2`, with the mediator's endpoint and exactly
  one routing key, the mediator's. The account DID has no routing key.

A client MUST refuse a DID that:

- does not match `^did:peer:2(\.([VEA]z<base58btc>+|S<base64url>+))+$`;
- has no key agreement element (`.Ez`);
- is longer than 2048 characters.

navia's resolver is stricter and decides what can be unpacked: a `did:peer` over 1000 bytes or
with more than 12 dot-separated parts does not resolve. The mediator takes a `next` of at most
1024 bytes. A client SHOULD therefore mint DIDs under 1000 bytes; a DID with one endpoint and
one routing key is far below that.

Both ends of a pair MUST have their key agreement key on the same curve. A DID with a P-256
key agreement key (minted before navia 6.0.0) cannot exchange a frame with an X25519 one.

### 2.2 The DIDs of one installation

There is no account name, phone number, e-mail address or global user id.

| DID | Count | Use |
|---|---|---|
| Account DID | one | Authenticates the main socket to the mediator. Never given to a peer |
| Pairwise DID | one per contact | The only identifier that contact sees |
| Group DID | one per group joined | The identifier the members of that group see |
| Invite DID | one per pending invite code | Becomes the pairwise DID when the invite is accepted |
| Whistle DID | one per whistle | A mediator account of its own, reached over Tor only (section 11) |
| Mailbox DID | one per contact or group, at the Maximum privacy level | A pairwise or group DID that is also a mediator account of its own (2.4) |
| Device DID | one per conversation on each linked device | The DID a linked device uses in one chat or group (2.7) |
| Link DID | one per pair of own devices | Carries `sync` between two devices of one person. Advertised with `"wake": []` (7.7) |

DIDs are never reused across contacts, groups or whistles. Private keys stay in the client's
encrypted key store.

### 2.7 Roots and device DIDs

An account can run on up to five devices: one **main device** and at most four **linked
devices**. There is no account-wide key and no account id. For each contact and each group, the
**root** is the DID that the peer already pinned: the pairwise DID of a direct chat, the member's
DID in a group. Everything above the wire (chats, rosters, the security code of 6.6) names the
root only.

- The root's secret keys stay on the main device. A linked device has its own mediator account,
  its own DID in every conversation (its **device DID**) and its own ratchet account per DID
  (4.1). It never holds a root secret.
- A peer learns a device only from a **device list** that the root signed (7.6). A frame from a
  DID that is in no current list of its root is dropped and never answered.
- When a peer sends, it encrypts the message separately for the root and for each listed device,
  in the pairwise session of each pair, with the same inner `id` (the fan-out of section 8). When a
  peer receives, it maps the sender's device DID back to the root. A reply that must reach one
  device (a receipt, `hello`, a call signal) goes to that device DID, never to the root.
- Device DIDs are never reused across conversations, and a DID is in the list of one root only. A
  device DID that a peer learned from a `devices` row alone is provisional: if the device DID
  itself later sends an in-band list (7.6) that names it, that list wins the conflict and the
  claim of the row is dropped.
- Moving the main role is a backup or a transfer (12): the archive carries the root keys and a
  higher `device_epoch` (5.3) retires the old main device. After a loss, when the role moves by a restore on a new phone, each peer starts a new list generation when it accepts the restored `init` (7.6), so the root keys left on the old phone are not enough to change a list. Linked devices are untouched, because their accounts
  are their own.

### 2.3 Ratchet identity

Each DID that talks to a peer also owns a ratchet account (4.1): an X25519 identity key and
prekey records. The ratchet identity key is bound to the DID by the first proven frame. A
client pins the identity key it sees in the first pre-key message or `init` whose proven
DIDComm sender is that DID. Afterwards it accepts another key only through an `init` (4.10),
and it tells the user when that happens: the chat shows a line and loses its verified mark.

Contact verification (6.6) covers the two pairwise DIDs. It does not cover the ratchet identity
keys separately, so a restore, which keeps the DID keys and mints new ratchet keys, does not
change a security code.

### 2.4 Mailboxes (Maximum privacy level)

At the Maximum level the mediator must not be able to tie a contact to the main account. Each
contact chat and each group membership gets a **mailbox**: a DID that is a mediator account of
its own.

- A mailbox connects only to the onion listener, on a socket of its own ("link") with its own
  Tor circuit isolation. Its AUTH claims `"account": "mailbox"` and pays its own proof of work
  (5.2).
- A mailbox is never advertised on the main socket and never registers with a push service.
  It is woken through the wake log (5.11).
- A mailbox becomes callable with `call-auth` (10.2) and ends itself with `mailbox-close`
  (5.12).
- `gen` in the AUTH is an unsigned 16-bit generation. A restored phone sends a higher `gen`; a
  link that presents a lower `gen` than the mediator holds is closed like a superseded device
  (5.3).

### 2.5 Moving a chat to another DID: `did-rebind`

`navia/1.0/did-rebind` moves one side of a direct chat from its DID `O` to a new DID `N`. It is
how an existing chat moves to a mailbox.

Body, sent only as an inner message of the chat's ratchet session (4.9):

```json
{ "did": "<N>", "rk": { "ik": "…", "otk": "…", "kem": "…", "caps": 0 } }
```

`rk` is the whole bundle of `N` (4.1), with the ML-KEM key.

The sender:

1. mints `N`, brings its link up, and sends the rebind from `O`'s session **through the socket
   of `N`**. The main account sends nothing, so the mediator sees only that `N` forwarded a
   sealed frame. A `did-rebind` MUST NOT ride behind another frame on the main socket.
2. keeps the chat on `O` until the peer answers on `N` (a session to `N` exists);
3. then moves its own side to `N` and closes `O` two to five days later;
4. sends the rebind again if it is not answered within 14 days.

The receiver applies a rebind only when all of these hold, and otherwise drops it without
writing anything:

- it arrived inside the ratchet;
- the proven sender is the peer of an active direct chat and the recipient is the receiver's
  DID in that chat;
- `did` is a well-formed `did:peer:2` that is not the receiver's own, not `O`, not the
  mediator's and not a DID of any other chat or group member;
- `rk` decodes as a whole bundle. A bundle without `kem` does not decode, so no session to `N`
  starts without the post-quantum part.

It then, in one transaction, replaces the ratchet pair `(own DID, O)` by `(own DID, N)` on a
fresh session from `rk`, and files the peer's messages, reactions and quotes under `N`. There
is no acknowledgement: the receiver's next frame to `N` is the confirmation. A later frame
from `O` comes from an unknown peer and is dropped, with one exception. For a direct chat the
receiver keeps `O` and a time with it, one former DID per chat, because the mover may restore a
backup made before the move and then speaks as `O` again (4.10). The time is the later of two: the
DIDComm `created_time` of the ratchet frame that carried the rebind, and that of the last `init`
accepted from `O`. Both were written by the mover, so how long the rebind waited for the receiver
does not count. The second is read before the pair of `O` is dropped, since that drops the record
of it. While it is kept, `O` counts as a DID in use: a move, a group invite, a roster or a whistle
accept that names it for anybody else is refused.

**Groups.** A member moves its group DID in the same way: it sends a `did-rebind` to every
other member, each inside the session of that pair, and the receiver replaces the member's
DID in its roster. The mover switches its own side when every member has answered on the new
DID, or 30 days after the rebinds left, and then closes the old DID.

A whistle thread moves in the same way with `navia-whistle/2.0/thread-rebind` (11.4).

### 2.6 Key rotation

DID keys do not rotate in place: a new DID replaces the old one through `did-rebind`. Ratchet
keys are replaced by an `init` with reason `rekey`, or `restored` after a backup restore
(4.10). The mediator's own DID is pinned in each build; replacing it replaces every DID of the
deployment.

## 3. Envelope

Nyx uses DIDComm Messaging v2 as navia-didcomm implements it. navia-messaging offers exactly
two ways to pack (`pack_direct`, `pack_routed`) and two ways to unpack (`unpack_proven` for
clients, `unpack_any` for a mediator).

### 3.1 Plaintext message

```json
{ "id": "<string>", "typ": "application/didcomm-plain+json", "type": "<type URI>",
  "from": "<DID>", "to": ["<DID>"], "created_time": <s>, "expires_time": <s>,
  "body": { … } }
```

Messages are never signed. A sender is proven only by an authcrypt layer whose sender key
belongs to the DID in `from`. A receiver MUST refuse plaintext and signed-only messages, and
MUST refuse an authcrypted message whose `from` is not the DID of the sender key.

### 3.2 Time fields

Every message with a `from` carries `created_time` and `expires_time`. A packer that is given
none stamps `created_time = now` and `expires_time = now + 2 592 000` (30 days, the age at which a
publish trims a queue entry). `pack_direct` MAY be given a `created_time`; `expires_time` is then
30 days after it.

A receiver refuses a message whose `expires_time` has passed, and one whose `created_time` is
more than 86 400 seconds ahead of its clock. A message with a proven sender that lacks either
field is malformed.

### 3.3 Size padding

Before a message is authcrypted, its JSON serialisation is padded with one extra top-level
member `pad`, a string of the character `0`, so that its length in bytes is exactly a value of
this ladder:

```
2048, 4096, 16384, 65536, then 65536 + k * 32768 for k = 1, 2, …
```

- The target is the smallest ladder value that is at least `len + 9` and at least the floor,
  where `len` is the length without `pad` and 9 is the length of `,"pad":""`.
- The floor is 4096 for a message to a peer and 2048 for a message to the mediator or a bare
  message without a forward.
- A message that already has a `pad` member is refused by the packer.
- The receiver removes `pad`, and MUST refuse a message with a proven sender whose plaintext
  length is not on the ladder.

A forward (3.5) has no sender and is not padded.

### 3.4 Direct frame

A frame for a party the sender talks to directly: every frame to the mediator, every reply of
the mediator, and a call signal inside `call-relay` (10.2).

```
authcrypt(from, to, pad(message, floor 2048))
```

### 3.5 Routed frame (sealed forward)

A frame for a peer behind the mediator has three layers:

```
anoncrypt(mediator routing key,
  forward {
    "id":   "<uuid>",
    "type": "routing/2.0/forward",
    "body": { "next": "<recipient DID>" },
    "attachments": [ { "data": { "json":
        anoncrypt(recipient,
          authcrypt(sender DID, recipient DID, pad(message, floor 4096)))
    } } ]
  })
```

- The forward has no `from`, no time fields and no padding.
- Exactly one attachment and exactly one routing key are supported.
- The attachment is a JWE whose headers (`protected`, `unprotected`, `header`,
  `recipients[].header`) MUST NOT contain `skid` or `apu`. The mediator refuses a forward whose
  attachment names a sender.
- The `id` of the forward is the id the mediator acknowledges (5.6). navia returns it as
  `ack_id`.

The recipient opens the outer anoncrypt, then the authcrypt, checks the sender, the time
fields and the ladder, and gets the message.

### 3.6 Frame size

A client MUST NOT put a frame over 4 194 304 bytes (4 MiB) on a clearnet socket, or over
262 144 bytes (256 KiB) on an onion socket of a whistle or mailbox. The apps hold their own
frames to 786 432 bytes (768 KiB) and read frames of up to 5 242 880 bytes. A message body is
at most 1 048 576 bytes before packing.

## 4. Session setup and the ratchet

Every pair of DIDs that talk to each other holds one or more ratchet sessions. A session is a
Double Ratchet (Olm) seeded by a hybrid handshake (PQXDH: X25519 and ML-KEM-768), with a
second, post-quantum ratchet nested inside it. There is no classical-only mode: a bundle
without an ML-KEM key does not decode, and a session cannot start from one.

The post-quantum ratchet is designed to restore secrecy after a state compromise against an
attacker who can break X25519. It is Nyx's own composition of standard parts and no published
proof covers it.

Known-answer vectors for everything in this section are in navia
(`rust/navia-ratchet/tests/vectors/ratchet-v3.json`).

### 4.1 Ratchet accounts and bundles

Each DID that receives sessions owns a ratchet account: one X25519 identity key `IK` and a
list of prekey records. A record is one X25519 one-time key `OTK`, one ML-KEM-768 key (stored
as its 64-byte seed) and a capability byte `caps`. The two keys of a record are minted
together, used together and deleted together.

A bundle is the public half of one record with the identity key:

```
ik    32 bytes    X25519 identity key
otk   32 bytes    X25519 one-time key
kem   1184 bytes  ML-KEM-768 encapsulation key
caps  1 byte      0 in this version
```

As JSON a bundle is `{"ik", "otk", "kem", "caps"}`, the keys in `b64url`, `caps` a number. The
short form used where space is tight (a QR code) is `{"ik", "otk", "caps", "kh"}` with
`kh = b64url(SHA-256(kem))`; the reader gets `kem` elsewhere and MUST check it against `kh`.

- There is no signed prekey and no last-resort key. A bundle is good for one session.
- An account keeps at most 256 unused records and drops the oldest beyond that.
- A receiver MUST check the ML-KEM key with the FIPS 203 encapsulation-key check and refuse a
  key of the wrong length.

### 4.2 Handshake

Alice (initiator) holds Bob's bundle. She draws an ephemeral X25519 key `EK_A` and computes:

```
DH1 = X25519(IK_A, OTK_B)
DH2 = X25519(EK_A, IK_B)
DH3 = X25519(EK_A, OTK_B)
(kem_ct, SS) = ML-KEM-768.Encaps(kem_B)

IKM  = 0xFF * 32 || DH1 || DH2 || DH3 || SS                      (160 bytes)
info = "NYX-PQXDH-v2 X25519 ML-KEM-768 HKDF-SHA-256 OLM" || 0x00
       || caps_A || caps_B || IK_A || IK_B || EK_A || OTK_B
       || SHA-256(kem_B) || SHA-256(kem_ct)
OKM  = HKDF-SHA-256(salt = 0x00 * 32, IKM, info, 96)

root_key  = OKM[0..32]
chain_key = OKM[32..64]
auth_key  = OKM[64..96]
```

- An all-zero X25519 output is refused.
- `caps` bytes are copied into `info` as received, unknown bits included. No bit is assigned.
- `root_key` and `chain_key` become the root key and the active sender chain of Alice's Olm
  session, with a fresh random ratchet key. The Olm session keys are `identity_key = IK_A`,
  `base_key = EK_A`, `one_time_key = OTK_B`.
- `auth_key` seeds the post-quantum ratchet (4.5).

Bob computes the same DH values with his secret keys, decapsulates `kem_ct`, derives the same
96 bytes and builds the receiving session. ML-KEM decapsulation never fails: a wrong
ciphertext, a changed `caps` byte or another party's key give different keys, and the first
message fails its MAC.

Bob removes the prekey record when, and only when, the first message decrypts. A second
pre-key message that names the same record finds none. That is the replay check.

Alice repeats `caps_A` and `kem_ct` in front of every message until she has decrypted one
message from Bob. Those messages are pre-key messages.

### 4.3 Ciphertext envelope, version 3

```
byte 0        version = 3
byte 1        type: 0 pre-key, 1 normal
type 1:       byte 2 .. len-32      Olm Message bytes (vodozemac encoding)
type 0:       byte 2                caps_A
              byte 3 .. 1091        ML-KEM-768 ciphertext, 1088 bytes
              byte 1091 .. len-32   Olm PreKeyMessage bytes (vodozemac encoding)
last 32       tag = HMAC-SHA-256(k_tag, every byte before the tag)
```

A type-1 envelope is longer than 34 bytes, a type-0 envelope longer than 1123. Versions 1 and
2, other types, short input and a body that does not decode are malformed. An Olm message with
a truncated MAC is refused.

The session id is the Olm session id. Both sides compute the same string, and it can be read
from a pre-key message without decrypting it.

### 4.4 Inner layer

The Olm plaintext is not the application plaintext. It is:

```
0 .. 24      nonce, random
24 .. 28     epoch: key epoch of the chain the message key comes from (u32)
28 .. 32     n: message number in that chain (u32)
32           kind: 0 none, 1 key chunks, 2 ciphertext chunks
kind 0:      33 ..     sealed
kind 1, 2:   33        start index (u8)
             34        count (u8): 1..=38 for key chunks, 1..=35 for ciphertext chunks
             35 ..     count * 32 bytes of chunks, then sealed
sealed       XChaCha20-Poly1305(k_aead, nonce, plaintext, aad = bytes 24 .. start of sealed)
```

A pre-key message never carries chunks. Any other `kind`, a zero count or a count above the
limit is malformed.

Sending:

1. Take the header `(epoch, n, part)` and the message keys `(k_aead, k_tag)` from the
   post-quantum state.
2. Build the inner layer with a fresh 24-byte nonce.
3. Encrypt it with the Olm session.
4. Encode the envelope and append the tag under `k_tag`.

Receiving, in this order. A failure at any step returns an error and leaves the stored session
unchanged:

1. Decode the envelope and split off the tag.
2. Decrypt with the Olm session. The Olm MAC gates everything below.
3. Parse the nonce and the header.
4. Look up the message keys for `(epoch, n)`.
5. Verify the envelope tag in constant time.
6. Open the AEAD.
7. Apply the chunks the header carries (4.7).

The receiver MUST persist the new session state before it acknowledges the frame to the
mediator.

### 4.5 Post-quantum key schedule

Labels are ASCII with no terminator unless shown.

```
K1  initial     OKM = HKDF(no salt, auth_key, "NYX-SPQR-v3 init", 128)
K3  epoch E     OKM = HKDF(salt = root, SS_E,
                           "NYX-SPQR-v3 epoch" || 0x00 || u32(E) || SHA-256(ek_E) || SHA-256(ct_E), 128)
    split       root = OKM[0..32], mac = OKM[32..64],
                initiator: send = OKM[64..96], recv = OKM[96..128]
                responder: send = OKM[96..128], recv = OKM[64..96]
K4  chain step  ck' || mk       = HKDF(no salt, ck, "NYX-SPQR-v3 chain", 64)
K5  message     k_aead || k_tag = HKDF(no salt, mk, "NYX-SPQR-v3 message", 64)
```

K1 is split like K3 and gives the chains of key epoch 0. A chain is `(ck, n)` with `n` from 0;
message `n` uses the `mk` of the `n`-th step.

Object MACs:

```
M1  ek object   HMAC(mac of epoch E-1, "NYX-SPQR-v3 ek" || 0x00 || u32(E) || ek_E)
M2  ct object   HMAC(mac of epoch E,   "NYX-SPQR-v3 ct" || 0x00 || u32(E) || ct_E)
```

The key object is `ek_E || M1` (1216 bytes, 38 chunks). The ciphertext object is `ct_E || M2`
(1120 bytes, 35 chunks).

### 4.6 Chunks

Objects travel in 32-byte chunks under a systematic Reed-Solomon code over GF(2^8) with the
polynomial 0x11D. Chunk index `i` (0 to 255) is the field element `i`. For an object of `k`
data chunks `D_0 .. D_{k-1}`, chunk `i < k` is `D_i`; for `i >= k`, each byte is the value at
`i` of the polynomial through the data bytes at the points `0 .. k-1` (Lagrange interpolation;
addition is XOR). Any `k` chunks with distinct indexes rebuild the object. A chunk whose index
is already held is ignored. The object MAC decides whether the result is right.

A frame carries `count` consecutive indexes from `start`, wrapping at 256:

```
count = min(k, max(1, (1536 - min(1536, plaintext_len)) / 32))
```

A short message therefore carries a whole object and a long one carries one chunk.

### 4.7 Epochs

`E` is the epoch in negotiation, starting at 1. In epoch `E` one side sends an encapsulation
key and the other answers with a ciphertext. The key side is the responder of the handshake
when `E` is odd and the initiator when `E` is even. Both sides always encrypt under the send
chain of key epoch `E - 1`. The `epoch` field of a frame is that number, and the chunks in the
frame belong to epoch `epoch + 1`.

| State | Side | On send |
|---|---|---|
| `EkUnsampled` | key | draw a 64-byte seed, go to `EkSending` |
| `EkSending` | key | attach key chunks |
| `EkReceiving` | ciphertext | attach nothing |
| `EkReceived` | ciphertext | draw 32 bytes, encapsulate, run K3, build the ciphertext object, go to `CtSending` |
| `CtSending` | ciphertext | attach ciphertext chunks |

Start: responder `EkUnsampled`, initiator `EkReceiving`.

When the ciphertext side encapsulates, it stores the new root and MAC key, a receive chain for
epoch `E` and its own send chain for `E`, which it does not use yet.

Applying the part of a frame that passed steps 1 to 6 of 4.4, with `E` the receiver's epoch
and `e` the frame's `epoch` field:

| Frame | Receiver state | Action |
|---|---|---|
| `e + 1 < E` | any | ignore the part |
| `e + 1 == E`, none | any | nothing |
| `e + 1 == E`, key chunks | `EkReceiving` | add chunks. With 38 distinct: rebuild, check M1, check the key; then `EkReceived` |
| `e + 1 == E`, key chunks | `EkReceived`, `CtSending` | ignore |
| `e + 1 == E`, ciphertext chunks | `EkSending` | add chunks. With 35 distinct: rebuild, decapsulate, run K3, check M2. Then commit: new root and MAC key, send chain of epoch `E` at `n = 0`, receive chain `E`, `E := E + 1`, `EkReceiving` |
| `e == E`, none | `CtSending` | the peer has the ciphertext: switch to the stored send chain, `E := E + 1`, `EkUnsampled` |
| anything else | | `bad_mac` |

A failure of M1, M2 or the key check is `bad_mac`, and nothing is stored. A pair in which only
one side sends stays on its last epoch.

### 4.8 Out-of-order frames and limits

Frames may arrive in any order and more than once.

- A receive chain steps at most 2000 messages ahead of the last one it opened, and keeps the
  message keys of the newest 40 skipped messages.
- The receive chains of the five previous key epochs are kept.
- A frame for an older epoch or a spent key is `duplicate`. A frame for an epoch not derived
  yet, or further ahead than the limit, is `gap`.
- Olm keeps its own skipped keys under its own limits (vodozemac defaults).

A `duplicate` is acknowledged to the mediator and dropped; it never causes a reset. A frame
that no session of the pair opens is a failed decrypt (4.11).

### 4.9 Ratchet frames in DIDComm

Every application message between peers travels inside the ratchet. The DIDComm message in
the routed frame (3.5) is:

```json
{ "id": "<random per frame>", "type": "navia-ratchet/1.0/msg",
  "from": "<sender DID>", "to": ["<recipient DID>"],
  "body": { "v": 1, "ct": "<b64 of the envelope of 4.3>" } }
```

`ct` is standard base64 with padding. The plaintext handed to the ratchet is the **inner
message**, UTF-8 JSON:

```json
{ "id": "<message id>", "type": "<type URI>", "body": "<string>",
  "created_time": <ms>, "sent_at": <ms, only on a resend of history>, "dl"?: "<b64url 8 bytes>", "adm"?: true }
```

- `body` is always a string. A structured body is JSON serialised into that string.
- The inner message names no sender and no recipient. Both come from the proven authcrypt
  sender and the recipient of the outer envelope. A `from` or `to` inside MUST be ignored.
- The inner `id` is the message id: 1 to 128 printable ASCII characters (`!` to `~`). The apps
  use a UUID v4. The receiver deduplicates on (sender DID, id).
- `dl` is optional: the tag (7.6) of the recipient root's device list that the sender used, as
  `b64url` of 8 bytes. A sender that knows no list for the recipient omits it, and so does every
  sender whose recipient has one device. A receiver ignores a `dl` it does not understand.
- `adm` is optional and only ever `true`: the sender, writing from its group DID, records the
  recipient as that group's admin (8.4). Every ratchet message from a member's group DID to that
  DID carries it, and no other message does.

Only these types travel **bare**, as the DIDComm message itself, without the ratchet:

| Type | Why |
|---|---|
| `navia-ratchet/1.0/init` | sets a session up (4.10) |
| `navia-whistle/2.0/open`, `accept`, `busy` | handshake with an organisation's opener DID (section 11) |
| `navia-whistle/1.0/close` from an opener DID, `erase` to an opener DID | no session covers them |
| `navia-call/1.0/*` | a direct frame inside `call-relay`, on the call lane only (section 10) |

A client MUST drop any other type that arrives outside the ratchet, and MUST drop a
`navia-call/1.0/*` message that did not arrive on the call lane.

### 4.10 `init` and `hello`

`navia-ratchet/1.0/init` asks the peer to start a new session towards the sender. It is a bare
routed frame. Body:

```json
{ "ik": "<b64url 32>", "otk": "<b64url 32>", "kem": "<b64url 1184>", "caps": 0,
  "reason": "new" | "failed" | "rekey" | "restored",
  "devices": "<b64url blob, only from a root that has linked devices>",
  "have_until": <ms, only with "restored"> }
```

| Reason | Sent when |
|---|---|
| `new` | the peer holds no bundle of the sender yet: two members of a group that learn of each other from a roster (section 8) |
| `failed` | no session of the pair decrypts a frame |
| `rekey` | keys of the pair were rotated |
| `restored` | the sender restored a backup and has no sessions. Sent to every direct peer and every group member, and to each of their listed devices. |

A `restored` `init` is sent again to a pair that still has no session: every 10 minutes while the
pair is younger than 24 hours (the member's `addedAt`, or the creation time of the direct chat),
and every 7 days after that. An `init` that failed to send is tried again at the next connect.

The receiver accepts an `init` only when all of these hold:

- the DIDComm sender is proven and is a known peer or group member;
- the body decodes as a whole bundle;
- the DIDComm `created_time` is less than 30 days old and newer than that of the last `init`
  accepted from that DID;
- no other `init` was accepted for the pair in the last 10 minutes.

On accept it replaces every session of the pair, pins the identity key, starts an outbound
session from the bundle and sends its next message as a pre-key message. If it has nothing to
send, it sends an inner message of type `navia-ratchet/1.0/hello` with an empty body. A
`hello` is not shown.

An identity key that differs from the pinned one is accepted and reported to the user as a
new device (2.3). It also starts a new device-list generation for that root (7.6).

**An `init` from a DID the peer moved away from.** An `init` from `O` is accepted when its reason
is `restored`, its recipient is the receiver's DID in the active direct chat whose peer moved from
`O` last (2.5), no other chat and no group member holds `O`, and its `created_time` is later than the
time kept with `O`; the age, the bundle and the 10-minute limit are checked as above, the limit over
both DIDs. In one transaction the receiver
drops the pair `(own DID, N)`, takes the `init` as one from a new device, files the peer's messages
and devices under `O` again, and forgets both `N` and that `O` was a former DID. It always reports a
new device to the user and clears the verification of the chat, whatever the identity key. A blocked
chat stays blocked. The receiver owes the `hello` only: what it sent to `N` between the backup and the
restore is not sent again, and a control frame that still waits for `N` is dropped. An `init` that is refused changes nothing, and every
other frame from `O` is dropped. The time kept with `O` is what stops the mediator from delivering
an old `init` of `O` again and moving the chat to an address whose keys the peer has deleted.

Both times are read from the peer's own clock. If that clock was set back between an `init` from `O`
and the move, the old `init` counts as later than the move and could be delivered again. If the
restored phone's clock is behind, its `init` is refused until a later one passes. Not covered is a
receiver that moved its own DID in the chat after the peer's backup was made: the restored peer
writes to a DID the receiver no longer has. That chat needs a new invite.

Each device of the receiver decides this for itself, so the devices of one account can disagree
after it. A device on a 1.0 app kept no former DID and drops the `init`, and a device that the
restored backup did not list is sent none. Such a device stays on `N`, which only the peer's old
phone can read, if it still runs, while the others are on `O` again. Only a new invite brings them together.

What proves the sender is the DIDComm authcrypt layer of the `init` (3.1), made with the private
key-agreement key of `O` itself; the pair secret plays no part. Only the peer's own phone and its
backups from before the move hold that key. Whoever opens such a backup can therefore take the chat
back, as with any restore of a chat that never moved, which is what the report to the user and the
cleared verification are for.

An `init` to a group DID from a DID that no roster names yet is held in memory (at most 64,
for 10 minutes) until a roster names it.

History resend after an `init` is in 7.5.

### 4.11 Sessions per pair

Normal messages carry no session id. A client keeps at most 4 sessions per pair, sends on the
one that most recently decrypted (else the newest) and trial-decrypts across them, reading
`duplicate` and `gap` as "not this session". If none decrypts, it sends `init` with reason
`failed`.

### 4.12 State at rest

A session and an account are opaque blobs to the application:

```
0x02 || kind ('A' or 'S') || nonce (24) || XChaCha20-Poly1305(key, nonce, state, aad = first two bytes)
key = HKDF-SHA-256(pickle_key, info = "navia-ratchet/blob/v2")
```

The pickle key is 32 bytes held by the application, bound to the device and never in a
backup. The blob format is local and not part of the interoperable protocol.

## 5. Mediator protocol

The mediator is a store-and-forward relay. The public mediator is `mediator.nyxchat.co`. It
keeps a queue per account, an encrypted blob store, push registrations, and short-lived
records for invites. It holds no message key.

While an account is connected, the mediator knows which account sends a frame to which
recipient DID, when, and in which size class. It is not told which DIDs belong to one person,
but it can see which DIDs one main account advertises. Section 2.4 describes the mode that
removes that link.

The mediator keeps no record that names two accounts. Its per-account counters are named by
`HMAC-SHA-256(queue name)` under a key that lives only in the mediator's memory, is drawn anew each
UTC day and at every start, and is never written to disk, a replica or a backup. The whitepaper
(section 4.4) lists what is kept and for how long.

### 5.1 Transport

- One WebSocket at the path `/ws`: over TLS on the clearnet listener, or plain WebSocket
  inside the Tor circuit of the mediator's onion service.
- After the hello, every client-to-mediator message is a direct frame (3.4) to the mediator's
  DID, and every control message of the mediator is a direct frame from it. Deliveries of
  stored peer frames are plain JSON text (5.6).
- The mediator sends a WebSocket Ping every 20 seconds and closes a socket that was silent for
  50 seconds.
- A second socket of the same account replaces the first, which is closed with code 1000 and
  the reason `replaced by a newer connection`. A shutdown closes with 1001.
- Before AUTH is accepted a frame may announce at most 65 536 bytes; more closes the socket
  with 1009. The AUTH frame is due 10 seconds after the upgrade on the clearnet listener and
  120 seconds on the onion listener.

### 5.2 Hello and AUTH

The mediator speaks first, in plaintext:

```json
{ "type": "navia/1.0/hello", "challenge": "<b64url of 16 random bytes>" }
```

On the onion listener the hello adds a proof-of-work demand:

```json
"pow": { "alg": "sha256", "bits_known": <n>, "bits_new": <n>, "bits_box": <n> }
```

The client answers with `navia/1.0/auth`, authcrypted from the DID that is to be the account:

```json
{ "challenge": "<echo>",
  "client": { "platform": "android" | "ios" | "gateway", "build": <u32> },
  "device_epoch": <ms>,                 // optional, main accounts
  "account": "main" | "mailbox",        // onion listener only, optional
  "gen": <u16>,                         // with "mailbox" only
  "pow": { "n": <u64> }                 // onion listener only
}
```

There is no registration step. A DID that completes AUTH is an account. Any other value of
`account` is `invalid`.

Account classes:

| Class | Listener | AUTH | Notes |
|---|---|---|---|
| Main | clearnet, or onion with `"account": "main"` | real `client` record | advertises its other DIDs (5.4) |
| Whistle | onion only | no `account` member | section 11. Bound to itself; pays `bits_new` when new |
| Mailbox | onion only | `"account": "mailbox"`, optional `gen` | 2.4. Bound to itself; pays `bits_box` when new |

A whistle and a mailbox MUST send the fixed client record `{"platform": "android", "build": 0}`
on every platform, so the record says nothing about the device.

**Proof of work.** The client finds `n` such that

```
SHA-256("nyx-pow-1" || challenge (16 raw bytes) || DID (UTF-8) || n (u64 little-endian))
```

has at least `bits` leading zero bits. `bits` is `bits_known` for a DID the mediator has
already seen, `bits_new` for a new main or whistle account and `bits_box` for a new mailbox.
The defaults are 12 for a known DID and 20, 23 or 26 for a new one, rising with the number of
new accounts of that class in the current hour (below 250 and below 1000 for whistles and main
accounts; below 5000 and below 20 000 for mailboxes). No demand exceeds 28. A solution is good
for that socket's challenge only.

A failed AUTH is answered with a plaintext text frame, `Authentication failed` or
`pow_required`, and the socket closes.

A closed DID (5.15) cannot be an account. The mediator answers its AUTH with a plaintext frame
that holds the closing, and closes the socket with WebSocket code 4002:

```json
{ "type": "navia/1.0/closed", "closing": "<b64url blob>" }
```

Anybody who reaches the mediator can send such bytes, so a client acts on them only when
`verify_did_closing` returns the DID it authenticated as. Any other frame is a failed AUTH.

### 5.3 Session

The mediator acknowledges AUTH with `navia/1.0/ack`:

```json
{ "ids": ["<auth id>"],
  "session": { "nonce": "<b64url 16 bytes>",
               "features": ["blob/1", "call/2", "ice-servers/1", "push/1", "unifiedpush/1",
                            "apns/1", "prekey/1", "slot/1", "pay/1", "wakelog/1", "close/1"],
               "min_client": <u32>, "recommended_client": <u32>, "latest_client": <u32>,
               "vapid": "<public key, with unifiedpush/1>",
               "pay": { "enforce": <bool>, "epoch": "YYYY-MM", "next_from": "YYYY-MM-DD" } } }
```

`features` lists what this socket may use. A client MUST NOT send a request whose feature is
absent. It is a statement by the server about this socket; peers negotiate nothing.

| Feature | Frames | Listed for |
|---|---|---|
| `blob/1` | blob grants (9.3) | main; mailbox; whistle when the deployment allows it |
| `call/2` | `call-relay`, `call-auth`, `call_auth` in an advertise (10.2) | main, mailbox |
| `ice-servers/1` | TURN credentials (10.3) | main, mailbox |
| `push/1` | `push-register`, `push-unregister` (5.9) | main; mailbox only for the wake log |
| `unifiedpush/1`, `apns/1` | those push platforms | main |
| `prekey/1` | invite prekeys (5.8) | main, mailbox |
| `slot/1` | one-time and open slots (5.7) | main, mailbox |
| `pay/1` | `fund` (5.10) | main, mailbox |
| `wakelog/1` | wake-log registration (5.11) | mailbox only |
| `close/1` | `did-close` (5.15) | main, mailbox |

A whistle session lists `blob/1` at most.

**Device epoch.** `device_epoch` orders the installations of one main account. A socket whose
epoch is lower than one the mediator has seen is closed with WebSocket code 4001 and the
reason `superseded`. An epoch more than 24 hours ahead of the mediator's clock fails AUTH. A
client that restores a backup sends `max(now, archived epoch + 1)`. A mailbox uses `gen` in
the same way.

### 5.4 Advertising DIDs

A main account tells the mediator which DIDs deliver to it by sending an AUTH-type frame on
the open socket, authcrypted **from the DID being advertised**. A body MUST have exactly one
of `session` and `account`.

Live form:

```json
{ "session": "<nonce>", "class": "chat" | "connection",
  "wake": ["message", "ring"], "call": true, "call_auth": "<b64url 32 bytes>" }
```

Standing form, which binds only and changes no attribute:

```json
{ "account": "<the socket's account DID>" }
```

Rules for the live form. An absent member leaves the stored value unchanged.

- `class` is `connection` for the DID of a pending invite and `chat` otherwise.
- `wake` lists the push wakes allowed for the DID. A non-empty `wake` needs `class`.
- `ring` in `wake` needs `"call": true`.
- `"class": "connection"` excludes `"call": true` and `ring`.
- `"call": true` needs `call_auth`, the verifier of the ring token for this DID (10.1).
  `"call": false` clears the verifier.
- An advertise with no `class`, `"wake": []` and `call` not true **closes** the DID: the
  binding is removed.

Other rules:

- Moving a DID to another account needs an advertise with a newer `created_time`.
- A binding lapses 90 days after the last advertise. The mediator refreshes the stamp at most
  once in 24 hours; the apps advertise all their DIDs on every connect and at least every 24
  hours.
- An account holds at most 5000 bindings.
- Whistle and mailbox accounts cannot advertise. Their DID is bound to itself at AUTH.

An advertise of a closed DID (5.15), live or standing, is answered `gone`.

### 5.5 Control frames, ACK and NACK

A control frame is a direct frame from the socket's account DID whose body carries
`"session": "<nonce>"`. The mediator checks, in this order: the sender; the session nonce
(`stale_session`); the body (`invalid`); the message id against a replay cache (`replayed`);
then the limits of the request. An id is remembered for 600 seconds after it was handled
(24 hours for `call-relay`).

Answers:

```json
{ "type": "navia/1.0/ack",  "body": { "ids": ["<id>"] } }
{ "type": "navia/1.0/nack", "body": { "ids": ["<id>"], "code": "<code>", "retry_after_s": <n> } }
```

A request that has a reply type of its own (a grant, `slot`, `prekey`, `funded`,
`ice-servers`) is answered with that type, and the reply's body names the request in
`request_id`. A control frame id is at most 128 printable ASCII characters. A client reads a
NACK code it does not know as `unavailable`.

| Code | Meaning |
|---|---|
| `invalid` | malformed body, or a forward that names a sender |
| `stale_session` | missing or wrong session nonce |
| `replayed` | the message id was already handled |
| `forbidden` | not allowed for this account class, listener or owner |
| `too_large` | over a size limit |
| `rate_limited` | a quota is spent, or the recipient queue is full; carries `retry_after_s` |
| `gone` | the DID, slot or blob does not exist (any more). On a forward to a closed DID (5.15) the NACK also has `"closed": true` |
| `not_callable` | call relay refused (10.2). One code for every reason |
| `unavailable` | transient server fault; carries `retry_after_s` |
| `update_required` | the client build is below `min_client` (5.13) |
| `payment_required` | the recipient DID carries no payment mark, or, for a call signal that is no ring, neither an `in` nor a `ring` mark (5.10). Never carries `retry_after_s` |

### 5.6 Forward and delivery

To send to a peer the client writes a routed frame (3.5) to the socket. The mediator opens
the outer anoncrypt, checks that the forward and its attachment prove no sender, resolves
`next` to an account and appends the attachment to that account's queue. It answers the
sending socket with an ACK or NACK whose `ids` holds the forward's `id`.

| Answer | When |
|---|---|
| ACK | the frame is stored |
| `invalid` | the forward is authcrypted or signed; it has not exactly one JSON attachment; the attachment has `skid` or `apu` |
| `gone` | `next` is over 1024 bytes or is bound to no account |
| `forbidden` | the account class may not reach `next` (5.12, section 11) |
| `rate_limited`, `too_large` | a budget is spent: 32 MiB per UTC minute and 256 MiB per UTC day per sending account; or the recipient's queue is full |
| `payment_required` | 5.10 |
| `update_required` | 5.13 |
| `unavailable` | storage fault; `retry_after_s` 10 |

A client treats a send as done only on the ACK. The apps wait 10 seconds for it and send
again after a reconnect, in the order written, under the same message id.

**Delivery.** Stored and live frames reach the recipient the same way, as a JSON text frame
that is not DIDComm-wrapped:

```json
{ "delivery_id": "<id>", "received_at": <ms, mediator clock>, "json": <the stored JWE> }
```

- The mediator sends at most 10 unacknowledged deliveries at a time and delivers again one
  that is not acknowledged within 60 seconds.
- The client acknowledges with `navia/1.0/ack`, body `{"ids": ["<delivery_id>", …]}`, at most
  256 ids. It MUST do so only after it has persisted the decrypted message and the new ratchet
  state. On the ACK the mediator deletes the entry.
- Delivery is at least once. The receiver deduplicates (4.9).
- The receiver uses `received_at` as the time of a message. The sender's clock is not shown.
- A frame the client cannot open, or whose type it does not know, is acknowledged and dropped.

Call signals are delivered on a lane of their own, ahead of the queue (10.2).

**Queue.** A queue holds at most 10 000 entries and 64 MiB. The next publish to a queue removes
the entries older than 30 days. The queue's key expires 35 days after the last publish to it or
connect of its owner while it holds an entry, so a waiting message lasts at most 35 days.

### 5.7 One-time slots (`slot/1`)

A slot is a fixed-size sealed blob stored under a 16-byte id. It carries a word-code invite
(6.3) or the recognition tags of a QR invite (6.4). The mediator sees the id and a ciphertext
of constant size.

| Frame | Body besides `session` | Answer |
|---|---|---|
| `navia/1.0/slot-put` | `id`, `blob`, `ttl_s`, `open`? | `slot {id}`. `forbidden` for an id that is live under another account or already taken; `rate_limited` at the cap of live slots |
| `navia/1.0/slot-take` | `id`, `claim` | `slot {id, blob}`, or `gone` |
| `navia/1.0/slot-get` | `id` | `slot {id, blob}` for an open slot, for any caller and any number of times; else `gone` |
| `navia/1.0/slot-peek` | `id` | `slot {id, state}` with `state` `fresh` or `taken`, for the owner; else `gone` |
| `navia/1.0/slot-drop` | `id` | `slot {id}` when the slot was deleted; else `gone` |

- `id` and `claim` are 22 `b64url` characters (16 bytes). `blob` is exactly 4134 `b64url`
  characters (3100 bytes: a 12-byte nonce, 3072 bytes of sealed payload, a 16-byte tag).
  `ttl_s` is 300 to 604 800.
- **Take is one-time.** The first `claim` to arrive is stored. For 600 seconds the same claim
  gets the blob again, so a lost reply can be retried; then the blob is deleted. The record
  stays until the slot expires, so the id can neither be put again nor taken by another claim.
  Every other case answers `gone`.
- `"open": true` makes a slot that is read with `slot-get` and never taken.
- A main account holds at most 16 one-time and 4 open slots; a mailbox 1 and 2.
- Limits per account, per 10 minutes and per day: put 30 and 200, take 6 and 30, get 60 and
  600, peek 60 and 600, drop 30 and 300.

The apps do not send `slot-peek`.

### 5.8 Invite prekeys (`prekey/1`)

The ML-KEM key of a QR invite is too large for a QR code, so the inviter parks it at the
mediator:

```json
{ "type": "navia/1.0/prekey-put", "body": { "session", "did": "<invite DID>", "kem": "<b64url 1184 bytes>" } }
{ "type": "navia/1.0/prekey-get", "body": { "session", "did": "<invite DID>" } }
{ "type": "navia/1.0/prekey",     "body": { "did": "<invite DID>", "kem": "<b64url>" } }
```

`prekey` answers both requests; the answer to a put has no `kem`. A key is 1579 `b64url`
characters, lives 26 hours and is not deleted by a read. An account holds at most 256 live
keys. Each frame type is limited to 30 per 10 minutes and 300 per day. The reader MUST check
the key against the fingerprint in the invite (6.1) and MUST NOT use a key that does not
match.

### 5.9 Push registration and wakes

Push never carries message content, a sender, a conversation or a count. It tells a phone to
connect.

```json
{ "type": "navia/1.0/push-register",
  "body": { "session", "platform": "fcm" | "unifiedpush" | "apns" | "apns-voip" | "wakelog",
            "token": "<fcm or apns token>",
            "endpoint": "…", "p256dh": "…", "auth": "…",          // unifiedpush
            "push_key": "<b64url 32 random bytes>", "wakes": ["message", "ring"] } }
{ "type": "navia/1.0/push-unregister", "body": { "session", "platform": "*" | "<platform>" } }
```

`push_key` is a device key made for this purpose. A token is at most 4096 characters and an
endpoint at most 2048. The `wakelog` platform is in 5.11.

**Payload.** Every wake on every platform carries the same two members:

```json
{ "v": "1", "p": "<62 b64url chars>" }
```

```
p         = nonce (12) || AES-256-GCM(push_key, nonce, plaintext, aad = "nyx-push/1") || tag (16)
plaintext = 0x01 || kinds || 0x00 * 16
kinds     = bit 0x01 chat, 0x08 connection, 0x04 ring
```

| Platform | Message wake | Ring wake |
|---|---|---|
| FCM | data message, normal priority, TTL 7 days, collapse key `m` | high priority, TTL 30 s, no collapse key |
| UnifiedPush | WebPush (RFC 8291, RFC 8292 VAPID) | high urgency, TTL 30 s |
| APNs | alert that a notification extension opens | VoIP push |

**When a wake is sent.** There is no wake request from a sender. The mediator decides for each
stored forward to DID `D` of account `A`:

- A message wake is possible only if `D`'s advertise lists `message`, `A` has a registration
  with `message`, and `A` is not an organisation account.
- Its kind is the `class` that `A` itself advertised for `D`. Nothing in the wake comes from
  the sender.
- If `A` is connected, no wake is sent at once. The delivery gets a deadline of 10 seconds,
  and a wake follows only if it is still unacknowledged then.
- Wakes are coalesced: one per kind in any 30 minutes while the account is offline, at most 48
  a day per account, and at most 3 a day for one `connection` DID.
- A ring wake (10.2) is sent at once when the callee has no socket, or after 6 seconds when a
  connected callee has not acknowledged the offer.

On a wake the app shows a fixed text and connects. The wake handler opens no database.

### 5.10 Payment marks

Nyx is a paid service. A subscription is shown to the mediator as a **mark** on a DID, bought
with an anonymous token (section 13). The mediator stores no payer and no account flag.

- A mark is `(epoch, kind, DID)`. `epoch` is a UTC calendar month, `YYYY-MM`. Kind `in` lets
  forwards to the DID through. Kind `ring` lets ring relays to the DID through.
- The session's `pay` record (5.3) says whether marks are enforced, which epoch is current,
  and the first day on which tokens of the next epoch are accepted.

```json
{ "type": "navia/1.0/fund",
  "body": { "session", "items": [ { "did": "<DID>", "kind": "in" | "ring", "token": "<b64url 354 bytes>" } ] } }
{ "type": "navia/1.0/funded", "body": { "results": ["ok" | "already" | "spent" | "invalid" | "gone", …] } }
```

- 1 to 64 items per frame, at most 10 frames a minute. `results` is in the order of `items`.
- `ok`: the mark was set and the token is spent. `already`: the DID carries the mark; the
  token is not spent. `spent`: the token was used before. `invalid`: the token does not
  verify, or is for another epoch. `gone`: the DID is bound to no account.
- A token is accepted from 7 days before its epoch until the epoch ends. An `in` mark
  counts in its epoch and in the next one; every other mark counts in its epoch only. Marks lapse
  2 days after the next epoch ends, spent tokens 2 days after their own.

While marks are enforced, the mediator answers `payment_required` to:

- a forward whose `next` has no `in` mark for the current or the previous epoch;
- a `call-relay` with a ring wake whose `next` has no `ring` mark for the current epoch;
- a `call-relay` without a ring wake whose `next` holds neither an `in` mark for the
  current or the previous epoch nor a `ring` mark for the current one.

The mediator keeps no window between two accounts. Before an offer, the caller funds an `in` mark
on its own DID, so that the callee's answer and candidates, which are call relays to that DID,
pass. Under enforcement, a caller that cannot fund it fails before the call rings. A call relay
that is no ring is charged to the sender's forward byte budget (5.6).

Anyone may fund any DID. Who funds whom is a client rule (13.4).

### 5.11 Wake log

A mailbox (2.4) has no push registration with any provider. It is woken by a public,
append-only log of short tags that every client can read without saying which tags it looks
for.

Registration, on the mailbox's own link: `push-register` with `"platform": "wakelog"`,
`push_key` and `"wakes": ["message"]` exactly, and no `token`.

```
day  = floor(unix seconds / 86 400)
tag  = HMAC-SHA-256(push_key, "nyx-wake-tag/1" || u32(day) || u8(n))[0..8]      n = 0 .. 47
```

For each wake the mediator would send (5.9, including a ring), it appends the mailbox's next
unused tag of the day to the log. A tag says nothing about its kind. A mailbox gets at most
48 tags a day.

Reading, on the onion listener, without AUTH:

- `GET /wake/v1/log?day=<u32>&from=<u32>` returns `application/octet-stream`:

  ```
  u32 day || u32 first_index || u32 count || u32 0 || count * 8 bytes of tags
  ```

  At most 65 536 tags per page. A day that is no longer kept (7 days by default) is 404.

- `GET /wake/v1/stream` is a WebSocket. The server sends a hello with a `pow` demand. The
  client answers with one text frame:

  ```json
  { "type": "navia/1.0/wake-subscribe", "challenge": "<echo>", "day": <u32>, "from": <u32>,
    "pow": { "n": <u64> } }
  ```

  The proof of work is that of 5.2 with the text `wake` in place of the DID (18 bits by
  default). The server then sends pages in the format above as tags are appended.

A client computes the tags of all its mailboxes locally, and dials the link of a mailbox when
one of its tags appears.

### 5.12 Mailbox accounts

- A mailbox can be forwarded to by anyone but an organisation's thread, and forwards to any
  DID but an organisation's.
- A mailbox that is no longer used lapses and is swept with its slots.
- `navia/1.0/mailbox-close`, body `{"session"}`, ends the mailbox: its queue, binding and slots go,
  and the socket closes after the ACK.

### 5.13 Client build gate

`min_client` in the session is the lowest build the mediator serves for the client's
platform. A forward from a lower build is refused with `update_required`, and deliveries to
it are held. `recommended_client` and `latest_client` are advisory.

### 5.14 Closing an account

`navia/1.0/account-close` deletes a main account. The mediator has no index from an account to
the DIDs bound to it, so the client names them, a page at a time. The frame is a control frame
(5.5) from the socket's account DID, served to a main account on either listener. A socket of
another class gets the ACK of an unserved type and nothing is deleted. No feature names it.

```json
{ "id": "<uuid>", "type": "https://didcomm.org/navia/1.0/account-close",
  "from": "<account DID>", "to": ["<mediator DID>"],
  "body": { "session": "<nonce>", "dids": ["<DID>", …], "last": false } }
```

The body is exact:

- `session` is the nonce of 5.3.
- `dids` holds 0 to 64 strings, each at most 1024 bytes.
- `last` is required and a boolean.

Any other body is `invalid` and nothing is removed.

For each DID in `dids`, the mediator removes the binding if it names the socket's account. A DID
bound to another account, or to none, is skipped, and the answer is the same ACK.

- `"last": false`: the answer is an ACK and the socket stays.
- `"last": true`: after the page, the mediator removes the account's own binding, its queue
  (waiting messages) and call lane, its one-time and open slots, its invite prekeys, every push
  registration, the per-DID attributes (wake types and call verifiers), the organisation-account
  record and the device epoch. It answers ACK and closes the socket.

A store fault is `unavailable` with `retry_after_s`. Every step is idempotent, and the client
sends the page again under a new id. An account may send 200 frames an hour (`rate_limited`
beyond that); 5000 bindings need 79.

A client MUST:

- stop advertising DIDs before the first page, and mark the close as expected before the last page
  goes out, so that no reconnect binds a DID again;
- list each receive DID once, in pages of at most 64, and send the `last` page after them (it may
  hold none);
- erase local data only after the ACK of the `last` page, or when the user chooses to erase the
  phone only.

Mailboxes and whistle accounts are not closed by this frame. They are separate accounts, and
closing them in the same pass would tie them to the main account. Blobs, payment marks and
counters are not touched either. They lapse (whitepaper, section 4.9).

The mediator logs no DID, queue or id for this frame, and keeps no record that an account was
deleted; the one record of a closed DID is that of 5.15, which only a closing makes. Contacts
get no notice: a forward to a deleted DID is answered `gone` (5.6).

### 5.15 Closing a DID

A **closing** is a DID's own statement that it is closed for ever. The DID's `#key-1` signs it:

```
blob = "NYXC" || 0x01 || u16 len || DID || sig[64]
sig  = Ed25519(DID #key-1, "nyx-close/v1" || 0x00 || every byte before sig)
```

Integers are big-endian. The signature is checked as a strict Ed25519 signature under the key
the DID itself carries, so a verifier needs no stored state. A blob is refused when it is
truncated, has bytes left over, does not start with `NYXC` and the format byte `0x01`, or holds
anything but a well-formed `did:peer:2` of at most 1000 bytes without a fragment. A closing has
no expiry and no counter, and nothing takes it back. Whoever holds it can close that one DID
and do nothing else. Test vectors: `closing_kat.json` in navia
(`rust/navia-core/tests/fixtures`).

`navia/1.0/did-close` hands closings to the mediator. It is a control frame (5.5) from the
socket's account DID, served to a main account and to a mailbox on either listener (`close/1`).
A socket of another class gets the ACK of an unserved type and nothing is closed.

```json
{ "id": "<uuid>", "type": "https://didcomm.org/navia/1.0/did-close",
  "from": "<account DID>", "to": ["<mediator DID>"],
  "body": { "session": "<nonce>", "closings": ["<b64url blob>", …] } }
```

The body is exact: `session` is the nonce of 5.3 and `closings` holds 1 to 64 strings. The
closed DIDs need not have anything to do with the socket's account: the signature is the whole
authority. The answer gives one result for each closing, in order:

```json
{ "type": "navia/1.0/did-closed",
  "body": { "request_id": "<id>", "results": ["ok", "invalid", "later"], "retry_after_s": 1800 } }
```

| Result | Meaning |
|---|---|
| `ok` | the DID is closed; says nothing about whether it was bound |
| `invalid` | the entry is not a closing, or names an organisation's opener DID: nothing was done |
| `later` | there is no room for its record now: nothing was done; present it again after `retry_after_s` |

`retry_after_s` is in the body when a result is `later`. A store fault is `unavailable` with
`retry_after_s` for the whole frame; closing is idempotent, and the client sends the frame
again under a new id. An account may send 200 frames an hour (`rate_limited` beyond that).

A DID that is closed already is `ok` again without counting against any limit but that of the
frames. A client keeps its closings and may present them again later, on a slow timer, which
closes a DID again if the mediator's store was restored from before its record.

The records stay for ever, so new ones are limited, per hour: 2 000 from one account; of DIDs
the mediator holds nothing for, 500 from one IPv4 address or IPv6 /64, 2 000 from one IPv6 /48,
and 2 000 from the whole onion listener; and from 250 000 records on, none of such a DID is
taken. A DID the mediator holds something for is held to the account's limit alone.

For every closed DID the mediator first writes a record that it keeps for ever: a hash of the
DID and the signature. No account and no time is written in it, though records made together lie
together in the store. Then it removes what it holds for the DID: the binding; when the DID is
an account, what the `last` page of 5.14 removes; when it is a mailbox, what `mailbox-close`
removes. It ends the DID's socket; a socket the DID holds on another instance of the mediator
is closed with 4002 at its next ping. From then on:

| Request that names the closed DID | Answer |
|---|---|
| AUTH as it | the `closed` frame with the closing, then close 4002 (5.2) |
| an advertise of it, from any account | `gone` |
| a forward to it | `gone` with `"closed": true` |
| a call relay to it | `not_callable` |

## 6. Contact establishment

Two people become contacts by passing an invite from one to the other: a QR code scanned in
person, a link that carries the same payload, or a one-time word code read aloud or typed.
There is no directory of users and no search.

### 6.1 Invite code (QR and link)

The inviter:

1. mints a fresh DID and advertises it with class `connection`;
2. mints a bundle for it (4.1) and stores its ML-KEM key with `prekey-put` (5.8);
3. draws a nonce of 16 random bytes and a 32-byte **pair secret** (6.4);
4. publishes the recognition tags of its chats as an open slot (6.4);
5. shows this JSON as a QR code:

```json
{ "did": "<invite DID>", "nonce": "<32 lowercase hex chars>",
  "name": "<display name, 1 to 64 characters>",
  "rk": { "ik": "<b64url 32>", "otk": "<b64url 32>", "caps": 0,
          "kh": "<b64url SHA-256 of the ML-KEM key>" } }
```

The QR code uses error correction level L and a quiet zone of 4 modules.

A **link invite** is the same JSON, `b64url`-encoded, in the fragment of an HTTPS link on the
Nyx invite host, path `/i`. The fragment is at most 4096 characters; a real invite is about
890. The payload is in the fragment so that it is never sent to the host. A query string is
ignored.

A reader MUST check every field before it acts: `did` is a `did:peer:2` DID (2.1), `nonce` is
32 hex characters, `name` is not blank and at most 64 characters, and `rk` decodes to two
32-byte keys, a capability byte and a 32-byte fingerprint.

An invite is single use. The nonce and the one-time keys are spent by the first accept, and
the inviter refuses a second sender for the same code. A pending invite lapses after 24
hours.

### 6.2 Accepting

The scanner:

1. reads the invite's open slot and looks for an existing chat with the inviter (6.4). On a
   match it opens that chat and sends nothing at all;
2. mints a fresh pairwise DID and advertises it;
3. sends `prekey-get` for the invite DID and checks `SHA-256(kem) == kh`;
4. starts a session from `{ik, otk, kem, caps}` (4.2);
5. sends `navia/1.0/invite` as the first ratchet message, a pre-key message:

```json
{ "nonce": "<from the code>", "ime": "<scanner's display name>" }
```

The inviter opens the pre-key message, checks that `nonce` is the one of the pending invite
on that DID, and answers in the new session with `navia/1.0/invite-accept`:

```json
{ "nonce": "<same>", "ime": "<inviter's display name>",
  "shown": true, "pair": "<b64url 32 bytes>", "known": "<b64url 3072 bytes>" }
```

- `pair` is the pair secret of the invite. Both ends keep it with the chat.
- `shown` is present, and true, only when the code never left the screen it was shown on. It
  tells the scanner that a camera scan of this code happened in front of the inviter's device
  (6.6).
- `known` is present only in the answer to a word code (6.3).

The invite DID becomes the inviter's pairwise DID for this contact. Its later advertises use
class `chat`. Display names longer than 64 characters are cut by the receiver.

### 6.3 Word codes

A word code is an invite that can be read aloud. It is 88 bits, shown as 8 words or 18
letters, and it locates and opens a one-time slot at the mediator (5.7) that holds the
invite.

**Payload.** The owner mints the invite as in 6.1 (steps 1 and 3, and a bundle) and builds:

```json
{ "did": "<invite DID>", "nonce": "<32 hex>",
  "rk": { "ik", "otk", "caps", "kh" }, "kem": "<b64url 1184 bytes>",
  "s": "<b64url 16 random bytes>" }
```

There is no `name`. A word-code invite uses neither `prekey-put` nor `prekey-get`.

```
plain = u16(len(payload)) || payload || 0x00 * (3070 - len(payload))        3072 bytes

c     = Argon2id(SHA-256("nyx-code/1 commit" || plain), salt = "nyx-code/1/commit")[0..10]
chk   = SHA-256("nyx-code/1 check" || c)[0]
code  = c || chk                                                            88 bits

prk   = Argon2id(c, salt = "nyx-code/1/locate")
id    = HMAC-SHA-256(prk, "id")[0..16]
key   = HMAC-SHA-256(prk, "key")
blob  = nonce (12) || AES-256-GCM(key, nonce, plain, aad = id)              3100 bytes
```

Argon2id is version 0x13 with m = 65 536 KiB, t = 3, p = 1 and 32 bytes of output. The owner
stores `b64url(blob)` with `slot-put` under `id` for 24 hours.

**Shown forms.** The 88 bits are read most significant bit first:

- 8 words of 11 bits each, from the BIP-39 English list (word index = the 11-bit value);
- or 18 characters of 5 bits each in Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`),
  shown as `XXXXXX-XXXXXX-XXXXXX`. The last two bits are padding and MUST be zero.

A reader SHOULD accept any case, `O` for `0`, `I` and `L` for `1`, and words given by their
first four letters. It MUST refuse a code whose check byte is wrong.

**Request.** The requester:

1. parses the code, derives `prk`, `id` and `key`;
2. sends `slot-take` with `id` and a random 16-byte `claim`, which it keeps to retry;
3. opens the blob with `key` and `aad = id`;
4. recomputes `c` from `plain` and MUST stop if it differs from the code, before it uses any
   field of the payload;
5. checks `SHA-256(kem) == kh`, mints a pairwise DID, advertises it, starts a session and
   sends `navia/1.0/invite`:

```json
{ "nonce": "<from the payload>", "ime": "<requester's display name>", "note": "<optional, at most 140 code points>" }
```

The owner's device shows a pending request with the name and the note. Nothing is sent until
the owner decides:

- **Accept**: `invite-accept` as in 6.2, with `pair` and with `known` (6.4).
- **Decline**: nothing is sent, ever. The requester cannot tell a decline from an owner who
  has not looked.

Rules:

- The first requester wins. A second requester, and any request for a declined code, is
  dropped silently.
- The owner can answer a request for 7 days after the code expired.
- A device holds at most 16 live codes; a new one beyond that first revokes the oldest that
  nobody requested. Revoking a code drops its slot and closes its DID.
- An owner retries an `invite-accept` that the mediator did not acknowledge for up to 30 days
  from the accept.

The mediator sees a 16-byte id and a 3100-byte ciphertext. The id is a memory-hard hash of
the code, so the mediator cannot enumerate codes cheaply, but a code is 80 bits of commitment
and its security rests on being used once and soon.

### 6.4 Recognising an existing contact

Scanning the code of someone who is already a contact must not make a second chat, and must
not tell the owner who scanned. Every chat made from a code holds the 32-byte pair secret of
that code. The secret is never in the code itself: it travels once, inside the ratchet, in the
`invite-accept`.

```
tag = HMAC-SHA-256(pair, "nyx-known/3" || 0x00 || code_did || 0x00 || nonce)[0..6]
```

`code_did` and `nonce` are those of the new code, as UTF-8. A **set** is always 512 tags of 6
bytes (3072 bytes): the tags of the owner's kept chats, shuffled in with random ones. Its
size says neither how many chats the owner has nor whether it has any.

**QR and link invites** publish the set as an open slot:

```
k    = SHA-256("nyx-known/3 locate" || 0x00 || code_did || 0x00 || nonce)
id   = HMAC-SHA-256(k, "id")[0..16]
key  = HMAC-SHA-256(k, "key")
blob = nonce (12) || AES-256-GCM(key, nonce, set, aad = id)        3100 bytes
```

stored with `slot-put` and `"open": true` for the lifetime of the code. The scanner reads it
with `slot-get`, opens it, and computes the tag under the pair secret of each of its own
chats. On a match it opens the existing chat and sends nothing: no advertise, no `invite`.

**Word codes** have no slot to read before the request. The set travels in `known` of the
`invite-accept`. After the accept, a requester that finds a match sends, in the chat that
stays, `navia/1.0/contact-merge`:

```json
{ "did_new_self": "<sender's DID in the new chat>", "did_new_peer": "<receiver's DID in the new chat>",
  "proof": "<b64url 32 bytes>" }
```

```
proof = HMAC-SHA-256(pair of the chat that stays, "nyx-merge/1" || 0x00 || did_new_self || 0x00 || did_new_peer)
```

Both ends fold the new chat into the old one. The receiver folds only on a valid proof and
only a chat that has exactly those two DIDs.

**What the pair secret proves.** Only that somebody has read the storage of one of the two
sides. Both ends hold it, it lies in the conversations of every backup of either, a device linked
by a main device before 1.0.2 was given it, and it never changes. It is good enough for folding two
chats that both work, where the frame also comes from the proven peer of the old chat. It is **not a
proof of identity**, and a client MUST NOT move an existing chat to other DIDs, or carry a
verification over, because of it.

**A chat without a session.** After a restore a chat has no session until the peer is heard from
(7.5). When the peer moved to another DID after the backup was made (2.5), it may never get one:
what the restored device sends goes to a DID nobody reads. From 1.0.2 a client leaves such a
chat out of its set, and does not recognise a code by it unless the contact is blocked. The invite is
then answered like a stranger's. Both people get a separate new chat that works, with a pair secret
and a verification of its own; the old chat stays as it is and can still be read. Nothing tells the
two people that it is the same contact.

One exception follows. A code scanned after a restore and before the peer has answered makes a new
chat even when the old one is about to work again, and both then stay. A restored device on 1.0
still opens its old chat when it scans, until it is updated.

### 6.5 Lifetimes

| Item | Value |
|---|---|
| Pending QR or link invite | 24 hours |
| Word code and its slot | 24 hours |
| Answering a word-code request | until 7 days after the code expired |
| Retrying an `invite-accept` the mediator did not acknowledge | 30 days from the accept |
| Invite ML-KEM key at the mediator | 26 hours |
| Live word codes per device | 16 |

### 6.6 Verification

The apps call contact verification the **security code**. It covers the two pairwise DIDs of
a direct chat. A DID string embeds its keys, so hashing the string binds them.

```
fp(did)  = SHA-256("NyxContact/v1" || 0x00 || did (UTF-8))
pair_fp  = SHA-256(lo || hi)        lo, hi = the two fp values in unsigned byte order
```

The displayed code is 60 decimal digits: the first 30 bytes of each `fp`, lower `fp` first,
as six 5-byte groups per side. Each group is read as a 40-bit unsigned integer, reduced
modulo 100 000 and printed as 5 digits. The two halves are kept apart on purpose: one hash
over the pair would be open to a collision search.

Both devices show the same digits when each holds the DID the other one uses for this
contact. Ways to set the verified mark:

- **Compare.** The two people compare the 60 digits over a channel they trust.
- **Link.** A verification link carries `b64url(0x01 || fp(mine) || fp(theirs))` in the
  fragment of an HTTPS link on the invite host, path `/v`. The receiver checks both halves
  against its own view. The order of the halves stops a device from verifying with its own
  link.
- **Scan in person.** After a camera scan of a code whose `invite-accept` said `shown`, the
  scanner MAY, on an explicit tap of the user, mark the chat verified and send
  `navia/1.0/contact-confirm`:

  ```json
  { "proof": "<b64url 32 bytes>" }
  ```
  ```
  proof = HMAC-SHA-256(key = nonce (UTF-8), "nyx-confirm/v1" || pair_fp || code_did (UTF-8))
  ```

  The receiver accepts it only for a code that it still shows and never exported as a link or
  an image, and then marks the chat verified on its side.

The verified mark is cleared when the peer's ratchet identity key changes (2.3).

## 7. Application frames

### 7.1 Catalogue

**Carried** says how a type travels: *ratchet* is an inner message (4.9); *bare* is a routed
frame without the ratchet; *call* is a direct frame in `call-relay`; *control* is a direct
frame between a client and the mediator. Bodies of ratchet types are JSON serialised into the
inner `body` string unless noted. `?` marks an optional member.

| Type | Carried | Body | Meaning |
|---|---|---|---|
| `https://example.org/protocols/basic/1.0/message` | ratchet | a plain string, or `{"text", "reply_to"?, "link_preview"?, "timer"?, "mentions"?}` (7.2) | a text message |
| `navia-media/1.0/attachment` | ratchet | 9.4 | a message with 1 to 10 attachments |
| `navia-media/1.0/fetch-status` | ratchet | `{"message", "items": [{"index", "status"}]}` | whistle threads only (11.4) |
| `navia/1.0/delivered` | ratchet | `{"ids": [<message id>, …]}` | the messages are stored on the sender's device (7.4) |
| `navia/1.0/reaction` | ratchet | `{"id", "from", "emoji"?, "at"}` | the sender's reaction to message `id` written by `from`. No `emoji` removes it |
| `navia/1.0/message-edit` | ratchet | `{"id", "at", "text", "link_preview"?, "mentions"?}` | new text of the sender's own message `id` |
| `navia/1.0/message-delete` | ratchet | `{"ids": […]}`, at most 100 | remove these messages of the sender |
| `navia/1.0/chat-delete` | ratchet | `{}` | direct chats: delete the conversation with the sender |
| `navia/1.0/chat-timer` | ratchet | `{"secs", "rev"}` | the disappearing-messages setting |
| `navia/1.0/pin` | ratchet | `{"id", "from", "pin", "until"?, "at"}` | pin or unpin message `id` written by `from` |
| `navia/1.0/profile` | ratchet | `{"name": {"rev", "value"}, "avatar": {"rev", "jpeg"}}` | the sender's name and picture for this contact or group |
| `navia/1.0/group-info` | ratchet | `{"group_id", "name": {…}, "avatar": {…}}` | the group's name and picture (section 8) |
| `navia/1.0/invite` | ratchet, pre-key | `{"nonce", "ime", "note"?}` | 6.2, 6.3 |
| `navia/1.0/invite-accept` | ratchet | `{"nonce", "ime", "shown"?, "pair"?, "known"?}` | 6.2 |
| `navia/1.0/contact-confirm` | ratchet | `{"proof"}` | 6.6 |
| `navia/1.0/contact-merge` | ratchet | `{"did_new_self", "did_new_peer", "proof"}` | 6.4 |
| `navia/1.0/did-rebind` | ratchet | `{"did", "rk"}` | 2.5 |
| `navia/1.0/devices` | ratchet, quiet | `{"list", "bundles"}` | 7.6 |
| `navia/1.0/spare` | ratchet, quiet | `{"otk", "kem", "caps"}` | 7.6 |
| `navia/1.0/link`, `navia/1.0/link-accept` | ratchet, first frames of a link pair | `{"nonce", "name"}`; the answer adds `"platform"` and `"closings"?` | 7.6 |
| `navia/1.0/sync` | ratchet, link pair only | `{"items": [{"t", …}]}` | 7.7 |
| `navia/1.0/group-invite` | ratchet | section 8 | |
| `navia/1.0/group-invite-accept` | ratchet, pre-key | section 8 | |
| `navia/1.0/group-members` | ratchet | section 8 | the roster |
| `navia/1.0/group-leave` | ratchet | section 8 | |
| `navia/1.0/group-remove` | ratchet | section 8 | |
| `navia/1.0/gcall-ring-key`, `gcall-ring-key-device` | ratchet, quiet | `{"group_id", "key", "n"}` | the key that lets a member ring this device for a group call. The main device sends the first type and a linked device the second. The receiver files it under the device it came from, takes the first type from a main device alone, and takes only a higher `n` |
| `navia-ratchet/1.0/msg` | routed | `{"v": 1, "ct"}` | the container of every ratchet type (4.9) |
| `navia-ratchet/1.0/init` | bare | bundle, `reason`, `have_until`? | 4.10 |
| `navia-ratchet/1.0/hello` | ratchet | empty | carries a pre-key message when there is nothing to say |
| `navia-whistle/2.0/open` | bare | `{"org_id", "nonce", "protocol"}` | 11.3 |
| `navia-whistle/2.0/accept` | bare | 11.3 | |
| `navia-whistle/2.0/busy` | bare | `{"org_id", "nonce", "retry_after_s"}` | 11.3 |
| `navia-whistle/2.0/thread-rebind` | ratchet | `{"thread_did", "rk"}` | 11.4 |
| `navia-whistle/1.0/close` | ratchet, or bare from an opener DID | `{"thread_id"?, "reason", "note"?}` | 11.4 |
| `navia-whistle/1.0/erase` | bare | `{}` | 11.4 |
| `navia-call/1.0/offer`, `answer`, `renegotiate` | call | 10.4 | |
| `navia-call/1.0/ice` | call | 10.4 | |
| `navia-call/1.0/end` | call | 10.4 | |
| `navia-call/1.0/ringing` | call | reserved; not sent | 10.4 |
| `routing/2.0/forward` | to the mediator | `{"next"}` and one attachment | 3.5 |
| `navia/1.0/hello` | plaintext, from the mediator | `challenge`, `pow`? | 5.2 |
| `navia/1.0/auth` | control | 5.2; as an advertise 5.4 | |
| `navia/1.0/ack`, `navia/1.0/nack` | control | `ids`; `code`, `retry_after_s`? | 5.5, 5.6 |
| `navia/1.0/push-register`, `push-unregister` | control | 5.9 | |
| `navia/1.0/prekey-put`, `prekey-get`, `prekey` | control | 5.8 | |
| `navia/1.0/slot-put`, `slot-take`, `slot-get`, `slot-peek`, `slot-drop`, `slot` | control | 5.7 | |
| `navia/1.0/fund`, `funded` | control | 5.10 | |
| `navia/1.0/mailbox-close` | control | `{"session"}` | 5.12 |
| `navia/1.0/account-close` | control | `{"session", "dids", "last"}` | 5.14 |
| `navia/1.0/did-close`, `did-closed` | control | `{"session", "closings"}`; `{"request_id", "results"}` | 5.15 |
| `navia/1.0/closed` | plaintext, from the mediator | `closing` | 5.2, 5.15 |
| `navia/1.0/wake-subscribe` | plaintext, on the wake stream | 5.11 | |
| `navia/1.0/blob-upload`, `blob-upload-grant`, `blob-download`, `blob-download-grant`, `blob-delete`, `blob-deleted` | control | 9.3 | |
| `navia/1.0/call-relay` | control | `{"session", "next", "auth", "ttl_s", "wake"?, "json"}` | 10.2 |
| `navia/1.0/call-auth` | control | `{"session", "call_auth"}` | 10.2 |
| `navia/1.0/ice-servers-request`, `ice-servers`, `ice-servers-release` | control | 10.3 | |

There is no typing indicator, no online status and no read receipt.

### 7.2 Body members

**Text.** The body is either the text itself, or a JSON object when the message has more than
text:

```json
{ "text": "…",
  "reply_to": { "id": "<message id>", "from": "<author DID>", "kind": "text" | "image" | "voice" | "file", "text": "<snippet>" },
  "link_preview": { "url": "https://…", "title": "…", "description": "…", "thumb": "<b64 JPEG>" },
  "timer": { "secs": <n>, "rev": <n> },
  "mentions": [ { "start": <n>, "len": <n>, "did": "<DID>" } ] }
```

| Member | Rules |
|---|---|
| text | at most 196 608 bytes of UTF-8; U+0000 is removed |
| `reply_to` | `text` at most 160 code points; `from` at most 2048 bytes; an unknown `kind` reads as `text` |
| `link_preview` | `url` is `https` and at most 2048 characters; `title` at most 200 code points; `description` at most 300; `thumb` a JPEG of at most 32 768 bytes |
| `mentions` | at most 20; `start` and `len` are UTF-16 offsets into `text`; `len` 2 to 129 |
| `timer` | the chat's disappearing-messages setting as the sender knows it, and this message's own lifetime |

**`from` in `reaction`, `pin` and `reply_to`** is the DID of the author of the message that is
pointed at. A message is identified by (author DID, id).

**Counters.** `at` in `reaction`, `pin` and `message-edit` is a counter of the sender in
milliseconds. A receiver applies a frame only if its `at` is higher than the one it holds for
the same target and sender. `rev` in `chat-timer`, `profile` and `group-info` is a revision:
a receiver applies a value only if its `rev` is higher than the one it holds.

| Type | Rules |
|---|---|
| `reaction` | `emoji` is at most 12 code points and 48 bytes, from emoji code points only |
| `pin` | `until` is a time in ms, 0 for no end, and is sent only with `"pin": true` |
| `chat-timer` | `secs` is 0 (off) or 30 to 2 419 200 (28 days). `rev` is 1 to 2^53 - 1; the setter sends the revision it knows plus one. A receiver refuses a `rev` more than 1024 above the one it holds |
| `profile`, `group-info` | `jpeg` is standard base64 of a JPEG of at most 32 768 bytes. A writer sets `rev = max(now in ms, stored rev + 1)` |
| `message-edit`, `message-delete` | apply only to messages stored under the proven sender |

Edits, deletions, timers and view-once are requests that a conforming client honours.
Nothing in the protocol can force a peer's device to forget.

### 7.3 Automatic frames

A frame that leaves without a user action tells an observer of the network, and the
mediator, that a device is running. Nyx therefore limits what leaves on its own.

- **`delivered` receipts never travel alone** in a contact chat or group. A client holds them
  in memory per (conversation, sender) and sends them right behind the user's next frame to
  that sender. They are dropped when the app locks or the process ends; a sender MUST NOT
  rely on a receipt arriving.
- **In a whistle thread** receipts are sent on their own, after a uniformly random hold of 2
  to 8 seconds.
- **Reactions, edits, deletions, pins, timers and `chat-delete`** are user actions. They are
  sent at once and retried up to 5 times.
- **`profile` and `group-info`** that follow a change the user made (a new name or picture, a
  group's new name or picture, or the unblocking of a contact) are held in the sender's durable
  outbox, with no time limit, until another frame to the same DID has been acknowledged by the
  mediator. They are then sent behind it. A recipient to whom the sender never sends another
  frame keeps the old name or picture. Holding changes timing only, not the wire format.
- **`devices`, `spare` and the ring keys** (`gcall-ring-key`, `gcall-ring-key-device`) are
  quiet control rows. They are held in the sender's durable outbox and sent behind the next frame
  that a person sent to the same root, like `profile`. A newer `devices` row replaces an older one
  still waiting. An account with one device sends no `devices` and no `spare` (7.6).
- **A `devices` row goes ahead of that frame in three cases**, all below the Maximum level and
  never for a chat on a mailbox. A linked device asks for it (`announce`, 7.7) when it is about
  to write to or call a contact that may not know it. Or a message of a contact names an older
  list (`dl`, 7.6) and reached the mediator within 10 seconds of the main device's clock: the
  list then goes right behind it, once for each recipient and list. Or a call `offer` less than
  10 seconds old arrives from a device of a contact that is still owed the list. Linking or
  removing a device sends nothing to any contact by itself, unless the person says that the
  removed device was lost or stolen (7.6).
- **`sync` items** leave behind a user frame or at connect. A `read` item never leaves alone
  (7.7).
- **Setup frames are not held.** These leave on their own and can wake a phone: the `profile`
  sent in the handshake with a new contact; the `group-info` sent to a new group member; `init`
  (4.10) and `hello`; history resends (7.5); rosters and their relays, `group-remove`,
  `group-leave` and invite answers (section 8); `contact-confirm` and `contact-merge` (6.4,
  6.6); and `did-rebind`.
- **`did-rebind`** is sent on the link of the new DID and MUST NOT ride behind a frame on
  another socket (2.5).

### 7.4 Receipts

`navia/1.0/delivered` tells the sender that messages were stored on the recipient's device:

```json
{ "ids": ["<message id>", …] }
```

A client sends it only after the message is persisted and never for a message it dropped. A
sender puts at most 64 ids in a frame; a receiver reads at most 256. Receipts are ratchet
messages, so a member who only reads still advances the ratchet when its receipts go out.

There is no read receipt.

### 7.5 History resend (`have_until`)

A device that restored a backup has its conversations and none of its sessions. It sends
`init` with reason `restored` (4.10) to every direct peer and group member, with
`have_until`: the time in milliseconds of the newest message it holds from that peer.

The peer that accepts such an `init` sends again, in the new session:

- with `have_until`: its own messages to that DID that are newer than `have_until`, whatever
  their delivery state;
- without `have_until`: its own messages that were sent after the last one the restorer is
  known to have received;
- in both cases only messages less than 30 days old, at most 500 per peer, and at most one
  resend per pair in 10 minutes.

A resent message carries its original `id`, and `sent_at` with the time it was first sent,
so the receiver deduplicates it and files it at the right place. An attachment message
resends its descriptor; the blobs are fetched again while the mediator still has them.

A peer also owes a resend after an `init` with reason `failed` that brings the identity key
it already holds: the frames that did not decrypt were lost.

### 7.6 Devices

**Device list.** The root signs the list of its linked devices with its own Ed25519 key
(`#key-1`). The list names the linked devices only: the root is always a device.

```
blob = "NYXD" || 0x01 || u32 version || u16 len || root DID
       || u8 n || n x (u16 len || device DID || ik[32]) || sig[64]
sig  = Ed25519(root #key-1, "nyx-devices/v1" || 0x00 || every byte before sig)
tag  = SHA-256(blob)[0..8]
```

Integers are big-endian. `n` is 0 to 4. `ik` is the device's ratchet identity key (2.3). The
signature is checked as a strict Ed25519 signature. A blob is refused when it is truncated,
has bytes after the last device, does not start with `NYXD` and the format byte `0x01`, names
five or more devices, holds a DID that is empty, over 2048 bytes, without a method or with a
fragment, or lists the root or a device twice. Test vectors: `devices_kat.json` in navia
(`rust/navia-core/tests/fixtures`).

**Versions.** A new version is the maximum of the main device's own last version for this root
and every version a linked device reports as known, plus a random step of at least 1, so a list
that a linked device already carried in band (below) is never overtaken by an equal or lower
one. Each root starts at a random version in [1, 2^24] and steps by a random amount in
[1, 2^16], drawn per root, so contacts cannot correlate version numbers. navia core has
`initial_version` and `next_version` (`core::devices`) for this. Each takes a random `u32` from
the caller and maps it exactly into its range; `next_version` refuses a result above
`u32::MAX`.

A receiver applies a list only when all of these hold:

- the root is a DID it has pinned for this contact or group member;
- the signature verifies under the root's `#key-1`;
- `version` is higher than the one it stores for this root;
- every device DID is well formed, is used by no other conversation on this device, and is not
  in the root's retired set.

It then pins each `ik` from the list, not from first use, and shows no event and sends no
notification. A device that is in the stored list and not in the new one is **removed**: its
sessions are dropped and its DID is kept in a retired set, so a later frame from it is dropped
and no roster brings it back.

A device DID that a peer first learned from a `devices` row is **provisional**. An in-band list
(below) that the device DID itself sends wins a conflict with it. The core checks the signature
and the root (`verify_device_list` takes `expected_root` and refuses any other root); the pins
and the claim logic belong to the caller, because the core stores none.

**How a peer learns a list.** There are two ways. A list waits for a frame that leaves anyway,
except in the cases of 7.3.

- `navia/1.0/devices`, inner, sent by the main device to each device of each peer, quiet (7.3):

  ```json
  { "list": "<b64url blob>",
    "bundles": [ { "owner": "<new device DID>", "otk": "<b64url 32>", "kem": "<b64url 1184>", "caps": 0 } ] }
  ```

  `owner` is the device DID that the bundle belongs to; `device-keys` (7.7) uses the same
  member. A bundle lets the recipient start a session to a device that the list adds. It carries no `ik`,
  because the list does.
- **In band.** The first pre-key message of a linked device carries the list in the outer body of
  `navia-ratchet/1.0/msg`: `{"v": 1, "ct": "<b64>", "devices": "<b64url blob>"}`. The receiver
  verifies and applies it before it opens `ct`, and only when the pre-key message names the one-time key of the spare bundle (below) that the receiver last parked with that root and that is still unused. Otherwise the list is ignored: a pre-key message from an unknown DID is then dropped, and one from a listed device is opened as usual.

**List generation.** The lists of a root belong to one ratchet identity key of that root (2.3). When a receiver accepts an `init` (4.10) from a root with an identity key that differs from the pinned one, it starts a new generation in the same transaction. It forgets the stored list and its version, deletes the spare it parked with that root and the spare it holds from that root, and applies the list in the `devices` member of the `init` under the rules above, with two differences: there is no stored version to exceed, and a device in the retired set is left out instead of refusing the list. Every device of the old list that the new one does not name is removed. An `init` without `devices`, or with a list that does not verify, leaves the root with no linked device. The receiver then parks a new spare in the new session. An `init` that brings the pinned identity key changes no list, whatever it carries.

**Spare bundles.** There is no prekey server for a chat, and an `init` (4.10) is a frame that
travels alone. Each device therefore parks one unused bundle with every other root of each of its
conversations, as `navia/1.0/spare` (`{"otk", "kem", "caps"}`, quiet). The main device hands the
spares it holds to a device it links, and that device starts its sessions from them. A spare that
was consumed is replaced behind the sender's next frame. With no spare left, the `init` of 4.10
applies on the first real send.

**A contact that does not know a linked device yet.** The device sends a contact that it has not
heard from, by a frame or an `init`, no `init` and no call until the main device has announced
the chat (`announce`, 7.7). It asks when a message waits for a session, when a call is placed,
before it joins a group call and before the start of a call it made leaves. A call waits 3
seconds for the answer. What waits is asked for again after a pause that grows from 30 seconds to
15 minutes, and at the next connect; a message that waits looks unsent.

**`dl` and stale senders.** A sender puts the tag of the list it used into every inner message
(4.9). On a mismatch or a missing `dl` the main device of the recipient relays the message to the
devices the sender missed (`sync recv`, 7.7) and owes the sender the list as a quiet `devices`
row. A linked device relays nothing. The relayed and the direct copy have the same `id` and make
one message. Below the Maximum level the owed list leaves at once when the sender is online (7.3);
at the Maximum level it waits for a frame of that chat.

**Removing a device.** The main device signs the next version without the device and drops its
sessions with the device's DIDs. The removal is stored whole, in one write, before anything is
sent. The new lists are quiet: each goes behind the next frame to its contact, or ahead of it in
the cases of 7.3, so two contacts do not see the change at the same moment. Removal is therefore
not instant: a contact that the main device never writes to keeps sending to the removed device
until it gets the new list, or learns that the device's DID is closed (below). The person may say,
at the removal or later, that the device was lost or stolen. Then every contact is owed the list at
once, which can wake its phone, and a chat on a mailbox gets it at that mailbox's next turn. The
main device tells the removed device with `sync unlink` (7.7), owed over the link pair until the
mediator takes it; the device closes its own accounts (5.14) and wipes its data. Removal stops new
messages to the device. It cannot erase what the device already holds.

**A move to the Maximum level.** A device linked below that level has a link pair that is no
mailbox. When the account moves to Maximum, the main device asks the person first and then
removes such a device. It can be linked again after the move.

**Closings of a linked device.** A linked device says in its `link-accept` that it gives closings
(`"closings": true`). It signs the closing (5.15) of every DID it mints and gives it to the main
device: for a device DID in the member `close` of its `device-keys` item, for its account DID and
its link DID in a `closings` item (7.7). The main device checks each closing against the DID it was
given for, keeps it in its encrypted database and never exports it, neither in a backup nor in the
link snapshot. It never signs one for a DID of its own. A device that gives closings gives one with
every DID: the main device refuses keys of it without a valid `close` and lists no such DID. When
the main device holds no closing for a DID of a linked device, it asks with `closings-want`, at
most once a day.

Removing a device also presents its closings to the mediator (`did-close`, 5.15), each **only on
the socket that already forwards to that DID**. The account DID of the removed device goes after
the others and never alone. Below the Maximum level the socket is the main account's, for a link
DID that is a mailbox too. At the Maximum level a DID that is a mailbox (2.4) is closed on that
chat's own mailbox link, never on the main socket, and only when the person says the device was
lost or stolen; the mailboxes are taken one at a time, 30 to 90 seconds apart, so that the mediator
does not learn from one event that they are one person's. There the account DID goes only where
another DID of the device goes on the main socket too, so the account of a device whose DIDs are
all mailboxes stays open until the level is lowered. A closing the mediator did not take stays
owed. One answered `ok` or `invalid` is kept and presented again about a week later.

A removed device that connects afterwards gets `closed` (5.2). When the closing is for the DID it
has just authenticated as, it wipes its data as for `unlink`. The mediator cannot make it wipe
otherwise: only the main device was ever given that signature.

**A closed device of a contact.** A `gone` with `closed` for a device DID of a peer says that the
device was cut off. The sender stops using it: it is sent nothing and its frames and call signals
are dropped. This lasts until a list of that root is applied. The DID is not retired by it, so
that list is not refused for naming it. While a device stands as closed, a message to its root
carries no `dl`, which makes the root owe its list again, and that list is applied even at the
version already held.

**Link code.** A device that wants to join shows this JSON as a QR code:

```json
{ "v": 1, "kind": "link", "did": "<link DID>", "nonce": "<32 lowercase hex chars>",
  "level": "<privacy level>", "platform": "<platform>",
  "rk": { "ik": "<b64url 32>", "otk": "<b64url 32>", "caps": 0, "kh": "<b64url 32>" } }
```

It is valid for 10 minutes. `rk` is the short bundle of 4.1, and the ML-KEM key is stored with
`prekey-put` (5.8) as for an invite. Only the screen that links a device reads `kind: link`: the
invite scanner and invite links refuse it. The main device refuses a `level` below the account's
and a fifth linked device, and asks for the PIN before it acts. It then starts a session to the
link DID and sends `navia/1.0/link` (`{"nonce", "name"}`) as the first frame; the new device
answers with `navia/1.0/link-accept` (`{"nonce", "name", "platform", "closings": true}`).

**Losing the main device.** A restore on a new phone (12) moves the main role, and the old phone keeps the root keys. The restored main device has new ratchet identity keys. Its `restored` `init` goes to every peer root and to every listed device of every peer, with the root's list in `devices`, and each device that accepts it starts a new list generation. From then on the old phone cannot change the list at that device silently: its sessions with the root are gone, the spares it holds are void, and a root signature alone applies no list. It can still send an `init` of its own. The peer reports that as a new device and clears the verified mark, as for an account with one device (2.3), and the owner's device answers the frames it can no longer read with an `init` and takes the root back. Until a peer device has accepted the restored `init`, the old phone still acts as the main device towards it. This is the same at every privacy level, and no `did-rebind` is run for it.

A linked device that sees a changed identity key of the main device on the link pair treats it as "main device replaced". It drops every sync item from that session, including `unlink` and `account-delete`, and accepts nothing from the link pair until the user confirms on that device.

**What a peer learns.** The number of devices in that one chat, their DIDs, and roughly when the
number changed. It learns no device name or platform. Lists differ per contact, so two contacts
cannot compare them.

### 7.7 Sync

`navia/1.0/sync` travels between two own devices over their link pair and nowhere else. A link
pair is a pair of link DIDs (2.2) that never wake: both are advertised with `class: chat` and
`"wake": []`. The body is `{"items": [{"t": "<kind>", …}]}`, at most 256 items. Every item is
idempotent and waits in a durable per-device outbox. Items leave behind a user frame or at
connect; an `ask`, its `answer` and a call word (`gcall-handled`) leave at once, and a report of a
mailbox keeps times of its own (below). Fixtures: `sync_v1.json` in navia.

| `t` | From | Body besides `t` | Rule |
|---|---|---|---|
| `sent` | any | `conv`, `inner`, `sent_at`? | a message, attachment, reaction, edit, delete for everyone, pin, `chat-timer`, `chat-delete`, group action or `gcall-start` that this device sent, after the first peer ACK. Applied by the normal inbound handler with the account's own root as sender: no unread, no notification, no receipt. `sent_at` is the time in ms the message left the device, from which a disappearing timer runs. The `inner` type `navia/1.0/gcall-handled` is a call word (below) |
| `recv` | main | `conv`, `from`, `received_at`, `inner` | main device only: a message a stale sender did not fan out. Deduplicated on (root, `id`) |
| `read` | any | `conv`, `until`, `ids`? | clears unread and notifications up to `until`. A disappearing timer that starts at read starts at `until`. `ids` names what was read, newest last: at most 500 message ids and 24 KiB of JSON for the item, left out when they do not fit. **Never sent alone** |
| `conv` | any | `conv`, `rev`, … | `mute_until`, `pinned`, `archived`, `blocked`, `nickname`?, `share_avatar`?, `unread`?. The highest `rev` wins. On a mute or block each device re-advertises its own device DID. `share_avatar` is sent only as `false`, our picture switched off for this contact; no item switches it on. `unread` says that the chat was just marked unread by hand, or that the mark was taken off |
| `local-delete` | any | `conv`, `ids` | delete for me |
| `settings` | any | `rev`, `name`?, `name_rev`?, `level`?, `holds_unmoved`? | profile name, privacy level, defaults. `name_rev` is the profile revision of `name` and goes only with it. Only the device where the change was made owes `profile` to peers. A device never runs below the account's level. `holds_unmoved` comes only from the main device and only as `true`: at the Maximum level it keeps the report of a chat it has not moved to a mailbox yet (below) |
| `picture` | any | `conv`?, `rev`, `jpeg`? | the account's own profile picture, or with `conv` the one chosen for that contact. `jpeg` is base64 of at most 32 768 bytes of JPEG; without it the picture is removed |
| `contact`, `device-keys`, `lists` | `contact`: any; `device-keys`: linked, to main; `lists`: main | `rows`; `root`, `did`, `ik`, `bundles`, `close`, `mailbox`?, `pad`?; `lists` | a new conversation or group and the keys and lists of linking (below). `close` is the b64url closing of `did` (7.6). `mailbox` is `true` when `did` is a mailbox. `pad` is filler in a report of a mailbox (below) |
| `closings-want` | main | none | asks a linked device for its closings |
| `closings` | linked, to main | `account`, `link`, `rows` | the b64url closings (7.6) of the device's account DID, of its link DID of this pair and, in `rows`, of at most 64 of its device DIDs. A device with more sends more items. The answer to `closings-want` covers every DID it has. At the Maximum level an item that names a mailbox is filled with a member `pad` (a string of `0`) until its JSON is 32,768 bytes long |
| `snapshot` | main | `id`, `seq`, `last`, `data` | a chunk of at most 32 KiB of the link archive. The data crosses three base64 layers (`data`, the inner message, the sealed frame), about 2.4 times in all: 32 KiB becomes about 78 KB, while 64 KiB (about 155 KB, more after padding to a size class and the forward wrapper) would sit too close to the 262,144-byte onion limit |
| `ask`, `answer` | `ask`: linked, to main; `answer`: main | `id`, `op`, `args`; `id`, `ok`, `result` | a linked device asks the main device to do what it cannot do itself (below). On failure `ok` is false and `result` is `{"error"}` |
| `tokens`, `ring` | main | `epoch`, `tokens`; `callee`, `token` | the main device gives its payment tokens (13) and call ring tokens (10.1) to linked devices |
| `unlink`, `account-delete` | main | none | the device wipes and closes its own accounts; or the account is deleted, and a device that is offline does so when it next connects |
| `left` | linked, to main | none | the linked device left of its own accord; the main device removes it from the lists |

**Asks.** The `op` of an `ask` and its members:

| `op` | `args` | `result` |
|---|---|---|
| `show-code` | `{}` | `{"code"}` |
| `take-code` | `{"code"}` | `{"conv"}` |
| `create-group` | `{"name", "members": [<contact DID>], "at"?}` | `{"group_id"}` |
| `invite-group` | `{"group_id", "members": [<contact DID>], "at"}` | `{}` |
| `accept-group` | `{"group_id", "group"?, "inviter"?}` | `{}` |
| `history` | `{}` | `{"qr"}`: the code of a device transfer (12.2) |
| `announce` | `{"conv", "at"}` | `{"announced": <conv>, "owed"?: [<DID>]}` |

A `<contact DID>` is the contact's DID in our chat with them. `members` holds at most 100, and one
that cannot be invited is skipped. `group` and `inviter` are the group id and the inviter's group
DID of the invite that is accepted; `group_id` is the id of the asking device's row of that
invite. The main device takes its own invite with that `group` and `inviter`, and answers done
when it is already a member. `at` is the time of the request in milliseconds: the main device
refuses with `stale` when it is more than 10 minutes from its own clock, since a request can wait
hours for it. A `create-group` without `at` is served without that check.

The `code` of `take-code` is a word code, or the text of a contact's QR code or invite link; the
main device tells them apart by format (the text of a QR code is JSON, a link is an invite link,
anything else is read as words). For a QR code or link the main device checks it as it would one
it scanned itself, looks for a chat with its owner, mints the receive DID, writes the PENDING
conversation (named as the code names the contact), sends AUTH and the INVITE and answers
`{"conv"}`, the id of that conversation. It asks nobody to name the contact, and a chat made this
way cannot be verified in person. The new conversation reaches every other linked device in a
`contact` item.

`announce` asks the main device to send the device lists still queued for a chat (7.3). It makes
nothing new, and one ask per chat runs at a time. `owed` names recipients whose list cannot leave
yet. A `stale` answer to it carries the main device's time in `now`. The asking device takes an
answer with `announced` also when it no longer waits for it.

The errors are `failed`, `unsupported`, `invalid` (not a contact code), `known` (a chat with its
owner exists; nothing is sent), `main-only` and `stale`. At the Maximum level the main device
answers `show-code`, `take-code`, `create-group`, `invite-group` and `accept-group` with
`main-only`: each makes something under one of its DIDs right after a frame on the link pair, and
the two together would tie them for the mediator. A linked device does not send these while the
last `level` of the main device is Maximum. `announce` is `main-only` at Maximum and for a chat
on a mailbox.

**Call words.** `gcall-handled` tells the account's other devices that a ring was declined, or a
group call joined, on this one. Its `inner` body is `{"group_id", "call_id", "how": "joined" |
"declined"}` for a group call and `{"call_id", "how": "declined"}` for a one-to-one call. It is
queued only at the Standard level, while no change of level is under way, while neither the chat
DID nor the device's own DID is a mailbox, with the app unlocked and for a call started at most 45
seconds earlier. The main device applies it and passes it to the other linked devices. It is
dropped while Tor is in use.

**Passing on.** Linked devices have no pair with each other. The main device applies what one of
them sent and queues it for the others. A copy that waits for a linked device is kept for at most
30 days, and at most 2 000 passed-on items wait for one device; at the Maximum level one chat holds
at most 1 000 of them and 2 MiB.

**The `contact` item.** `{"t": "contact", "rows": [<row>]}` holds 1 to 16 rows, one per new
conversation. A row is `{"conv", "kind", "name", "data"?}`: `conv` is the conversation id,
`kind` is `"direct"` or `"group"`, `name` is its display name (an empty string when it has none)
and `data` is an array of at most 8 rows records of the archive (12.1), `{"t": <table>, "rows":
[{<column>: <value>}]}`, with the column names and value encoding of the archive. The tables are
`conversations` (exactly one row, with `id` equal to `conv` and `type` `DIRECT` or `GROUP` to
match `kind`), `contacts` (a direct chat only, at most one row), `group_members` (a group only,
every `group_id` equal to `conv`) and `conversation_avatars` (every `conversation_id` equal to
`conv`); each table appears at most once. The writer blanks what is a secret or per device in the
`conversations` row: the pairing secret, the scan nonce and intake, the draft and the unread
counters. A receiver that already has a conversation with that id skips the row; it files the
others whole or not at all, and drops a row whose records are not exactly these.

**Who may send what.** Only the main device sends `lists`, `snapshot`, `tokens`, `ring`, `answer`,
`recv`, `unlink`, `account-delete` and `closings-want`. Only a linked device sends `device-keys`,
`closings`, `ask` and `left`, and only to the main device. A `settings` item can never lower `level` below the account's. A receiver drops
any item from a device that may not send it. navia core does not parse sync items, so the apps
enforce this. In `device-keys`, `root` is the root the device is named under and `did` is the
device's own DID for that root; each bundle's `owner` is its owner DID.

**Reports of a mailbox.** A `device-keys` item made at the Maximum level, or naming a mailbox, is
filled with `pad`, a string of `0`, until its JSON is 32 768 bytes long, so that its size does not
tell the size of a group; a large group still takes several items. Each such item leaves from 3
to 24 hours after it was queued, one at a time in a random order, with 6 to 18 hours to the next
one on that pair, on a link the device dialled by its own schedule and in a frame of its own. One
that is 3 to 5 days late goes on the next link.

**Linking, in order.** (1) The new device mints its link DID and shows the link code (7.6). (2)
The main device sends `link`, then the snapshot: the backup archive of 12.1 under a link scope,
with every table except messages and attachments, **no secret at all**, plus the device lists,
the device table and the own-device table. The pair secret of a chat (6.4) is blank in it: only the
main device shows and scans codes. (3) Below the Maximum level the new device mints one DID and
one ratchet account per conversation and group, most recent first and at most 400 a day (the
mediator allows 500 new bindings a day), advertises them and answers with `device-keys`. At the
Maximum level it mints none for a chat that existed at the link: it makes a mailbox only for a chat
made after, one at a time with random gaps (2.4). (4) The main device signs version v + 1 per root,
sends `lists` with the peers' spares, ring tokens and a share of its payment tokens, and queues the
quiet `devices` rows. Until a contact has the list, the new device gets what that contact sends
through the `recv` relay. (5) The new device asks for the message history (`history`). At the
Standard level it asks by itself until it has it; with Tor for all chats or at Maximum, when the
person asks, or opens the setup screen that waits for it. The `qr` of the answer starts a device
transfer over the local network (12.2); it came over the link pair, so no digits are compared.

**A chat set up on request.** At the Maximum level a linked device whose link pair is a mailbox,
and whose main device has sent `holds_unmoved`, lets the person ask for one chat that is not set
up there, after a warning. The device makes that chat's mailbox, reports it and opens it without
the waits above, so the mediator can tell that the chats asked for belong to one person, and
probably those the device set up by itself. Such a report is filled but keeps none of the times.
The main device keeps a report that says `mailbox` for a chat it has not moved to a mailbox yet,
and takes it once it has.

**What stays per device:** ratchet sessions, push registration, PIN, duress PIN, hidden chats,
notification settings, drafts, scheduled sends and whistles. Receipts go only to the device that
sent the message. A device resends after a peer's `init` with reason `restored` (7.5) only what
it wrote itself.

## 8. Groups

A group has no group key and no server-side state. It is a set of group DIDs, one per member,
with a pairwise ratchet session between every two of them. A group message is sent as one
routed frame per member, each encrypted in that pair's session, all with the same inner `id`.
Adding or removing a member needs no re-keying.

The mediator is not told that a group exists. It sees separate forwards from one account to
several DIDs at the same moment, each in the same size class, and can infer a group from
that.

A member that runs on several devices (2.7) is still one member: rosters name roots only, and
the sender expands each member to the member's listed devices, one routed frame per device. A
group of 100 members with five devices each is up to 500 frames per message.

`group_id` is a UUID v4 chosen by the creator. A group has at most 100 members. Every group
frame needs a proven sender.

### 8.1 Frames

| Type | Sent | Body |
|---|---|---|
| `navia/1.0/group-invite` | by a member, in the direct chat with the invitee | `{"group_id", "did", "nonce", "group_name", "inviter_name", "invitee"?, "rk"?, "admin_did"?, "timer"?}` |
| `navia/1.0/group-invite-accept` | by the invitee, from its new group DID, as a pre-key message to `did` | `{"group_id", "nonce", "name", "invitee"?}` |
| `navia/1.0/group-members` | by the inviter to every member it knows, after an accept | `{"group_id", "members": [{"name", "did", "admin"?: true}]}` |
| `navia/1.0/group-info` | by the admin | `{"group_id", "name": {"rev", "value"}, "avatar": {"rev", "jpeg"}}` |
| `navia/1.0/group-leave` | by the leaving member to every member it knows | `{"group_id", "erase"?: true, "admin"?: "<group DID>"}` |
| `navia/1.0/group-remove` | by the admin | `{"group_id", "did", "left"?: true}` |

`group-invite` members:

- `did`: the inviter's group DID. The invitee starts its session to it from `rk`, the whole
  bundle of that DID.
- `invitee`: the pairwise DID the invite is addressed to, so that a forwarded invite cannot
  be redirected.
- `admin_did`: the admin's group DID.
- `timer`: the group's disappearing-messages setting (7.2).

### 8.2 Joining

1. The inviter has a group DID that is advertised and acknowledged before any invite leaves.
2. It sends `group-invite` in the direct chat.
3. The invitee accepts an invite only from a proven DID it has a direct chat with. It drops
   an invite whose `did` is the sender's pairwise DID or a DID already in use on the device.
4. The invitee mints a group DID, advertises it, starts a session to `did` from `rk` and
   sends `group-invite-accept` as the first message. `invitee` in the accept is its DID in
   the chat the invite arrived on.
5. The inviter counts an accept only when `nonce` and `group_id` match a pending invite. The
   nonce shows only that the author saw the invite; `invitee` binds the accept to a member
   only when it equals the DID the invite was sent to.
6. The inviter sends the roster to every member.

An invite to a group the device already belongs to is answered with an accept from its
existing group DID.

### 8.3 Roster

- A roster is applied only when the receiver is a member of `group_id` and the sender is a
  known member other than itself.
- The roster is add-only. It adds unknown members and lets the sender rename itself. It never
  removes or overwrites anyone, and a blank name never replaces a known one.
- A receiver applies at most 256 entries of one frame.
- When a roster adds a member the receiver has no session with, the one of the two whose
  group DID is the smaller (byte order of the string) sends `init` with reason `new` (4.10).
- A group DID belongs to exactly one group on a device. A DID that is a member of another
  group, a participant of any other conversation, or the mediator's DID is refused.
- A copy for a member without a session waits, for at most 7 days, and goes out when the
  session exists.

### 8.4 Leaving and removal

- `group-leave` is accepted from a known member other than the receiver. The member stays in
  the roster as a tombstone: its DID never becomes valid again, so a stale roster cannot
  bring it back. With `"erase": true` the receiver first erases that member's messages in the
  group.
- A group has one admin, at first its creator: the DID in `admin_did`, marked `admin` in a
  roster. Only the admin removes members and sets the group name and picture. A client MUST ignore
  `group-remove` and `group-info` from anyone else.
- A removal that arrives while the receiver knows no admin, or from a member that may be the next
  one, is held for at most 30 days (at most 64 per sending member) and applied when a roster or a
  leave makes the sender the admin.
- The admin sends a `group-remove` again to a member that comes back after 29 days without a
  frame, for each member that was removed or left meanwhile. `"left": true` says that the member
  left by itself. The receiver honours it only within 31 days after an absence of its own; at any
  other time it shows a removal, so an admin cannot pass a removal off as a leave.
- A `group-remove` made on a linked device of the admin reaches the admin's other devices as a
  `sent` item (7.7). A device applies it only while the sender is on the account's device list for
  that group.
- **Handing the group over.** An admin that leaves names its successor in `admin` of its own
  `group-leave`; there is no other frame for it. It can name only a member that has sent it `adm`
  (4.9). A receiver takes `admin` only from the leaver's root, never from a copy of one of its
  linked devices, keeps it with the record of the leaver, and moves the admin along the names that
  departed admins gave until it reaches a member that is still there. The revisions of the group
  name and picture then start again. An admin that leaves and names nobody leaves the group
  without an admin.
- A linked device of an admin cannot leave a group with other members that the account
  administers; that is done on the main device.
- Deleting the account below the Maximum level first leaves each administered group, naming the
  member with the longest standing that can take over. The other members see that the admin left
  the group. A group on a mailbox, and every group at the Maximum level, is not handed over.
- A member that was removed or left is no longer sent to, and its sessions are deleted.

### 8.5 Messages

Text, attachments, edits, reactions, pins and deletions fan out to every member under one
message id. A receiver routes a frame by its proven sender: first as a direct chat, otherwise
as the group that has a member with that DID. An attachment is uploaded once and every member
fetches it. There is no ordering protocol; a receiver orders by the mediator's `received_at`.

### 8.6 Known gaps

- A member of group A can register a DID in A before another group learns of it, and so
  direct that DID's frames into A. Closing this needs a `group_id` in message frames.
- A member the leaver never learned of gets no `group-leave` and keeps sending. The leaver's
  device drops those frames.
- A member that the admin's `group-leave` never reaches keeps the former admin, and does not
  apply removals, names or pictures of the new one.
- A group whose admin is lost without leaving keeps no one who can remove members.

## 9. Attachments

A file is encrypted on the device, uploaded to the mediator's blob store as an opaque object,
and described to the peer in a ratchet message that carries the key.

### 9.1 Blob format `nyx-blob-1`

```
header (72 bytes)   "NYXB" || 0x01 || 0x10 || 0x00 0x00 || salt (32) || commitment (32)
chunks              the padded plaintext in 65 536-byte chunks, each AES-256-GCM sealed (16-byte tag)

PRK        = HKDF-Extract(salt, K)                 K: 32 random bytes, fresh per blob
K_enc      = HKDF-Expand(PRK, "nyx-blob-1/enc", 32)
commitment = HKDF-Expand(PRK, "nyx-blob-1/commit", 32)
nonce_i    = 0x00 0x00 0x00 || f_i || u64(i)       f_i = 0x01 on the last chunk, else 0x00
AAD        = the header
```

`0x10` is the chunk size as a power of two. A receiver MUST check the commitment before it
decrypts, MUST refuse a blob whose last chunk does not carry the final flag, and MUST check
the SHA-256 digest of the whole object against the descriptor.

### 9.2 Size classes

The plaintext is padded to `padded_size` before encryption:

- 65 536 for a length up to 65 536;
- otherwise four classes per doubling: 1.25, 1.5, 1.75 and 2 times `2^E`, the smallest that
  holds the length;
- 104 857 600 (100 MiB) is the last class and the largest attachment.

At the Maximum level a copy of a file that goes to several chats, and a file encrypted again from
the device's own copy, takes the class of its length or one of the two above it, drawn at random
and never above the last. A photo small enough to be downloaded by itself stays so, and a whistle
attachment takes the class of its length.

The object size is `ct_size = 72 + padded_size + 16 * n`, with `n` the number of chunks. That
gives 44 values, from 65 624 bytes. The mediator grants an upload only at one of them.
Receivers accept any `padded_size` that is at least the length.

### 9.3 Upload and download (`blob/1`)

```json
{ "type": "navia/1.0/blob-upload",   "body": { "session", "ct_size", "transports": ["relay"] } }
{ "type": "navia/1.0/blob-upload-grant",
  "body": { "request_id", "blob", "transport": "relay", "url": "/blob/v1/<handle>", "token",
            "valid_for": 86400, "retention_days" } }

{ "type": "navia/1.0/blob-download", "body": { "session", "blob", "transports": ["relay"] } }
{ "type": "navia/1.0/blob-download-grant",
  "body": { "request_id", "blob", "url", "token", "ct_size", "valid_for": 1800, "expires_in" } }

{ "type": "navia/1.0/blob-delete",   "body": { "session", "blob" } }
{ "type": "navia/1.0/blob-deleted" }
```

The client then uses HTTP on the mediator's host, or on its onion service, with
`Authorization: Bearer <token>`:

- `PUT /blob/v1/<handle>` with `Content-Range`, in chunks of at most 8 MiB that are a
  multiple of 256 KiB except the last. `308` means more is expected, `201` that the object is
  complete. An upload can be resumed for 24 hours.
- `GET /blob/v1/<handle>`, with `Range` if wanted, for 30 minutes per grant.

`blob` and the handle are 22 `b64url` characters; the token is 32 bytes in `b64url`. A socket
may have at most 4 grant requests open at once.

Any account that knows `blob` can ask for a download grant. The name is unguessable and
travels only inside the ratchet. Blobs are deleted after `retention_days` (30 by default).

### 9.4 Descriptor

`navia-media/1.0/attachment`:

```json
{ "v": 1, "text": "<caption>", "timer": { … }, "view_once": true,
  "items": [ { "kind": "image" | "video" | "voice" | "file",
               "media_type": "…", "blob": "…", "alg": "nyx-blob-1",
               "key": "<b64url 32>", "digest": "<b64url SHA-256 of the object>",
               "size": <plaintext bytes>, "padded_size": <n>,
               "width": <n>, "height": <n>, "duration_ms": <n>,
               "thumb": "<JPEG>", "waveform": "<bytes>", "filename": "…" } ] }
```

| Limit | Value |
|---|---|
| Items | 1 to 10 |
| Body | a sender keeps it under 24 576 bytes; a receiver accepts up to 65 536 |
| `thumb` | at most 2048 bytes and 128 px |
| `waveform` | 1 to 100 bytes |
| Voice note | at most 1 800 000 ms |
| Video | at most 10 800 000 ms |
| `padded_size` | at most 104 857 600 |

`view_once` allows exactly one image or video item with no caption and no thumbnail.

Peers exchange no capability record. Every client accepts the descriptor above within these
limits. Only a whistle thread restricts kinds, and there the organisation states what it
takes in its `accept` (11.3).

## 10. Calls

This section covers one-to-one calls; group calls run through a media server and are not
described here. A call is voice or video, over WebRTC with DTLS-SRTP. All media is relayed
through TURN; the two devices never learn each other's address. Signalling goes through the
mediator on a lane of its own.

### 10.1 Ring token

A callee decides who may ring it without telling the mediator who that is. For a pair of
pairwise DIDs:

```
shared   = X25519(own #key-2 secret, peer #key-2 public)
token    = HKDF-SHA-256(ikm = shared, salt = "navia/call-token/1",
                        info = callee_did || 0x00 || caller_did, 32)
verifier = SHA-256("navia/call-verifier/1" || token)
```

DIDs are UTF-8. An all-zero `shared` is refused. Each direction of a pair has its own token.

- The **callee** gives the mediator `verifier` for its DID: as `call_auth` in a live advertise
  (5.4), or, for a mailbox, with `call-auth` (10.2).
- The **caller** computes `token` for the callee's DID and sends it as `auth` with every
  signal.
- The mediator stores the verifier and no peer DID, and never derives a token.

The token is static for a pair and direction. Whoever holds it can ring that DID until the
callee clears the verifier. Blocking a contact clears it.

Test vectors: `rust/navia-core/tests/fixtures/call_token_kat.json` in navia.

### 10.2 Relay (`call/2`)

```json
{ "type": "navia/1.0/call-relay",
  "body": { "session", "next": "<callee DID>", "auth": "<b64url 32 bytes>",
            "ttl_s": <1..86400>, "wake": { "kind": "ring" }, "json": <the signal JWE> } }
```

- `json` is the signal as a direct frame (3.4): authcrypted from the sender's pairwise DID to
  the peer's, with no forward layer and no ratchet. The mediator never opens it.
- `wake` is present only with an `offer`, and is exactly `{"kind": "ring"}`.
- The body is at most 65 536 bytes. No caller DID travels.
- The mediator answers `not_callable` when `next` does not resolve, is not callable, is a
  whistle DID, involves an organisation account, or when `SHA-256("navia/call-verifier/1" ||
  auth)` differs from the stored verifier. One code covers all of these.
- Limits: 20 relays a second per socket and 1200 a minute per account; ring relays 120 a
  minute per account and 60 a minute per call token. A replayed message id is refused for 24 hours.
- While payments are enforced, a relay that is no ring needs an `in` or a `ring` mark on `next`,
  and is `payment_required` otherwise (5.10). It is charged to the sender's forward byte budget
  (5.6).

A mailbox sets or clears its verifier on its own link:

```json
{ "type": "navia/1.0/call-auth", "body": { "session", "call_auth": "<b64url 32 bytes>" | null } }
```

**Call lane.** A relayed signal is delivered ahead of the queue:

```json
{ "delivery_id": "<id>", "lane": "call", "age_ms": <n>, "ring_id": "<16 hex>", "json": <JWE> }
```

- `age_ms` is the time the entry waited, on the mediator's clock. No client clock is sent.
- `ring_id` is there only for a relay that asked for a ring: the id the mediator made for it, 16
  lowercase hex digits and not all zero, which the ring wake and its cancel (5.9) carry too. It is
  the same on every redelivery, so a device can tie the wake to the call. Otherwise the member is
  absent, never null. Mediators before 1.25.0 do not send it, and a mailbox ignores it.
- An entry past its `ttl_s` is not delivered. The lane holds at most 64 entries per callee.
- The mediator tags each lane entry, and keys the ring limit, with
  `hex(SHA-256("navia/call-src/1" || auth)[0..8])`, a hash of the per-direction call token. It
  names a contact relationship and no account.
- A callee does not ring for an `offer` whose `age_ms` is 50 000 or more, or absent; it
  records a missed call.
- With `wake`, the mediator sends a ring wake (5.9) at once when the callee has no socket, or
  after 6 seconds without an acknowledgement. For a mailbox the ring is a wake-log tag
  (5.11).

A receiver acts on a signal only when it arrived on the call lane, its sender is proven and
is the peer of an active direct chat, the recipient is the receiver's DID in that chat, and
the contact is not blocked. Everything else is acknowledged and dropped.

### 10.3 TURN (`ice-servers/1`)

```json
{ "type": "navia/1.0/ice-servers-request", "body": { "session" } }
{ "type": "navia/1.0/ice-servers",
  "body": { "request_id", "ttl_s": 600, "ice_transport_policy": "relay",
            "ice_servers": [ { "urls": ["turn:…", "turns:…"], "username", "credential" } ] } }
{ "type": "navia/1.0/ice-servers-release", "body": { "session", "username" } }
```

Credentials are short-lived. An account holds at most 4 live ones and may ask 60 times a
minute and 600 times an hour (a mailbox 20 times an hour). A client MUST refuse a grant whose
`ice_transport_policy` is not `relay` and MUST use only `turn:` and `turns:` URLs. It
refreshes at 80 % of the lifetime with an ICE restart.

### 10.4 Signalling messages

Type prefix `navia-call/1.0/`. Every body has `call_id`, a lowercase UUID v4 chosen by the
caller, and `seq`, at least 1 and increasing per sender per call. There are no timestamps,
device identifiers or names. Call messages get no receipt.

| Type | From | Body besides `call_id` and `seq` | `ttl_s` |
|---|---|---|---|
| `offer` | caller | `rev`: 1; `media`: `["audio"]` or `["audio", "video"]`; `sdp` | 86 400, with `wake` |
| `answer` | callee | `rev` of the offer or renegotiate it answers; `media`; `sdp` | 60 |
| `ice` | either | `ufrag`; `candidates`: `[{"candidate", "sdp_mid"?, "sdp_m_line_index"}]`; `complete` | 60 |
| `renegotiate` | either | `rev`; `reason`: `ice_restart` or `media`; `media`; `sdp` | 60 |
| `end` | either | `reason`: `hangup`, `cancelled`, `timeout`, `declined`, `busy`, `failed`, `glare`, `elsewhere`. `declined` and `busy` are read and not sent | 86 400 |
| `ringing` | reserved | not sent: it would reveal that the callee's device is online | 60 |

A sender MUST keep to these limits:

| Member | Limit |
|---|---|
| `sdp` | at most 32 768 characters |
| `candidates` | at most 16, each `candidate` 1 to 512 characters |
| `sdp_m_line_index` | present, 0 to 63 |
| `sdp_mid` | at most 32 characters |
| `ufrag` | 4 to 256 characters of `A-Z a-z 0-9 + /` |
| `media` | contains `audio`; at most `audio` and `video` |
| `complete` | a boolean. An `ice` with no candidates has `"complete": true` |
| the whole DIDComm message | under 49 152 bytes of UTF-8 |

**Several devices.** Every device DID of the callee is callable with its own verifier
(`call_verifier(device DID, peer root)`, 10.1). The caller's main device derives `call_token(own
root, callee device DID)` for each callee device, gives the tokens to its linked devices over
`sync ring`, and sends one ringing relay per callee device. The first `answer` wins, and the
caller sends `end` with `elsewhere` to the rest, which log no missed call. A `declined` or `busy`
that the caller reads from one device ends the call on all. A signal is accepted when its proven sender is any device
of the peer root.

**A declined call.** A callee sends no `end` until its `answer` has left. A ring that is
declined, runs out or finds the callee busy ends with nothing on the wire: the caller rings for its
60 seconds and shows that there was no answer. A decline is not told to the caller or to a group.
The server that carries the connection may still infer it from when the phone goes offline. The
callee's own other devices may be told (`gcall-handled`, 7.7).

A receiver SHOULD be lenient: an `end` without `reason` reads as `hangup`, a missing `media`
as audio only, and a candidate without `sdp_mid` is accepted. The two apps differ in
how strictly they validate; a sender that keeps to the table above is accepted by both.

### 10.5 Media policy

A client MUST:

- gather, send and accept `relay` candidates only;
- blank the related address of every candidate it sends (`raddr 0.0.0.0 rport 0`), and remove
  candidates that are not `typ relay` from what it receives;
- use one bundle and RTCP mux; negotiate Opus for audio and VP8 for video;
- send a description when gathering completes, or 1.5 seconds after it was set, and later
  candidates in `ice` batches, flushed 250 ms after the first or at 16.

Timers: the caller gives up ringing after 60 seconds; connecting may take 20 seconds.

The mediator sees that an account relayed a call signal to a DID, its size, and the ring and
TURN requests. The TURN relay sees both devices' IP addresses and that the two allocations
talk to each other, but no content, DID or account. Calls work at every privacy level; the
media leaves from the phone's own address to the relay even when the signalling is on Tor.

## 11. Whistles

A whistle is an anonymous conversation between a **source** and an organisation listed in a
signed directory. The organisation's operators answer in a browser through the organisation
gateway, `orgs.nyxchat.co`.

The byte-exact contract and the operator side are kept with the gateway source, which is not
published. This section is a summary.

### 11.1 Directory

Served by the mediator's onion service at `GET /orgs`, `GET /orgs/{id}` and
`GET /orgs/{id}/logo.png`, and fetched over Tor.

```json
{ "version": <int>, "generated_at": <s>, "expires_at": <s>,
  "orgs": [ { "id", "name", "description", "kind", "topics", "did", "logo_url", "website",
              "verified", "verification": { … }, "languages", "countries",
              "response_time_hint", "active", "policy_url", "retention_days" } ],
  "sig": { "alg": "Ed25519", "key_id": "<name>", "value": "<b64url 64 bytes>" } }
```

The signature is Ed25519 over the RFC 8785 form of the document without `sig`. A client MUST:

- verify against the keys pinned in its build, and refuse an unknown `key_id`, another `alg`
  or a bad signature;
- refuse a `version` lower than the highest it has accepted;
- refuse a document that has expired;
- before opening a whistle, fetch `GET /orgs/{id}` again and require `active` and the same
  `did`.

What the client trusts is the signature, not the transport. The mediator serves the document
and cannot change it. `did` is the organisation's **opener DID**.

### 11.2 Whistle account and transport

For each whistle the source mints a fresh DID and uses it as a mediator account of its own
(5.2):

- It connects only to the onion listener, on a circuit isolated per whistle, and solves the
  proof of work.
- Its session lists `blob/1` at most. It cannot advertise or register for push. It can
  forward only to an opener DID or to a DID of an organisation, and only organisations can
  forward to it.
- A frame over 262 144 bytes is not sent.
- The app connects only when it has a reason, closes the link after 10 seconds idle, and
  polls after a random delay: on each return to the foreground the first whistle is polled 5 to
  45 seconds after the return and each further one after another random wait. There is no push
  for a whistle.

Mediator limits per whistle account, by default: 60 forwards an hour, 300 a day, and 5 first
contacts a day.

### 11.3 Opening

Bare messages (4.9) between the whistle DID and the opener DID:

```json
{ "type": "navia-whistle/2.0/open",
  "body": { "org_id": "<id>", "nonce": "<b64url 32 random bytes>", "protocol": "2.0" } }
```

The body is exact: any other member is refused. It carries no text.

```json
{ "type": "navia-whistle/2.0/accept",
  "body": { "org_id", "nonce", "thread_id", "thread_did": "<DID>",
            "rk": { "ik", "otk", "kem", "caps" },
            "org_name", "auto_reply", "features": [ … ],
            "attachments": { "send", "receive", "max_bytes" } } }
```

- `thread_did` is a DID whose keys were made in an operator's browser. The gateway holds no
  key for it.
- The source MUST refuse an `rk` without `kem`, checks `org_id` and `nonce`, starts a session
  from `rk`, and talks to `thread_did` from then on.
- `features` and `attachments` say what the organisation accepts in this thread. This is a
  statement by the organisation in its accept, not a negotiation.

```json
{ "type": "navia-whistle/2.0/busy", "body": { "org_id", "nonce", "retry_after_s": <n> } }
```

is the answer when the organisation cannot take a new whistle at the moment. `retry_after_s` is read
as 60 to 3600, 900 when absent. A source tries an open at most 3 times.

Messages the source wrote before the accept arrived are sent as pre-key messages.

### 11.4 Thread messages

Inside the ratchet session between the whistle DID and the thread DID:

| Type | Body |
|---|---|
| text | as in 7.2, at most 16 000 characters |
| `navia-media/1.0/attachment` | source to organisation: `image`, `voice`, `file`; organisation to source: `image` only, when the organisation allows it |
| `navia-media/1.0/fetch-status` | `{"message", "items": [{"index", "status": "fetched" \| "refused" \| "expired" \| "corrupt"}]}` |
| `navia/1.0/delivered` | 7.4 |
| `navia-whistle/1.0/close` | `{"thread_id"?, "reason": "resolved" \| "no_action" \| "source_left" \| "policy" \| "expired", "note"?}` |
| `navia-whistle/2.0/thread-rebind` | `{"thread_did": <new DID>, "rk": {ik, otk, kem, caps}}` |

- `thread-rebind` moves the thread to a new thread DID with a fresh session. It is valid only
  as an inner message of the current session. The organisation keeps both DIDs until the
  first frame on the new one opens.
- A source ends a whistle with a bare `navia-whistle/1.0/erase`, body `{}`, to the opener
  DID.
- After the organisation reports `fetched`, the source deletes the blob from the mediator.

### 11.5 Organisation vault

Operators hold every key of a thread in their browsers. The gateway stores sealed blobs and
orders them:

- each operator seat has a key pair made in its browser, sealed under a key derived from a
  passkey;
- an organisation intake key, held by Leads, seals the keys of each thread; a thread's keys
  are wrapped to the Handlers assigned to it;
- thread DID secrets, ratchet state, messages, notes and attachment keys are sealed under the
  thread's keys;
- a **pool** of thread DIDs with their bundles is filled by a Lead's browser, so that the
  gateway can answer an `open` with an `accept` while no operator is online;
- the **blind inbox** holds the frames for a thread as stored JWEs until a browser opens and
  settles them.

The gateway holds the keys of the opener DID, which opens an `open` and authenticates the
`accept` and the closes it sends itself, and of its own socket DID. It holds no key that
opens thread content.

## 12. Backup and transfer

Both formats are local to a user's own devices. They are described at the level needed to
read an archive written by another implementation.

### 12.1 Archive

An archive is a header followed by an encrypted stream.

```
header (86 bytes)
  0 .. 8     "NYXARCH1"
  8          format = 1
  9          mode: 1 passphrase, 2 session
  10 .. 26   salt
  26 .. 30   Argon2id memory in KiB (u32)
  30 .. 34   Argon2id iterations (u32)
  34 .. 38   Argon2id parallelism (u32)
  38 .. 54   archive id
  54 .. 86   key-check tag = HMAC-SHA-256(HKDF-SHA-256(key, info = "nyxa1 key-check", 32), bytes 0 .. 54)
```

- The stream is AES-256-GCM-HKDF streaming AEAD (as in Tink, HKDF with HMAC-SHA-256) in
  segments of 1 048 576 bytes, with the whole header as associated data.
- A reader checks the key-check tag before it reads the stream. A mismatch means a wrong key
  or a changed header.
- **Passphrase mode.** The key is 32 bytes from Argon2id over the recovery phrase with the
  header's salt and cost. The phrase is 12 words of the BIP-39 English list, generated by the
  app from 16 random bytes; the user does not choose it. A writer uses 131 072 KiB (65 536 on
  a low-memory device), 3 iterations and parallelism 1. A reader accepts 65 536 to 131 072
  KiB, 3 to 10 iterations and parallelism up to 4.
- **Session mode.** The key is the `archiveKey` of a device transfer (12.2).

An archive holds the conversations, the DID keys and the settings. It never holds ratchet
state or the key that protects it. A restored device therefore has no sessions: it sends
`init` with reason `restored` to every peer (4.10, 7.5) and authenticates with a higher
`device_epoch` (5.3), which shuts the old installation out.

The snapshot that links a device (7.7) is an archive of the same format written under a link
scope: every table except messages and attachments, and no secret.

### 12.2 Device transfer

A transfer moves an archive from an old phone to a new one over the local network. The old
phone shows a QR code; the new phone scans it and connects.

QR text: `b64url` of

```json
{ "v": 1, "addrs": ["<address:port>", …], "pk": "<old phone's ephemeral X25519 key>",
  "sid": "<16 bytes>", "psk": "<16 bytes>", "exp": <ms> }
```

with at most 8 addresses and an expiry 120 seconds after it was made. The new phone draws an
ephemeral X25519 key `pk_new`.

```
transcript = QR text (UTF-8) || pk_new
proof      = HMAC-SHA-256(psk, transcript)
K          = HKDF-SHA-256(ikm = X25519(own secret, peer public), salt = sid,
                          info = "nyx-transfer-v1" || SHA-256(transcript), 32)
SAS        = u32(HKDF-SHA-256(K, info = "sas", 4)) mod 1 000 000          six digits
confirmTag = HKDF-SHA-256(K, info = "nyx-transfer-v1 confirm", 32)
archiveKey = HKDF-SHA-256(K, info = "nyx-transfer-v1 archive", 32)
ackKey     = HKDF-SHA-256(K, info = "nyx-transfer-v1 ack-key", 32)
ackTag     = HMAC-SHA-256(ackKey, "nyx-transfer-v1 imported")
```

- The new phone sends `pk_new` and `proof`. The `psk` from the QR code shows that it scanned
  the code.
- Both phones show the six-digit `SAS`. When the user has confirmed on the old phone that
  they match, the old phone sends `confirmTag`, and the new phone checks it. A man in the
  middle gives the two sides different keys, so the transfer ends on both.
- The archive is then sent in session mode under `archiveKey`.
- A linked device that takes the history of its main device gets the QR text over their link
  pair (`history`, 7.7), so no digits are shown or compared, and the main device does not retire.
- The new phone sends `ackTag` once the import is committed. The old phone retires only on a
  verified one.
- Handshake frames are a 4-byte length and at most 64 bytes.

## 13. Payments

Nyx is paid by subscription. The protocol separates the payment from the account: a
subscriber gets anonymous tokens from an **issuer** and spends them at the mediator. The
mediator cannot tell which purchase a token came from, and the issuer does not learn which
DIDs a token paid for.

Tokens are Privacy Pass tokens of type 0x0002 (RFC 9578, publicly verifiable): blind RSA with
2048-bit keys, `RSABSSA-SHA384-PSS-Deterministic` (RFC 9474).

### 13.1 Keys document

`GET /pay/keys` on the mediator's onion service. The issuer's own host serves the same
document at `/v1/keys`.

```json
{ "version": <int>, "generated_at": <s>, "expires_at": <s>,
  "issuer_onion": "<issuer host>", "batch": 1024,
  "keys": [ { "epoch": "YYYY-MM", "spki": "<b64url>", "key_id": "<b64url SHA-256 of spki>" } ],
  "sig": { "alg": "Ed25519", "key_id": "<name>", "value": "<b64url 64 bytes>" } }
```

The signature is by the directory key (11.1), over the RFC 8785 form without `sig`. A client
MUST verify it against its pinned keys, refuse a `version` lower than the highest it has
accepted, refuse an expired document, and require 1 to 36 keys, each an RSASSA-PSS public key
of 2048 bits. There is one key per epoch; an epoch is a UTC calendar month.

### 13.2 Token

```
token         = 0x0002 || nonce (32) || challenge_digest (32) || token_key_id (32) || authenticator (256)      354 bytes
token_input   = the first 98 bytes
TokenRequest  = 0x0002 || truncated_token_key_id (1) || blinded_msg (256)                                      259 bytes
```

- `challenge_digest` is the SHA-256 of a `TokenChallenge` of type 2 whose issuer name is
  `issuer_onion`, with an empty redemption context and empty origin info. It is the same
  value for every client. Any per-user value in it would split the anonymity set.
- `token_key_id` is the SHA-256 of the epoch key's `spki`.
- `authenticator` is the unblinded signature over `token_input`.

### 13.3 Issue

The client blinds a whole batch (`batch` tokens, 1024) for one epoch, stores the blinding
state, and sends:

```
POST /v1/issue
{ "credential": { "kind": "code" | "play" | "apple", "value": "…" },
  "epoch": "YYYY-MM",
  "request": "<b64url of batch * 259 bytes>" }

200 { "response": "<b64url of batch * 256 bytes>" }
```

The issuer is reached through the mediator's onion service, which forwards `POST
/pay/v1/issue` to it without reading it, or on the issuer's own host.

| `kind` | `value` | The issuer checks |
|---|---|---|
| `play` | the purchase token of a Google Play subscription | the purchase with Google Play, and acknowledges it |
| `apple` | the signed transaction (JWS) of an App Store subscription | the transaction with the App Store |
| `code` | a subscription code | the SHA-256 of the code against its records |

The app reads the purchase from the store each time it issues. It does not store the
purchase token.

| Status | `error` | Meaning |
|---|---|---|
| 400 | `bad_request` | malformed, a wrong batch size, token type or key id, or an epoch with no key |
| 403 | `not_entitled` | the credential is unknown, revoked, or not paid for the epoch |
| 409 | `already_issued` | the credential already has its share of distinct batches for the epoch (up to three), or the credentials of a family for the epoch are used up |
| 425 | `too_early` | more than 7 days before the epoch |
| 429 | `rate_limited` | more than 8 requests for one credential in a minute |
| 503 | `unavailable` | the issuer cannot sign or cannot reach the store |

A credential gets up to three distinct batches per epoch, so that a reinstall that lost its
tokens can ask again. The issuer keeps the SHA-256 of each request for each credential and
epoch: the same bytes are signed again, so a lost reply can be retried, and a fourth distinct
request is `already_issued`. A credential is entitled to an epoch when it is paid
through past the first day of that epoch. The client unblinds the response with its stored
state and MUST check every signature; one bad signature fails the whole batch.

A family subscription (Google Play, 39.99 euros a year) covers the purchaser and up to four
more people. The purchaser registers the hashes of up to four codes with `POST
/v1/family/slots`, body `{"credential", "slots": [<hex SHA-256 of a code>, …]}`, and each code is
then a `code` credential that follows the purchase's paid-through date and gets its own batches
per epoch. A family (the purchase and every code it ever had) is issued at most five
credentials per epoch in total, so replacing codes mints no more tokens.

**Records.** The issuer stores, per credential: the SHA-256 of its value, its kind, the
paid-through date, the date of the last check with the store, a revoked flag and, for a family
code, its parent; per epoch issued, the SHA-256 of each request; for a voucher, the processor's
transaction id next to the code hash, so that a refund can revoke the code; and the processor's
event ids. It deletes a credential and its records 12 months after the paid-through date (a family
code goes with its parent), the request hashes of epochs older than 12 months, and event ids older
than 12 months.

### 13.4 Spend

A token is spent with `fund` (5.10) and puts a mark on one DID for one epoch.

The apps follow this rule. When the mediator answers `payment_required` for a frame to a
DID, the sender spends one token on that DID, and one on its own DID in that conversation if
it carries no mark yet, so that the peer can answer. Then it sends the frame again. A user
without a subscription can therefore receive, and can answer anyone who has paid for the
conversation. A mailbox gets its `in` mark when it is created, and its marks are renewed on
its own link each epoch.

Tokens are bearer instruments. A modified client can fund any DID; the batch size and the cap
on batches per credential bound that, not secrecy.

| Party | Learns | Does not learn |
|---|---|---|
| Issuer | a hash of the credential, its kind, its paid-through date, which epochs were issued | a DID, how many tokens were spent, or on what |
| Mediator | that an account presented valid tokens for some DIDs, and which DIDs are marked this epoch | which purchase, store account or code paid |
| Store | the purchase | anything about its use |

## 14. Versioning

There is one protocol. Every client of a deployment speaks the same version, and a change
that breaks the wire format is a single cut-over: all clients are updated, and the
mediator's `min_client` (5.13) shuts older builds out. Past cut-overs include the move of
key agreement from P-256 to X25519 and ratchet envelope versions 1 and 2. No client
supports a past version beside the current one.

Nothing is negotiated between peers:

- There is no capability exchange.
- A bundle's `caps` byte is 0. It is bound into the handshake (4.2) so that a later version
  can assign bits without a downgrade path.
- There is no fallback from the hybrid handshake to a classical one.
- The `features` list in the mediator's session (5.3) is the server telling a socket which
  requests it serves. It is not an agreement between peers.

Forward compatibility rests on three rules: an unknown JSON member is ignored, an unknown
type is acknowledged and dropped, and an unknown NACK code reads as `unavailable`.

Version identifiers that appear on the wire or in key derivation:

| Identifier | Value |
|---|---|
| Ratchet envelope | 3 |
| `navia-ratchet/1.0/msg` body `v` | 1 |
| Handshake label | `NYX-PQXDH-v2 …` |
| Post-quantum ratchet labels | `NYX-SPQR-v3 …` |
| Recognition tags | `nyx-known/3` |
| Word codes | `nyx-code/1` |
| Call feature, ring token labels | `call/2`, `navia/call-token/1`, `navia/call-verifier/1` |
| Device list | magic `NYXD`, format 1, signature label `nyx-devices/v1` |
| Whistle handshake | `navia-whistle/2.0`, `"protocol": "2.0"` |
| Push payload | format 0x01, AAD `nyx-push/1` |
| Wake tags | `nyx-wake-tag/1` |
| Proof of work | `nyx-pow-1` |
| Blob format | `nyx-blob-1` |
| Payment token type | 0x0002 |
| Archive format, transfer | 1, `nyx-transfer-v1` |

## 15. Constants

| Name | Value |
|---|---|
| Frame padding ladder | 2048, 4096, 16 384, 65 536, then +32 768 |
| Peer frame floor / control frame floor | 4096 / 2048 |
| DIDComm frame lifetime | 30 days |
| Clock skew allowed ahead | 24 hours |
| WebSocket message cap: clearnet / onion account / before AUTH | 4 MiB / 256 KiB / 64 KiB |
| Message body cap | 1 MiB |
| DID length: client / resolver / mediator `next` | 2048 / 1000 / 1024 bytes |
| Unused prekey records per ratchet account | 256 |
| Sessions per pair | 4 |
| Ratchet gap / skipped keys / epochs kept | 2000 / 40 / 5 |
| `init`: maximum age / minimum interval per pair | 30 days / 10 minutes |
| History resend: window / per peer / minimum interval | 30 days / 500 messages / 10 minutes |
| Queue: entry trim / key expiry / entries / bytes | 30 days / 35 days / 10 000 / 64 MiB |
| Unacknowledged deliveries / redelivery | 10 / 60 seconds |
| Ids per ACK | 256 |
| Forward budget per account | 32 MiB a minute, 256 MiB a day |
| DID binding lifetime / bindings per account | 90 days / 5000 |
| Server ping / idle close | 20 seconds / 50 seconds |
| Replay cache for control ids | 600 seconds; 24 hours for `call-relay` |
| Proof of work: known / new / maximum | 12 / 20, 23, 26 / 28 bits |
| Message wakes per account per day / per `connection` DID | 48 / 3 |
| Wake-log tags per mailbox per day / tag length | 48 / 8 bytes |
| Slot blob / lifetime / hold after a take | 3100 bytes / 300 to 604 800 s / 600 s |
| Invite lifetime / invite prekey at the mediator | 24 hours / 26 hours |
| Word code | 88 bits: 8 words or 18 letters |
| Recognition set | 512 tags of 6 bytes |
| Security code | 60 digits |
| Group size / roster entries applied | 100 / 256 |
| Devices per account / linked devices / device DIDs minted a day | 5 / 4 / 400 |
| Device list tag / link code lifetime / sync snapshot chunk | 8 bytes / 10 minutes / 64 KiB |
| Receipt: ids per frame sent / read | 64 / 256 |
| Receipt hold in a whistle thread | 2 to 8 seconds |
| Text: chat / whistle | 196 608 bytes / 16 000 characters |
| Blob: chunk / padded size / retention | 65 536 / 65 536 to 104 857 600 bytes / 30 days |
| Call relay body / call lane entries | 64 KiB / 64 |
| Ring wait before a wake / offer too old to ring | 6 seconds / 50 seconds |
| TURN credential lifetime / live per account | 600 seconds / 4 |
| Payment batch / batches per credential per epoch / token / epoch | 1024 tokens / 3 / 354 bytes / one UTC month |
| Token acceptance / mark lapse / spent token lapse | from 7 days before the epoch / 2 days after the next epoch / 2 days after the epoch |
| Issuer records | deleted 12 months after the paid-through date |
| Account close: DIDs per page / frames an hour | 64 / 200 |
| Closings: per frame / frames an hour | 64 / 200 |
| New closing records an hour: per account / per address / per /48 / onion listener | 2 000 / 500 / 2 000 / 2 000 |
| Closing records from which none of an unknown DID is taken | 250 000 |
