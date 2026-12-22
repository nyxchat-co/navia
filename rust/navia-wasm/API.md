# navia-wasm: the API of the operator web

`navia-wasm` is navia for the operator's browser: DIDComm v2 pack and unpack on `navia-didcomm`,
`did:peer` minting and local resolution, and the vault primitives of the operator's key custody. It
is a wasm-bindgen module, `--target web`, built by `./build.sh` into `pkg/`. Load it in a Web Worker
with `js/loader.mjs` (which requires the build's SRI value).

A failed call throws an `Error` whose message starts with `[kind] `, with kind one of
`invalid_argument`, `malformed`, `decrypt`, `operator_unverified`, `vault_unauthenticated`,
`vault_epoch`, `unsupported`, `secret_not_found`, `did_not_resolved`, `no_compatible_crypto`,
`sender_not_proven`, `expired`, `not_yet_valid`, `not_routable`, `didcomm`, and for attachments
`descriptor`, `image_refused`, `blob_content_size` and the `blob_*` kinds of the format, and
`refused` (listed under Attachments). A `WebAssembly.RuntimeError` is a trap (a panic or a fault,
there is no unwinding on wasm32): throw the instance away and load a new one (`isTrap` in the
loader). DIDs are validated before did-peer sees them, so a hostile DID is an error, never a trap.

All calls are synchronous. Nothing in the module waits on anything: the resolver is local and the
secrets are in memory.

## Keys are handles

The keys of the vault are classes whose bytes stay in wasm memory. They have no getter for their
bytes, wipe themselves when freed (call `.free()`), and every derive and unwrap returns another
handle:

```
passkey PRF output (32 bytes) --Kek.from_prf()--> Kek --.open_operator_key()--> OperatorKey
OperatorKey --.open_vault(.., epoch, ..)--> Vault (OVK) --.open_content_key()--> ContentKey
Vault (OVK) --.seal_child(Vault) / .open_child()--> Vault (a thread's key)
OperatorKey --.verified() / .verify_invited() / .verify_endorsed()--> VerifiedOperatorKey --Vault.wrap_to()--> wrapped vault key
VerifiedOperatorKey.from_invite_tag(..) / .from_fingerprint(..) --> VerifiedOperatorKey
OperatorKey --.wrap_rotation(current Vault, new Vault, VerifiedOperatorKey, epoch)--> signed rotation wrap
OperatorKey --.open_rotation(current Vault, .., VerifiedOperatorKey of the rotator, epoch, wrap)--> Vault (the new OVK)
OperatorKey --.wrap_vault(Vault, VerifiedOperatorKey, aad)--> signed vault wrap
OperatorKey --.trust_key_giver(VerifiedOperatorKey)--> signature --.verify_key_giver(org_id, operator_id, identity, signature)--> KeyGiver
OperatorKey --.open_wrap(KeyGiver of the sender, aad, wrap)--> Vault
Vault --.reseal_secrets(did, sealed_secrets_json, to: Vault)--> sealed_secrets_json (under `to`)
```

A `VerifiedOperatorKey` holds public values only, but it is a handle for a reason: it has no
constructor from bytes. It is the only thing `Vault.wrap_to`, `OperatorKey.wrap_rotation` and
`OperatorKey.wrap_vault` take, and the only way to name the rotator to `OperatorKey.open_rotation`
(see "Operator key authentication" and "Rotation" below). Naming the sender of `OperatorKey.open_wrap`
takes more: a `KeyGiver`, which only `OperatorKey.verify_key_giver` makes, from this key's own signed
trust in that seat as a giver of vault keys (see "Who may give vault keys" and "Vault wraps and child
keys" below). A `VerifiedOperatorKey` never converts into one.

What leaves wasm: sealed or wrapped output, public keys, plaintext the caller asked to open
(message text), the 32-byte invite secret, which the inviter's browser puts in the fragment of the
invite link, the invite's auth token and inviter tag (derived from it), and an attachment key `K` in the descriptor members of the item it
encrypts (`BlobEncryptor.descriptor_members`, below). No call returns a DID private key, the
operator's private key, the KEK, the OVK or the content key in any form but sealed.

### Roles

A key is never used directly. Each use takes `HKDF-SHA256(key, info = <label>)`, so a blob sealed
for one role does not open in another even with the same key and AAD:

| use | key | label |
|---|---|---|
| operator X25519 secret, sealed | KEK | `nyx-org-web/sk-op/v1` |
| a DID secret, sealed | OVK | `nyx-org-web/did-secret/v1` |
| the content key, sealed | OVK | `nyx-org-web/ck/v1` |
| message and note text, sealed | CK | `nyx-org-web/content/v1` |
| KEK from a passkey's PRF output | PRF output | `nyx-org-web/passkey-kek/v1` (also the PRF evaluation input) |
| a child vault key, sealed | parent vault key | `nyx-org-web/child-vault/v1` |
| an invite's auth token | invite secret | `nyx-org-web/invite-auth/v1` |
| an invite's inviter tag (HMAC key) | invite secret | `nyx-org-web/invite-tag/v1` |
| a vault key wrapped to an operator (also a rotation's, a vault wrap's) | X25519 shared secret | `nyx-org-web/wrap-ovk/v1` (+ epk + recipient pk) |
| OVK sealed to the seat itself | operator X25519 secret | `nyx-org-web/own-ovk/v1` |
| operator Ed25519 seed | operator X25519 secret | `nyx-org-web/op-sign/v1` |
| invite Ed25519 seed | invite secret | `nyx-org-web/invite-sign/v1` |
| every signed statement and fingerprint | none (a prefix) | `nyx-org-web/op-auth/v1` |

There is no generic `seal`/`open` that takes a raw key. `ContentKey.seal/open` take caller data,
and are for text, under a key that cannot open another key.

## Exports

```ts
// Identity
generate_did(service_uri: string, routing_keys_json: string, vault: Vault): GeneratedDid
//   GeneratedDid { did: string; sealed_secrets: string }
//   sealed_secrets: JSON [{"id": "<did>#key-1", "sealed": "<base64url>"}, {"id": "<did>#key-2", ...}]
//   key-1 Ed25519 (authentication), key-2 X25519 (key agreement), service didcomm/v2 at service_uri.
//   routing_keys_json: JSON array of DIDs (at most 8), usually the mediator DID.
did_is_valid(did: string): boolean

// Pack. sealed_secrets_json is the secrets of `from`: ONE DID's, at most 4 entries.
// Both set created_time (now) and expires_time (30 days on) when the message has none, and refuse
// a frame over 4 MiB, the largest the mediator takes ([invalid_argument]). `now` is Date.now().
// Both pad the message inside the authcrypt to a rung of the size ladder, so a frame tells only its
// rung: 2 048, 4 096, 16 384 and 65 536 bytes, then 32 768 further for each step (at least 2 048
// for pack_direct, 4 096 for pack_routed). A message that already has a `pad` member is
// [invalid_argument]. The forward is not padded: it is the rung plus an overhead that depends on
// the lengths of the DIDs and the routing key, so two frames of one rung are as long as each other
// when the DIDs are (DIDs minted with one service_uri and routing key are).
pack_direct(msg_json, from, to, sealed_secrets_json, vault): string        // authcrypt, no forward, no signature
pack_routed(msg_json, from, to, sealed_secrets_json, vault): PackedFrame   // sealed sender, for the recipient's mediator
//   PackedFrame { frame: string /* the forward, send it to service_endpoint */;
//                 ack_id: string /* the id of the mediator's ACK or NACK */;
//                 service_endpoint: string /* the mediator's URL in the recipient's DID document */ }
//   [not_routable]: the recipient's DID document names no routing key or service;
//   [unsupported]: it names more than one routing key.
// There is no anonymous pack: a frame without a sender is not a message `unpack` returns.

// Unpack. sealed_secrets_json is the recipient's: ONE DID's. The clock is Date.now().
unpack(packed, sealed_secrets_json, vault): UnpackedMessage
//   UnpackedMessage { id: string; msg_type: string; body: string /* a string body verbatim, else compact JSON text */;
//                     from: string /* proven */; to: string[]; created_time: number; expires_time: number /* seconds */;
//                     channel: Channel /* Channel.Bare (0) from unpack; Channel.Ratchet (1) is for the ratchet */ }
//   [sender_not_proven] is permanent: drop the frame. [expired] (expires_time passed) is dropped by design, but
//   it is the browser clock's verdict (a clock set ahead expires every frame): log the drop.
//   [not_yet_valid] (created_time more than 24 hours ahead of the browser clock) clears as the clock advances:
//   leave the frame for redelivery, with a cap, instead of acknowledging it.
//   [malformed]: a frame whose sender is proven and whose plaintext is not on the size ladder (a packer that
//   did not pad); the `pad` member never reaches the caller.

// Key custody
class Kek      { static from_prf(prf: Uint8Array /*exactly 32 bytes, the output of the passkey's PRF evaluation on "nyx-org-web/passkey-kek/v1"; else [invalid_argument]; copied and wiped*/): Kek;
                 seal_operator_key(op: OperatorKey, aad): Uint8Array; open_operator_key(aad, sealed): OperatorKey }
class OperatorKey { static generate(): OperatorKey;
                    seal_vault(vault: Vault, org_id, operator_id,
                               epoch: number /*the OVK's epoch, a whole number, 1 to 4294967295; else [invalid_argument]*/): Uint8Array /*64*/;
                    open_vault(org_id, operator_id, epoch: number /*the epoch the web app expects, as above; else [vault_unauthenticated]*/,
                               sealed): Vault /*[vault_unauthenticated] unless this key sealed it for this org and seat; [vault_epoch] for a genuine seal of another epoch*/;
                    identity(): Uint8Array /*64: x25519 pk || ed25519 vk, public*/;
                    fingerprint(org_id, operator_id): string /*this key's own code, 24 characters as XXXX-XXXX-..., six groups*/;
                    verified(org_id, operator_id): VerifiedOperatorKey /*this key itself*/;
                    grant_invite(org_id, invitee_id, invite_secret: Uint8Array): Uint8Array /*96*/;
                    claim_invite(org_id, operator_id, invite_secret: Uint8Array): Uint8Array /*64*/;
                    verify_invited(org_id, invitee_id, identity, grant, claim): VerifiedOperatorKey;
                    endorse(key: VerifiedOperatorKey): Uint8Array /*64*/;
                    verify_endorsed(org_id, operator_id, identity, endorsement): VerifiedOperatorKey /*[operator_unverified] for a key-giver trust*/;
                    trust_key_giver(key: VerifiedOperatorKey): Uint8Array /*64, statement 0x0A; not an endorsement*/;
                    verify_key_giver(org_id, operator_id, identity, signature /*64*/): KeyGiver
                        /*[operator_unverified] unless this key signed it as a key giver (an endorsement, another seat's signature: no)*/;
                    wrap_rotation(current_vault: Vault /*the OVK being replaced*/, new_vault: Vault, recipient: VerifiedOperatorKey,
                                  epoch: number /*a whole number, 1 to 4294967295; else [invalid_argument]*/): Uint8Array /*156*/;
                    open_rotation(current_vault: Vault /*the OVK this seat holds now*/, org_id, operator_id, rotator: VerifiedOperatorKey,
                                  epoch: number /*as above; else [vault_unauthenticated]*/, wrapped): Vault /*[vault_unauthenticated] for every failure*/;
                    wrap_vault(vault: Vault, recipient: VerifiedOperatorKey,
                               aad: Uint8Array /*at most 1024 bytes: the caller's binding of purpose ("lead-grant" or "thread"), recipient seat, thread, key id, epoch*/): Uint8Array /*156*/;
                    open_wrap(sender: KeyGiver, aad, wrapped): Vault /*[vault_unauthenticated] for every failure*/ }
class KeyGiver { operator_id(): string; identity(): Uint8Array /*64*/ /*no constructor; only OperatorKey.verify_key_giver makes one*/ }
class VerifiedOperatorKey { static from_fingerprint(org_id, operator_id, identity, entered: string): VerifiedOperatorKey;
                    static from_invite_tag(invite_secret: Uint8Array, org_id, invitee_id, inviter_id, inviter_identity,
                                           tag: Uint8Array /*32, from invite_inviter_tag*/): VerifiedOperatorKey /*[operator_unverified] unless the tag is the one of these fields*/;
                    operator_id(): string; identity(): Uint8Array /*64*/ }
class Vault    { static generate(): Vault; wrap_to(recipient: VerifiedOperatorKey, aad): Uint8Array /*92*/;
                 seal_child(child: Vault, aad): Uint8Array /*60*/; open_child(aad, sealed): Vault /*[decrypt]*/;
                 seal_content_key(ck: ContentKey, aad): Uint8Array; open_content_key(aad, sealed): ContentKey;
                 reseal_secrets(did, sealed_secrets_json, to: Vault): string /*the same array, sealed under `to`; [decrypt] if any entry does not open*/ }
class ContentKey { static generate(): ContentKey; seal(aad, plaintext): Uint8Array; open(aad, sealed): Uint8Array }
generate_invite_secret(): Uint8Array   // 32 bytes, for the link fragment (K, in descriptor_members, is the other key in the clear)
invite_auth(invite_secret: Uint8Array): Uint8Array   // 32 bytes: the token the browser posts; the gateway stores its SHA-256
invite_inviter_tag(invite_secret: Uint8Array, org_id, invitee_id, inviter_id, inviter_identity /*64*/): Uint8Array   // 32 bytes
version(): string
```

## Attachments: `nyx-blob-1`, the descriptor, the export

The gateway is blind: it keeps the length and digest checks and the quotas on ciphertext sizes. The
page does the rest: it encrypts and decrypts the `nyx-blob-1` object in a stream, sniffs the first
bytes, applies the descriptor rules and the policy, checks the organisation images, and writes the
`.zip.age` export. The code follows the gateway's own `blob` module. Plaintext crosses to
JS only as `push` output; `K` only as a handle, sealed, or in `descriptor_members` (a JS string that
cannot be wiped: put it in the message body, pack, drop it).

```ts
class AttachmentKey { static generate(): AttachmentKey;                            // K, 32 bytes: a handle, no getter
                      static from_descriptor_item(body_json, index): AttachmentKey } // K out of a received descriptor
class ContentKey   { ...;  seal_attachment_key(key, thread_id, message_id, attachment_id): Uint8Array;
                           open_attachment_key(thread_id, message_id, attachment_id, sealed): AttachmentKey }

// Encrypt: header first, then push content in pieces of any size, then finish.
class BlobEncryptor {
  static new(key, size: number): BlobEncryptor                       // padded to the size class of `size`, see padded_size
  static for_organisation_image(key, size): BlobEncryptor            // the one 2 MiB class (padded 2_097_152, ct 2_097_736)
  header(): Uint8Array /*72*/;  push(content): Uint8Array;  finish(): Uint8Array /*the tail*/;
  size(), padded_size(), ct_size(): number;  digest(): Uint8Array /*32, after finish*/;
  descriptor_members(blob_id: string): string   // the descriptor item's JSON members: the ONE place K leaves, into the message body
}
// Decrypt: the object's 72-byte header arrives in the stream and is verified first.
class BlobDecryptor {
  static new(key, size, padded_size, digest: Uint8Array /*32*/): BlobDecryptor
  static for_attachment_key(key, kind: string, size, padded_size, digest: Uint8Array /*32*/): BlobDecryptor  // a key HANDLE (from open_attachment_key), no bytes of K; kind enforced as below, [invalid_argument] for an unknown kind
  static for_descriptor_item(body_json, index): BlobDecryptor        // key, sizes, digest and kind from the item; the kind is enforced (below)
  push(piece): Uint8Array      // plaintext of the chunks that opened; nothing is returned for a chunk that fails
  head_ready(): boolean;  head(): Uint8Array;  remaining(): number;  finish(): void   // finish() checks length, digest and zero padding
}

parse_attachment_body(body_json): string   // validated summary JSON, with NO keys: { text?, items: [{ kind, media_type, blob, digest, size, padded_size, ct_size, filename?, thumb? }] }
sniff_head(kind, head: Uint8Array): SniffResult   // { fits, media_type, extension? }: read what the bytes are, never what the descriptor says
policy_admits(policy_json, kind, padded_size): boolean
policy_sends_images(policy_json): boolean
source_receives_image(features_json): boolean
check_organisation_image(bytes): ImageSize   // { width, height, media_type }: a JPEG, or a GIF, WebP or APNG (<= 2 MiB, canvas <= 16384 px a side and 50 MP) that sanitize_animated leaves unchanged; throws [image_refused]
sanitize_animated(bytes, media_type: string): Uint8Array | undefined   // image/gif, image/webp or image/apng, <= 10 MiB: keeps only the parts the attachment protocol lists, in canonical form, no decoding. undefined for a PNG without an acTL chunk (a still); throws [image_refused] for everything else that is refused (wrong type or bytes, broken structure, frame outside the canvas, canvas over 16384 px a side or 50 MP, over 10 MiB)
check_thumbnail(thumb_b64url): void          // throws [image_refused]
sanitize_filename(name): string
padded_size(size): number   // the size class that holds `size`: 65_536 up to 65_536, then four per octave (1.25, 1.5, 1.75, 2 times 2^E), at most 25% over; [invalid_argument] above 100 MiB. 65_537 -> 81_920, 200_000 -> 229_376, 2 MiB and 10 MiB are classes
ciphertext_size(padded_size: number): number

// Export, the .zip.age made in the page (age v1, `age -d` opens it)
age_encrypt_stream(recipient /* age1... */): AgeEncryptor
age_encrypt_stream_passphrase(passphrase: Uint8Array /*UTF-8, 12..1024 bytes*/, log_n: number /*whole, 15..20 on wasm32; the app passes 18*/): AgeEncryptor
class AgeEncryptor { push(payload): Uint8Array /*header first, then whole sealed chunks*/; finish(): Uint8Array }
```

**Sizes are `number`s**, validated as whole byte counts from 0 to 100 MiB (`MAX_PADDED_SIZE` 104_857_600)
before any arithmetic, so a value such as 2^32 + 100 cannot wrap. `-1`, `0.5`, `NaN` and `Infinity` throw.

**Key custody.** `K` is a handle. It leaves wasm only sealed under the content key, or through
`BlobEncryptor.descriptor_members` into the descriptor, which travels inside the end-to-end encrypted message body.
`seal_attachment_key` uses the role subkey `nyx-org-web/attachment-key/v1` (a sealed blob of another
role does not open here) and the AAD `thread_id || 0x00 || message_id || 0x00 || attachment_id`; the
three ids must be non-empty and free of NUL, so moving a sealed key to another thread, message or
attachment does not open it. The sealed key is `12 + 32 + 16` bytes.

**Format** (`nyx-blob-1`, shared byte for byte with Nyx Android and the gateway): header 72 bytes
`NYXB 01 10 0000 salt(32) commitment(32)`; `K_enc` and the commitment from HKDF-SHA256 (salt as the
extract salt, `K` as IKM, info `nyx-blob-1/enc` and `nyx-blob-1/commit`); 64 KiB AES-256-GCM chunks,
nonce `00 00 00 || final(1) || u64_be(index)`, AAD = the header; only the last chunk carries `final`;
`ct_size = 72 + padded + 16 * max(1, ceil(padded / 65536))`; padding bytes are zero; the digest is the
SHA-256 of the whole object.

**Error kinds of a bad object**: `blob_truncated`, `blob_trailing_data`, `blob_bad_magic`,
`blob_unsupported_version`, `blob_unsupported_chunk_size`, `blob_reserved_not_zero`,
`blob_commitment_mismatch` (wrong key or header), `blob_chunk_authentication` (names the chunk),
`blob_digest_mismatch`, `blob_non_zero_padding`, `blob_invalid_parameters`. Also `blob_content_size`
(the encryptor was given more or fewer bytes than it was told), `descriptor` (a body or item the rules
refuse), `image_refused`. A decryptor or verifier that failed stays failed. Never show or store
the plaintext of an object whose `finish()` threw: pieces returned by `push` are chunk-authenticated
but only `finish()` proves the length, the digest and the padding.

**The kind is enforced inside the decryptor.** A `BlobDecryptor` made by `for_descriptor_item` or `for_attachment_key` sniffs the
first bytes when the first chunk opens and holds them to the item's `kind` (image: JPEG, PNG, GIF or WebP, and for `for_descriptor_item` the type its `media_type` claims, `image/apng` being PNG; video: MP4;
voice: MP4 or M4A; file: anything). A mismatch makes that `push` throw `[refused]` (the message names the
sniffed type) with none of the content returned, and every later `push`, `finish` and `head_ready`/`head`
refuse or stay empty: content of a refused kind never reaches JS. `new(key, size, ...)` has no kind and does
no such check; use `for_attachment_key` instead, so the first chunk of a refused kind never reaches JS. A `BlobEncryptor.push` that throws ends that object: `finish`
and `push` throw afterwards, and a new encryptor is needed.

**Policy.** Only `policy_admits` (kind and padded size against the organisation's `receive` and
`max_bytes`) runs in the page. The per-thread, organisation and global byte and item quotas stay on the
server, counted on ciphertext sizes; `THREAD_QUOTA_BYTES` and `THREAD_QUOTA_ITEMS` exist in
`blob::policy` as constants for the UI only.

**Differences from the gateway's implementation.**
- The header is the first 72 bytes of the stream and is verified there, so `BlobDecryptor` takes no
  separate header argument.
- `BlobEncryptor::with_salt` (fixed salt) exists in Rust only under the `test-support` feature (the
  crate's own tests turn it on through a dev-dependency) and is not exported.
- The gateway's `std::io` drivers are not ported; the streaming types are driven from JS.
- The gateway's `BlobKey` is `AttachmentKey` here, and `generate` returns a `Result` (the entropy
  source can fail in a browser).

**`age` for wasm32: it builds.** `age 0.12.1` with `default-features = false` compiles for
`wasm32-unknown-unknown` and runs in Chrome (the export tests open its files with the `age` crate's own
decryptor, natively and in the browser). With no `web-sys` feature the scrypt work-factor probe falls
back to a fixed guess, and `log_n` is always pinned by the caller. No armor, ssh, plugin or async: the file
is binary, which is what the gateway wrote. Passphrase files carry one scrypt stanza at `N = 2^log_n`;
`log_n` runs from 15 (32 MiB) to the gateway's top, 22, natively but only to 20 on wasm32: scrypt allocates `1 KiB * 2^log_n`,
and 2^21 and 2^22 (2 and 4 GiB) cannot be allocated there, where age panics and a panic is a trap. `log_n`
crosses as a JS number and is checked as a whole number before any narrowing (277 is refused, not read as
21). The app passes 18 (256 MiB of wasm memory, about a second). The floors are not configurable and
have no test-only escape: `log_n` under 15 and a passphrase under 12 bytes (the web app asks for 12
characters) throw `[invalid_argument]`.
Recipient files take an age X25519 public key. No fallback is needed, so none is built.

**Vectors and their sources** (`tests/vectors/`):
- `blob_fixture.json`, `sniff_fixture.json`: the shared fixtures, byte for byte the files Nyx Android and
  the gateway hold (the SHA-256 of the blob fixture is pinned in `tests/blob.rs`). The `padme` rows of the
  blob fixture are Android's old rule and nothing here reads them; the size classes are pinned in
  `tests/blob.rs` (`the_ladder_table_is_the_one_kotlin_and_swift_pin`). They carry Android's
  positive and negative cases (truncate, append, flip_bit, set_byte, swap_chunks, copy_chunk, reseal).
- `nyx-blob-1.json`: 7 objects (empty, small pdf, five bytes, exactly one chunk, two and four chunks
  padded with Padmé sizes, which receivers still accept, the organisation image class) and 30
  descriptor bodies with the gateway's verdicts, produced by the gateway's own code.
- `tests/blob.rs` also reseals objects with an implementation written from `hkdf` and `aes-gcm` only.

## Ratchet sessions (`navia-ratchet`)

Pairwise Olm (hybrid X25519 plus ML-KEM-768 handshake, then the Double Ratchet, vodozemac 0.12.0, with a post-quantum ratchet around it: envelope version 3) for the thread state the gateway keeps
sealed under CK. The module holds no state but the
pickle key: every account and session is a `Uint8Array` blob in and a new one out, and the page
stores each returned blob (with the gateway's compare-and-swap) before it uses it. The crate's own
`README.md` (`rust/navia-ratchet/README.md`) has the semantics, the ciphertext envelope and the
error table.

```ts
class RatchetEngine {
  constructor(pickle_key: Uint8Array /*32*/)          // copied into a wiped buffer; free() wipes the engine's copy
  new_account(): Uint8Array
  bundle(account): RatchetBundle                      // { account, ik /*32*/, otk /*32*/, kem /*1184*/, caps /*u8*/ }; call again to replenish, 256 unused at most
  identity_key(account): Uint8Array                   // 32
  start_outbound(account, peer_ik, peer_otk, peer_kem /*1184*/, peer_caps): Uint8Array   // a session blob
  accept_inbound(account, pinned_peer_ik: Uint8Array | undefined, ct): RatchetInbound
  //   { account, session, peer_ik /*32*/, plaintext }
  encrypt(session, plaintext: Uint8Array): RatchetEncrypted         // { session, ct }
  decrypt(session, ct): RatchetDecrypted                            // { session, plaintext }
  session_id(session): string
  pq_epoch(session): number                                        // completed post-quantum epochs; both sides count alike, one apart at most
}
ratchet_message_kind(ct): "pre_key" | "normal"   // the envelope header only
ratchet_is_pre_key(ct): boolean
ratchet_kem_hash(kem): Uint8Array                // kh, SHA-256 of a bundle's KEM key, 32 bytes
ratchet_pre_key_session_id(ct): string
ratchet_pre_key_one_time_key(ct): Uint8Array     // 32 bytes; throws malformed for a normal or truncated message
```

A failed call throws an `Error` named `RatchetError` with a `code` property and the message
`[code] text`. The codes are `duplicate`, `gap`, `bad_mac`, `missing_one_time_key`,
`mismatched_identity_key`, `non_contributory_key`, `malformed`, `bad_pickle`, `internal`, and
`invalid_argument` for a key of the wrong length. A failing call changes nothing: the blob the
caller holds stays valid. The result classes keep their plaintext in a wiped buffer and hand JS a
copy per getter; `free()` them when done. The input plaintext and the pickle key are copied into
wiped buffers; the caller `fill(0)`s its own arrays.

The vectors (`rust/navia-ratchet/tests/vectors/ratchet-v3.json`) run through the plain-Rust half
natively and through these exports in Chrome (`tests/ratchet.rs`). The crate's `wasm` feature
turns on vodozemac's `wasm_js` (getrandom's browser backend); it is on in this crate's dependency.

## Formats, frozen

- **Sealed**: `nonce (12) || ciphertext || tag (16)`, AES-256-GCM, fresh random nonce, the caller's
  AAD, under the role subkey above.
- **Wrapped vault key**: `ephemeral X25519 public key (32) || sealed`, the AEAD key being
  `HKDF-SHA256(ikm = X25519(ephemeral, recipient), salt = none, info = "nyx-org-web/wrap-ovk/v1" ||
  ephemeral pk || recipient pk)`. A low-order recipient key is refused. HPKE-shaped, not HPKE.
  92 bytes. The blob names no sender and has no opener of its own: a rotation or a vault wrap signs it (next items).
- **Rotation wrap**: 156 bytes, `wrapped OVK (92) || Ed25519 signature (64)`. The OVK is wrapped as above
  with the statement `0x08` over the recipient's org id, operator id and identity, the rotator's
  identity, the epoch and the rotation link as associated data, and the signature is the rotator's,
  `verify_strict`, over `statement || wrapped OVK`. The statement's body is `recipient identity (64)
  || rotator identity (64) || u32be(epoch) || link (32)`. The link is `HKDF-SHA256(ikm = the OVK the
  rotation replaces, salt = none, info = "nyx-org-web/rotate/v1")`: it is never sent, and only a
  holder of the outgoing OVK computes it, so only such a seat makes a wrap that the remaining seats
  open, and a seat opens one only while it holds that OVK. Known answer (`src/vault/tests.rs`): for
  the rotator whose X25519 secret is `01` x 32 as `op-1` and the recipient `02` x 32 as `op-2` in
  `org-1`, epoch 2, the outgoing OVK `04` x 32 (link
  `e6199ec52b9436035cc81008800e721092bb0f64bea475dcbec74a57dbeff4a3`), the new OVK `05` x 32,
  ephemeral secret `09` x 32 and nonce `000102..0b`, the wrap starts `57db4b359f23ae5e` and the
  signature is `1b445debcffe5116364a8c2b14bb12631a8305beba51e26e47a7eb924b43572c9bbcdc965361cf7f1e050d49dc33c322f856bdb59d1b19fc84abb4bcb858b30e`
  (computed outside these crates with Python's hmac and `cryptography`).
- **Vault wrap**: 156 bytes, `wrapped vault key (92) || Ed25519 signature (64)`, a rotation wrap without
  the rotation link. The associated data is `"nyx-org-web/op-auth/v1" || 0x00 || 0x09 ||
  u16be(len(org_id)) || org_id || recipient identity (64) || sender identity (64) || u32be(len(aad)) ||
  aad`, `aad` being the caller's (at most 1024 bytes), and the signature is the sender's,
  `verify_strict`, over `statement || wrapped key`. The statement has no operator id, because only one
  of the two seats' handles is at hand on each side: the caller's `aad` binds the purpose
  (`lead-grant` or `thread`), the recipient's seat, the thread, the key id and the epoch.
  Known answer of the statement (`src/vault/tests.rs`).
- **Child vault key**: 60 bytes, the plain sealed layout, holding the child under the subkey
  `HKDF-SHA256(parent, info = "nyx-org-web/child-vault/v1")`, with the caller's `aad`.
- **Invite auth token**: 32 bytes, `HKDF-SHA256(ikm = the 32-byte invite secret, salt = none, info =
  "nyx-org-web/invite-auth/v1")`. The gateway stores its SHA-256.
- **Invite inviter tag**: 32 bytes, `HMAC-SHA256(key = HKDF-SHA256(ikm = the invite secret, salt = none,
  info = "nyx-org-web/invite-tag/v1"), message = statement 0x05)`, the statement being over the org
  id and the invitee's seat id (as the operator id) with the body `u16be(len(inviter_id)) ||
  inviter_id || inviter identity (64)`. Only a holder of the link recomputes it, so the gateway
  cannot name another inviter, identity or seat for an invite. It is checked in constant time.
  Known answers for both, from outside the crate: `tests/vectors/invite.json` (also read by the
  server and the web app).
- **Own vault key**: 64 bytes, `u32be(epoch) (4) || nonce (12) || ciphertext (32) || tag (16)`, the
  sealed part holding the OVK under `HKDF-SHA256(ikm = the 32-byte X25519 secret, salt = none, info
  = "nyx-org-web/own-ovk/v1")`. The associated data is statement `0x07` whose body ends in
  `u32be(epoch)`, and the epoch is also the clear prefix, so a reader rebuilds the associated data
  from the prefix and compares the prefix with the epoch it expects only after the AEAD opened. The
  key is independent of the Ed25519 seed and of the wrap key, and the seal still opens when the
  operator key moves to another passkey (the X25519 secret is the same). Known answers (`src/vault/tests.rs`): for the
  operator whose X25519 secret is `01` x 32, the key is
  `70ecdcb3a2b45d521bfdad4802f7d76828dcf5a313cf7ccc5456ae1ef302d597`; as `op-1` in `org-1` at epoch
  `0x01020304` with the nonce `000102..0b` and the OVK `03` x 32, the blob is
  `01020304000102030405060708090a0b75c452d6be6f3eb2cb9dba95795a933d33da4bbf6bfbf1a741844c75290e0896ea93040130b1807af7966c1eea2fb981`
  (computed outside these crates with Python's hmac and `cryptography`).
- **Identity**: `X25519 public key (32) || Ed25519 verifying key (32)`, 64 bytes. The Ed25519 seed is
  `HKDF-SHA256(ikm = the 32-byte X25519 secret, salt = none, info = "nyx-org-web/op-sign/v1")`, so the
  sealed operator key (60 bytes, unchanged) gives the same identity after every open. An identity
  whose Ed25519 half does not decode or is of small order is `[invalid_argument]`.
- **Statement**, what every signature and fingerprint covers: `"nyx-org-web/op-auth/v1" || 0x00 ||
  kind (1) || u16be(len(org_id)) || org_id || u16be(len(operator_id)) || operator_id || body`. Ids
  are 1 to 128 bytes. Kinds: `0x01` grant (body: the invite verifying key), `0x02` claim (the
  invitee's 64-byte identity), `0x03` endorse (the endorsed identity), `0x0A` key giver (the trusted identity: the same body as `0x03`, so the same seat has one signature of each kind and neither verifies as the other), `0x04` fingerprint (the
  identity), `0x05` inviter (an invite's inviter tag: the invitee's seat as the operator id, and as
  the body `u16be(len(inviter_id)) || inviter_id || inviter identity`; the message of an HMAC, never
  signed), `0x07` own vault (body: the seat's own identity and the epoch as `u32be`; associated data
  only, never signed), `0x08` rotation (body: the recipient's identity, the rotator's identity, the
  epoch as `u32be`, the 32-byte rotation link of the outgoing OVK; associated data of the wrap and
  the start of what the rotator signs), `0x09` vault wrap (see above; it has no operator id slot). `0x06` is reserved and unused: a test pins that no kind takes it. A signed
  statement of one kind is never the prefix of another's, since the kind byte comes first.
- **Invite key**: Ed25519, seed `HKDF-SHA256(ikm = the 32-byte invite secret, salt = none, info =
  "nyx-org-web/invite-sign/v1")`. It exists inside one call.
- **Grant**: `invite verifying key (32) || Ed25519 signature (64)` of the inviting operator over
  statement `0x01` for the invitee's id. **Claim**: the invite key's 64-byte signature over statement
  `0x02` for the invitee's own identity. **Endorsement**: an operator's 64-byte signature over
  statement `0x03` for a key it verified. **Key-giver trust**: an operator's 64-byte signature over
  statement `0x0A` for a key it verified (`trust_key_giver`; known answers in `tests/vectors/key_giver.json`). Ed25519 is deterministic; every check is `verify_strict`.
- **Fingerprint**: the first 15 bytes of `SHA-256(statement 0x04 over the identity)` as 24 characters of
  Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, most significant bit first), written in six
  groups of four joined by `-`. Known answers (`src/vault/tests.rs`): the operator whose X25519 secret
  is `01` x 32 has `K4KE-1Z8W-2BEF-P0D9-XWGE-45JH` as `op-1` in `org-1`; `02` x 32 has
  `NX71-CE82-MAA7-RVYR-WQ2W-QX9S` as `op-2`. Typing a code folds case, drops `-` and white space, and
  reads `O` as `0` and `I` or `L` as `1`.
- **Sealed DID secret**: the JSON of a `navia_didcomm::secrets::Secret`, sealed under the OVK's
  DID-secret subkey with AAD `did || 0x00 || kid`, so a sealed secret moved to another DID or key id
  does not open.
- **Inputs are bounded**: a frame or message over 8 MiB, more than 4 sealed secrets, more than 8
  routing keys, a DID over 2048 bytes, and a PRF output or invite secret over 4096 bytes are errors.

## Operator key authentication

`Vault.wrap_to`, `OperatorKey.wrap_rotation` and `OperatorKey.wrap_vault` take a `VerifiedOperatorKey` and nothing else. The old form, any 32 bytes, would
have wrapped the vault key to whatever key the gateway handed the page. A handle exists only through
these five calls, each rooted in the acting browser's own key or in a channel the gateway is not on:

1. `operator.verified(org_id, operator_id)`: this browser's own key.
2. `operator.verify_invited(org_id, invitee_id, identity, grant, claim)`: a seat this key invited.
   The grant is this key's signature over a key derived from the invite secret; the claim is the
   invitee's signature, under that invite key, over its own identity.
3. `VerifiedOperatorKey.from_invite_tag(invite_secret, org_id, invitee_id, inviter_id,
   inviter_identity, tag)`: the inviter, whose seat and identity are bound into the invite's tag
   under a key only the link's secret derives. The link must have come to the invitee outside the
   gateway.
4. `VerifiedOperatorKey.from_fingerprint(org_id, operator_id, identity, entered)`: a code a person
   typed in after the other operator read it out over another channel.
5. `operator.verify_endorsed(org_id, operator_id, identity, endorsement)`: this key's own earlier
   `operator.endorse(handle)` of a key it verified by 2 to 4.

Every signature taken as proof is checked under the calling key's own verifying key, or under an
invite key that this key granted. Another operator's grant, claim or endorsement is never a trust
root: there are no chains. A seat that cannot be verified is not re-wrapped to; it gets a new invite
link. Every failed signature, tag or code check is `[operator_unverified] operator key is not
verified`, which does not say which check failed. Wrong shapes (an identity not 64 bytes, a grant not 96, a claim or endorsement not 64) are
`[invalid_argument]`.

No export signs caller-supplied bytes. An operator key signs a grant over a key it derives from an
invite secret inside the call, and an endorsement of a `VerifiedOperatorKey`; an invite key signs
only the caller's own identity. No export computes the code of a foreign identity: the other seat's
code comes from a person, and the page must not show the gateway's key's code for comparison by eye.

### What it claims, and what it does not

> A gateway that serves the published web app cannot obtain a vault key by supplying a key of its
> own: a browser wraps a vault key only to its own key, to a key certified through an invite link
> that browser issued or accepted, or to a key whose code its operator typed in after receiving it
> from the other operator outside the gateway. A gateway that serves a different web app is not bound
> by this; the published build hashes make such a change detectable, not impossible.

It does not stop hostile JavaScript, which can compute a matching code itself. Nothing here is bound
to an OVK epoch, so a signature for a removed seat (or the old key of a reset one) still verifies;
a rotation by such a seat is refused because it does not hold the OVK that the rotation replaces
(see "Rotation"), and the roster below covers the rest. Anyone holding an invite link can claim that
seat, because the link carries the secret that signs the claim; the link holds no vault key, so a
stolen link does not open any case, but a grant stays valid after the gateway consumes the invite,
so consumption is the gateway's policy, not cryptography.

### What a web app does with it

- **Custody.** Keep the `OperatorKey` handle while unlocked, beside the vault: signing and
  verification need it. Free it in `lock()` and on every error path.
- **First admin.** No certificate: `operator.seal_vault(vault, org_id, me, epoch)`, and upload
  `pk_op = operator.identity()`. A seat that enrols without an invite link always creates a new
  vault, so the screen says so ("You are creating this organisation's vault"). A hostile gateway
  can cause a split vault this way but learns no key.
- **Create an invite.** With `self = operator.verified(org_id, me)`:
  `grant = operator.grant_invite(org_id, invitee_id, secret)`,
  `tag = invite_inviter_tag(secret, org_id, invitee_id, me, operator.identity())` and
  `token = invite_auth(secret)`. The gateway stores `{invitee_id, SHA-256(token), tag, grant}` and
  the inviter's identity; the link is `/invite/<id>#<secret>`. The link must reach the invitee
  outside the gateway (never in a message the gateway sends).
- **Enrol with an invite.** `inviter = VerifiedOperatorKey.from_invite_tag(secret, org_id,
  me, inviter_id, inviter_identity, tag)`; `claim = operator.claim_invite(org_id, me, secret)`;
  `pin = operator.endorse(inviter)`; the operator key is sealed under the new passkey's KEK
  (`Kek.from_prf`). The gateway stores the claim, the endorsement and the invite's grant next to
  the seat. The link carries no vault key: a Lead takes the OVK, and a Handler a thread's key, by a
  signed `wrap_vault` from a seat that vouches for this key.
- **Roster.** For each enrolled seat, build a handle in this order and stop at the first that
  succeeds: (a) the seat is me, `verified`; (b) `invited_by == me`, `verify_invited`;
  (c) an endorsement by me is present, `verify_endorsed`; (d) none: the seat is unverified. Never
  accept another seat's endorsement or grant.
- **Fingerprint.** The profile shows the seat's own code from `operator.fingerprint(org_id, me)`.
  For an unverified seat the admin types or pastes the code that seat read out over another
  channel: `VerifiedOperatorKey.from_fingerprint(org_id, seat_id, identity, typed)`, then
  `operator.endorse(handle)`, then upload. Never display the gateway-supplied key's code for
  comparison by eye, and never offer a "matches" button.
- **Rotation.** The rotator makes a new OVK and content key and wraps to itself and to every
  remaining seat it holds a handle for. A seat without a handle loses its vault row and gets a
  fresh invite link. Before committing, the admin confirms two lists by name: "keeps access" and
  "needs a new link". Removal means not wrapping to the seat; there is no revocation object.
- **Reset and a new passkey.** Another passkey seals the same operator key under its own KEK, so
  every certificate stays valid. A reset or re-enrolment makes a new key: the gateway deletes that seat's grant, claim and every
  endorsement by or for it, and the seat's own earlier grants and endorsements stop verifying.
  Affected seats fall back to a fingerprint check or a new link. Safety must never depend on the
  gateway deleting them.
- **Roster of the current epoch.** Seal a list of `(operator_id, identity)` under the new content
  key with `ContentKey.seal` (no new wasm API). The next rotator wraps only to seats that are both
  in that roster and verified. This stops the gateway re-listing a removed seat, or a reset seat's
  old key, whose old signatures still verify.

## Own vault key authentication

The previous section stops a hostile gateway from getting the vault key. This one stops it from
substituting a vault key or a content key for a seat that is already enrolled. A gateway knows every seat's public
key and can make an anonymous `wrap_to` box to it, so an open that accepts a wrap from anyone lets
it choose the key the seat then seals with. Every sealed vault key in the gateway's store is written
by the seat's own browser (the first Lead, or a Lead that opened a signed grant), so writer and reader are the same key and a symmetric seal under a key only that seat holds
is enough.

`OperatorKey.seal_vault(vault, org_id, operator_id, epoch)` seals the OVK to the seat itself and
`OperatorKey.open_vault(org_id, operator_id, epoch, sealed)` is the one call that takes an OVK out
of the gateway's store (layout under Formats, "Own vault key"). The AEAD open is the check: there is
no separate verification to skip. `epoch` is the OVK epoch the seal is made under, a whole number
from 1 to 4294967295 that crosses the boundary as a JS value and is checked in wasm like the
rotation's (a value that is not that is `[invalid_argument]` on `seal_vault` and
`[vault_unauthenticated]` on `open_vault`). The handle carries no epoch, so naming the right one at
`seal_vault` is the caller's. Nothing but a `Vault` handle goes into `seal_vault`, so no export
seals caller-supplied bytes. Statement kind `0x07` is associated data only and is never signed, so
it cannot be replayed as a signed statement. `Vault.wrap_to` is unchanged and has no opener: the
anonymous open that once existed under `test-support` is gone, and a rotation wrap opens only
through `open_rotation`, which checks a signature.

Every blob that does not open as this seat's own seal for this organisation and seat is
`[vault_unauthenticated] vault key is not the one this seat sealed`, never `[decrypt]`: another key,
another organisation or seat, a tampered (the four epoch bytes included), truncated or extended
blob, a 92-byte wrap, another role's blob (a 60-byte one is too short). A bad id is
`[invalid_argument]`, checked before the blob.

The blob is authenticated first, under the epoch its own prefix names, and the prefix is compared
with the epoch the caller expects only after that. A blob that opens but names another epoch is
`[vault_epoch] vault key is sealed for another epoch`: a genuine seal of this seat, made under an
epoch other than the expected one, such as one from before a rotation. It is never a tampered blob,
and it names no epoch. Relabelling a seal does not help: a seal whose prefix was changed to the
expected epoch fails the tag and is `[vault_unauthenticated]`. `[vault_epoch]` is a hard stop like
`[vault_unauthenticated]`: do not retry at another epoch, which only finds the epoch the seal
carries. The content key needs no mechanism of its
own: once the OVK is authentic a substituted sealed content key was not sealed under it and
`Vault.open_content_key` returns `[decrypt]`; the web app turns that into the same refusal at
unlock.

### What it claims, and what it does not

> A gateway that serves the published web app cannot make an enrolled seat unlock into a vault key or
> a content key of the gateway's choosing: a browser opens only a vault key that the same seat's key
> sealed at enrolment, and a content key only under that vault key. An invite link carries no vault
> key, so a link the gateway supplies itself gives it nothing to substitute. A seal opens only at
> the epoch it was made for, so an older seal of the seat cannot be passed off as a later epoch's.
> The gateway can still withhold these values, or return an older one the seat itself sealed,
> labelled with its true epoch: the module cannot tell a browser that this is old, only the web
> app's own record can (see "Own-seal floor" below). A gateway that serves a different web app is
> not bound by this.

Not covered: a gateway that serves different JavaScript. An invite link carries no vault key, so
re-enrolment through a link the gateway supplied gives it no seat's key to replace; a Lead's vault
key comes only from a signed `wrap_vault` of a seat that this browser vouches for.
Withholding is not a key compromise: a missing sealed content key leads a Lead to make a new one
under the real OVK, and a report of "not enrolled" leads to a new vault; the gateway learns no key
in either case. The module keeps no epoch of its own: the epoch it is given to expect is the web
app's, and a browser that has no own-seal floor yet accepts the epoch it is told. A pre-rotation
seal still opens at its own epoch (and its old sealed content key under it): what the binding stops
is presenting it as the seal of a later epoch, and the floor stops serving it to a seat that has
already moved on.

### What a web app does with it

- **Own-seal floor.** The web app keeps, per `(org_id, operator_id)` in the browser, the highest
  epoch at which this seat has stored or opened its own seal. This is not the organisation's epoch
  mark: the organisation epoch moves when a rotation is announced, the floor only when this seat's
  own seal at that epoch exists. Before `open_vault` the web app refuses, without calling the
  module, an own seal whose epoch is below the floor, and the `epoch` it then passes is the one the
  gateway names for that seal. Without this a removed seat that still holds the previous vault key
  gets through: the gateway serves the seat's old seal at its true epoch together with a rotation
  that seat made, `open_vault` succeeds because the seal is genuine and its epoch matches, and
  `open_rotation` succeeds because the rotator holds that vault key. The floor is raised only after
  the upload of the new own seal is acknowledged, so a lost upload does not lock the seat out. A
  browser with no floor accepts the epoch it is told.
- **Unlock.** After `kek.open_operator_key`, `vault = operator.open_vault(org_id, operator_id,
  epoch, sealed)`, with the seat's own epoch as the floor check above allows. Then, if there is a sealed
  content key, `vault.open_content_key(aad, ..)`; a failure there is rethrown as
  `vault_unauthenticated` (not `decrypt`, which pages read as a wrong key). On either failure
  free both `vault` and `operator` and hold nothing.
- **On `vault_unauthenticated` or `vault_epoch`, refuse.** Send the tab to sign-in with a reason
  such as "The server returned a vault key this account did not seal. Your keys were not opened.
  Contact a Lead of your organisation." No fallback: no enrolment
  screen, no bootstrap, no retry with any other open, no cached keys. A content key is bootstrapped
  only for an unlocked seat that has none sealed.
- **After an invited enrolment**, a `[decrypt]` when attaching the content key is rethrown as
  `vault_unauthenticated` and must not fall through to a bootstrap.
- **Adding a passkey** passes the sealed vault key through unchanged (same operator key, sealed
  again under the new passkey's KEK). A reset or re-enrolment makes a new key, so the seat needs a
  new invite link and its keys granted again.
- **`wrap_to`** still returns a blob for a verified seat, but no seat opens one and the web app
  never uploads it as a seat's own sealed vault key. A rotation uses `wrap_rotation` and
  `open_rotation` instead.
- **Receiving a rotation.** The seat opens its current vault first (`open_vault` of its own seal, at
  an epoch that passed the own-seal floor, never one the gateway named unchecked), builds a handle for the rotator from its `OperatorKey` alone
  (`verify_invited` or `verify_endorsed`), checks the signature with `open_rotation(current_vault,
  ..)`, opens, and immediately calls `seal_vault` at the new epoch and uploads, so later unlocks
  depend only on its own seal. A seat that holds no current vault, or has no handle for the rotator,
  refuses and gets a new invite link. There is never an anonymous open.
- **Re-enrolment is never silent.** The invite secret is read only from the fragment of a
  navigation that began on the invite URL (the initial `location` of a fresh page load), never
  after a redirect from another route and never while a session is unlocked; the page clears it
  from the address bar after reading it. Before it claims the seat the screen shows the
  organisation and the inviter's id from the invite and requires an explicit confirmation. The
  browser keeps a non-secret marker per `(org_id, operator_id)`, written on a successful enrolment
  or unlock (`localStorage`: the id and the seat's `identity()`, no key); when the server reports
  the seat as not enrolled, or returns a different identity for a marked seat, the page warns
  before it offers enrolment. The marker is a hint that a new browser lacks.

## Who may give vault keys

An endorsement (and every other way to a `VerifiedOperatorKey`) says whose key a seat holds: identity
only. It does not say that the seat may hand this key a vault key. A seat that was merely vouched for
(one this key invited, one a code was typed for) could otherwise plant keys. So accepting a vault wrap
needs a second, separately signed fact, "I take vault keys from this seat":

1. `signature = operator.trust_key_giver(handle)`: this key signs statement `0x0A` over the seat. Call it
   only after a human act (a code typed in a key-receiving dialog, an explicit switch); never as a side
   effect of enrolling or of an endorsement. The gateway stores the 64 bytes next to the seat.
2. `giver = operator.verify_key_giver(org_id, operator_id, identity, signature)`: a `KeyGiver`, only if
   this very key signed it. Another seat's signature, an endorsement (`0x03`) and a signature for
   another seat id, organisation or identity are `[operator_unverified]`. Wrong shapes (an identity
   not 64 bytes, a signature not 64) and bad ids are `[invalid_argument]`.
3. `operator.open_wrap(giver, aad, wrapped)`, below.

The kind byte is inside the signature, so a database column or a flag in a response never upgrades
trust: a stored endorsement does not verify as a key-giver trust and the other way round. `KeyGiver`
has no constructor, no copy and no conversion from a `VerifiedOperatorKey`. Giving keys
(`wrap_vault`, `wrap_rotation`) still needs only identity vouching. Rotation does not use this:
`open_rotation` stays on identity vouching, because the rotator must also hold the OVK the seat holds
now.

## Vault wraps and child keys

The vault key of a thread (a `Vault` like the OVK) reaches a Handler, and the OVK a new Lead, in a
signed wrap, and a thread's key sits under the OVK for the Leads:

- `operator.wrap_vault(vault, recipient, aad)` is `wrap_rotation` without the rotation link: the key
  wrapped to a `VerifiedOperatorKey`, plus the sender's signature over the statement `0x09` (org,
  recipient identity, sender identity, `aad`) and the wrap: 156 bytes. `aad` is the caller's, at
  most 1024 bytes, and binds the purpose (`lead-grant` or `thread`), the recipient's seat, the
  thread, the key id and the epoch. Longer is `[invalid_argument]`.
- `operator.open_wrap(sender, aad, wrapped)` opens it only if `sender`, a `KeyGiver` this browser
  holds (`verify_key_giver`), signed it for this key and this very `aad`. Every failure is
  `[vault_unauthenticated]`: a sender this browser has not trusted as a key giver (a wrap signed by
  another key), another recipient, organisation or
  `aad` (a changed key id or epoch included), a flipped bit anywhere, a truncated blob, a rotation
  wrap or an unsigned wrap or an own seal. There is no open that skips the signature.
- `vault.seal_child(child, aad)` and `vault.open_child(aad, sealed)` seal one vault key under
  another (60 bytes, subkey `nyx-org-web/child-vault/v1`). A wrong parent, `aad`, a tampered blob
  or another role's blob (a content key sealed under the same parent) is `[decrypt]`.

## Rotation

A rotation mints a new OVK (and a new content key) in the rotator's browser and gives it to every
seat that stays. Three calls carry it; everything else is the calls that exist:

1. `operator.wrap_rotation(current_vault, new_vault, recipient, epoch)`: the OVK wrapped to a
   `VerifiedOperatorKey` (a handle the rotator holds for that seat, from the roster or a typed
   code), with statement `0x08` over the recipient's org id, operator id and identity, the rotator's
   identity, `epoch` and the rotation link of `current_vault` as associated data, plus the rotator's
   signature over the statement and the wrap: 156 bytes. `current_vault` is the OVK this rotation
   replaces, which the rotator holds because it is a current seat. `epoch` is the organisation's
   vault epoch after the swap, a whole number from 1 to 4294967295. It crosses the boundary as a JS
   value and is checked in wasm, because a wasm-bindgen `u32` argument is reduced modulo 2^32 by the
   call (4294967298 would read as 2, 2.9 as 2, "2" as 2): a value that is not a number, not whole or
   out of that range is `[invalid_argument]`. The gateway keeps the blob as opaque bytes and need
   not know the length.
2. `operator.open_rotation(current_vault, org_id, operator_id, rotator, epoch, wrapped)`: opens it
   for the seat `operator_id` of `org_id`. `current_vault` is the OVK this seat holds now, opened
   from its own seal (`open_vault`) before the rotation is looked at. `rotator` is a
   `VerifiedOperatorKey` that this browser builds for the
   seat it expects the rotation from (`verify_invited`, `verify_endorsed`, `from_fingerprint` or
   `from_invite_tag`, which need no open vault); the handle's organisation must be `org_id`. The
   signature is checked before anything is decrypted. Every failure is the one error,
   `[vault_unauthenticated] vault key is not the one this seat sealed`: another rotator, another
   epoch (either way) or an `epoch` that is not a whole `u32` of at least 1 (a fraction, a value of
   2^32 or more, a negative, a string, a `BigInt`, `NaN`, `null`), another recipient key, seat or
   organisation, a rotator handle of another organisation, a rotator that does not hold
   `current_vault` (a seat that a rotation removed, or one that never had it) or a `current_vault`
   that is not the one the wrap links to, a flipped bit anywhere in the 156 bytes, a truncated or
   extended blob, a wrap with no signature, another role's blob, an own seal. Only an empty or over-long id is
   `[invalid_argument]`, checked first, as in `open_vault`. There is no open that skips the
   signature, and no fallback to `open_vault`. The seat should call `seal_vault`
   at once and upload that, as for any new OVK, so later unlocks depend on its own seal only.
3. `vault.reseal_secrets(did, sealed_secrets_json, to)`: the sealed secrets of one DID, the JSON
   array of `{id, sealed}` the gateway stores (at most 4), each opened under `vault` with
   `did || 0x00 || id` as associated data and sealed under `to` with the same associated data.
   The result is the same array in the same order, so it opens under `to` wherever the input
   opened under `vault`. A secret is in the clear only inside the call, in a wiped buffer, and
   nothing but the sealed blobs is returned. `[decrypt]` if any entry does not open under
   `vault` for that `did` (a wrong key, DID or key id, a tampered blob, a blob that is not
   base64url), and then nothing is returned; `[malformed]` if the input is not that array;
   `[invalid_argument]` for more than 4 entries.

What the web app needs for the rest of the swap needs no new call:

- **The content-key ring.** Each content key is sealed under the new OVK with the existing
  `new_vault.seal_content_key(ck, aad)` and opened with `open_content_key(aad, sealed)`; the
  rotator holds the old keys in memory (it opened them with the old vault) and passes each
  `ContentKey` handle to `seal_content_key` of the new vault, with the AAD of its ring id. A
  `ContentKey` never leaves wasm in the clear.
- **Ratchet state of an open thread.** `old_ck.open(aad, state_sealed)` gives the state blob
  and `new_ck.seal(aad, blob)` seals it again with the same associated data. The blob is what
  `RatchetEngine` made: a pickle encrypted under the engine's pickle key, so what crosses to the
  page between the two calls is that ciphertext, as at every ordinary state advance. (The pickle
  key is the engine's own, not a vault key.) The swap needs no wasm call of its own for it.
- **Checks before the output leaves.** Re-open each output under the new keys with the same
  calls (`open_vault`, `open_content_key`, `ContentKey.open`, and `reseal_secrets` back to the
  old vault or a pack or unpack), before uploading them.

### What it claims, and what it does not

> A browser takes a new vault key from a rotation only if a key that this browser itself holds a
> handle for signed it for this seat, this organisation and this epoch, and that key's holder
> showed that it holds the vault key this browser holds now. A gateway that wraps a
> vault key of its own to a seat's public key, replays an earlier rotation at another epoch or for
> another seat, serves a rotation by a seat the browser has no handle for, or serves a rotation that
> a removed seat made with the old vault key (the one it still knows), gets
> `[vault_unauthenticated]` and no key.

Not covered: the signature is not bound to the rotator's operator id, only to its identity (the
handle names the id the browser expects; a key that signs under another id is the same key). A
rotation is only as good as the handle: a handle built from a code that the operator typed in
without checking it against the other operator out of band stops nothing. The epoch is the caller's:
the module does not remember an epoch, so a gateway that replays an old rotation at the epoch that
the old rotation was made for is stopped only by the web app's epoch mark (a seat that already moved
on rejects a lower epoch itself), and the web app compares it as a JS number, so the `epoch` it
passes to `open_rotation` has to be that number and not a value reduced elsewhere. The link proves
that the rotator holds the OVK that the opening seat holds, not that the rotator is a member now: a
removed seat holds the OVK before the one it was removed by, so it cannot rotate a seat that already
took that rotation, but it can rotate a seat that has not taken it yet (that seat still holds the
older OVK). The web app closes that window with the epoch mark and the roster of the current epoch:
before it opens a rotation it opens its current vault and the roster sealed under the current
content key, and refuses a rotator that is not in the roster. A removed seat keeps whatever it
opened before; a rotation protects what is sealed after it.

## One DID's secrets per unpack

navia-didcomm's unpack requires that the recipient keys the resolver finds belong to a single DID
(`message/unpack/authcrypt.rs:123`, "Validate that all our keys belong to the same DID"). A frame
addressed to two DIDs whose keys the store holds does not unpack (`[malformed]`; the messaging library
behaves the same). So each call takes one DID's secrets: `sealed_secrets_json` with entries of two
DIDs is `[invalid_argument]`, and a frame for several recipients is unpacked once per recipient DID
with that DID's secrets. `tests/interop.rs` pins both.

## What `unpack` proves

`unpack` returns a message only when its sender is proven: the frame is authcrypted, the message's
`from` is the DID of the key that authcrypted it, and `created_time` and `expires_time` are present
and current (`expires_time` after now, `created_time` at most 24 hours ahead). A plaintext frame, a
bare signed message (a signature never proves a sender), an anoncrypt frame around a message that is
not authcrypted, and an authcrypt message whose `from` names another DID than its key are
`[sender_not_proven]`; a frame past its `expires_time` is `[expired]` and one created too far ahead
is `[not_yet_valid]` (both decided by the browser clock; only the second clears with time); a
message with a proven sender that lacks a time field is `[malformed]`. A frame sealed by `pack_routed`
is proven once the forward is opened (by the mediator) and its attachment is passed to `unpack`; the
forward itself carries no sender and is refused.

A frame whose sender key id names a DID this module will not resolve (did:web, did:pkh, ...) is
`[unsupported]` with no lookup; the same for a forward's `next` and a JWS signer. Tested.

## DID validation

A regex that wants `[VESA]z...` in every segment of a `did:peer:2` would refuse every DID the apps
mint, since a did:peer service segment is base64url JSON with no `z` (`.SeyJ0...`). The validator
here is `did:key:z<multikey>`, `did:peer:0z<multikey>`, and `did:peer:2` followed by one or more
`.[AEVID]z<multikey>` or `.S<base64url JSON object or array>`, at most 2048 bytes, ASCII, each
multikey one of Ed25519, X25519, P-256, P-384, secp256k1 with its exact length and no leading `1`
(that last rule keeps the did:key decoder's base58 underflow out). Both `did:peer:2` (bare) and
`did:key:z111...` (133 ones) panic in the libraries when unguarded; the tests check that.

## Memory hygiene, and what the caller must do

In wasm: every key is `Zeroizing` or scrubbed on drop; DID secrets are serialised into a pre-sized wiped buffer, opened one at a time when
navia-didcomm asks for that key id, and the `Secret` copies the resolver hands out are scrubbed.
PRF outputs and invite secrets come in as `Uint8Array`s and are copied into a wiped buffer.

What it cannot reach, and the caller must do:

- The JS `Uint8Array` you passed as a PRF output or invite secret is your copy: `fill(0)` it as soon as
  the call returns.
- `Kek`, `OperatorKey`, `Vault` and `ContentKey` handles hold keys until freed: call
  `.free()` when done (a `Kek` after it opened or sealed the operator key). An `OperatorKey` held for signing
  is freed in `lock()` and on every error path.
- Plaintext returned by `ContentKey.open` is a JS value; JS strings cannot be wiped.
- The copy of a `Secret` that navia-didcomm itself makes inside an unpack and drops.

## Build and test

```sh
rust/navia-wasm/build.sh                       # pkg/, runs js/smoke.mjs, prints the SRI value and the sha256
cd rust/navia-wasm && wasm-pack test --headless --chrome    # in a real Chrome (the debug-wasm AES tests take about 10 s per suite)
cd rust && cargo test -p navia-wasm            # native, including tests/interop.rs
cargo clippy -p navia-wasm --target wasm32-unknown-unknown --all-targets -- -D warnings
```

CI runs the three in `.github/workflows/pr-validation.yml` (`wasm-tests`).
`rust/Cargo.toml` has `default-members = ["navia-core"]`, so a bare `cargo build` or `cargo test` in
`rust/` still builds navia-core only; name the crate (`-p navia-wasm`) for this one.

`tests/interop.rs` (native only) packs with the messaging library exactly as the Android app and the
gateway do and unpacks with this crate, and the reverse. `tests/known_answer.rs` unpacks navia-
didcomm's own test vectors, natively and in Chrome. `tests/wasm_api.rs` and `tests/forgeries.rs` run
the forgery matrix (plaintext, JWS, anoncrypt of plaintext with a `from`, authcrypt from A naming B,
anoncrypt of the JWS of A), an expired frame and a max-size body, natively and in Chrome. The crate has one cargo feature, `test-support` (a fixed salt for the vectors, never on in a build), and no
default ones, so there is no `--no-default-features` run to make.

The wasm build needs `getrandom` 0.2 with `js`, `uuid` with `js`, and, for `getrandom` 0.3 (via
`ahash`), the `wasm_js` feature. No rustflag and no change to `rust/.cargo/config.toml` is needed
(checked by building without one). None of it is in `navia-didcomm`.
