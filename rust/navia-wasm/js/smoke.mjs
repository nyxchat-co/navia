// Smoke test of the built artifact (pkg/, after wasm-opt), run by build.sh under Node: the
// optimised module, not the debug one wasm-pack test uses. It loads the module, mints three DIDs,
// packs a message and checks that unpack proves its sender, then walks the vault.
// Node 20+ (global WebCrypto, which getrandom's `js` feature reads).
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import * as navia from "../pkg/navia_wasm.js";

navia.initSync({ module: readFileSync(new URL("../pkg/navia_wasm_bg.wasm", import.meta.url)) });

const vault = navia.Vault.generate();
const mediator = navia.generate_did("wss://mediator.test/ws", "[]", vault);
const routing = JSON.stringify([mediator.did]);
const alice = navia.generate_did("https://a.test/didcomm", routing, vault);
const bob = navia.generate_did("https://b.test/didcomm", routing, vault);

const msg = JSON.stringify({
  id: "smoke-1",
  typ: "application/didcomm-plain+json",
  type: "https://example.org/protocols/basic/1.0/message",
  from: alice.did,
  to: [bob.did],
  body: "hello from the optimised build",
});
// Sealed sender for the mediator the recipient's DID names: the forward carries no sender.
const packed = navia.pack_routed(msg, alice.did, bob.did, alice.sealed_secrets, vault);
assert.equal(packed.service_endpoint, "https://b.test/didcomm");
assert.ok(packed.ack_id.length > 0);
assert.throws(() => navia.unpack(packed.frame, mediator.sealed_secrets, vault), /^Error: \[sender_not_proven\]/);
// The frame the mediator would queue for Bob is authcrypted from Alice: the sender is proven.
const direct = navia.pack_direct(msg, alice.did, bob.did, alice.sealed_secrets, vault);
const got = navia.unpack(direct, bob.sealed_secrets, vault);
assert.equal(got.body, "hello from the optimised build");
assert.equal(got.from, alice.did);
assert.deepEqual([...got.to], [bob.did]);
assert.equal(got.channel, navia.Channel.Bare);
assert.equal(got.expires_time - got.created_time, 2592000);
assert.ok(Math.abs(got.created_time - Date.now() / 1000) < 60, "the clock is the browser's");
assert.equal(navia.pack_anon, undefined, "no export packs without a sender");
assert.equal(navia.seal_did_secrets, undefined, "no export seals DID secrets a page hands in");
assert.ok(!alice.sealed_secrets.includes('"d"'), "no private key in the clear");

// The handles have no byte getters.
for (const handle of [vault, navia.ContentKey.generate(), navia.OperatorKey.generate()]) {
  // `__destroy_into_raw` is wasm-bindgen's own, and returns a pointer, not the bytes.
  // `reseal_secrets` (on Vault) takes and returns the JSON of sealed DID secrets; its own assertions are below.
  const names = Object.getOwnPropertyNames(Object.getPrototypeOf(handle)).filter((n) => !n.startsWith("__") && n !== "reseal_secrets");
  assert.ok(!names.some((n) => /secret|private|bytes|export|raw/i.test(n)), names.join());
}

// The KEK of a passkey, from its 32-byte PRF output, in the optimised build.
assert.equal(navia.argon2id, undefined, "no password KDF");
assert.equal(navia.Master, undefined, "no password KDF");
const prf = new Uint8Array(32).fill(5);
const kek = navia.Kek.from_prf(prf);
const operator = navia.OperatorKey.generate();
const sealedOperator = kek.seal_operator_key(operator, new Uint8Array([1]));
assert.equal(operator.identity().length, 64);
assert.deepEqual([...kek.open_operator_key(new Uint8Array([1]), sealedOperator).identity()], [...operator.identity()]);
assert.throws(() => kek.open_operator_key(new Uint8Array([2]), sealedOperator), /^Error: \[decrypt\]/);
assert.throws(() => navia.Kek.from_prf(new Uint8Array(31)), /^Error: \[invalid_argument\]/);
assert.throws(() => navia.Kek.from_prf(new Uint8Array(33)), /^Error: \[invalid_argument\]/);
assert.throws(() => navia.Kek.from_prf(new Uint8Array(32).fill(6)).open_operator_key(new Uint8Array([1]), sealedOperator), /^Error: \[decrypt\]/);
prf.fill(0); // the caller's copy; the module wiped its own

// The vault key is wrapped only to a verified key: the old byte-taking form is gone, and the only
// way to name a foreign key is a check that can fail.
assert.equal(navia.OperatorKey.prototype.public_key, undefined, "no public_key");
assert.throws(() => vault.wrap_to(operator.identity(), new Uint8Array([3])));
// Nothing but a handle from a check is accepted: not an operator key, not a handle made from nothing.
assert.throws(() => vault.wrap_to(operator, new Uint8Array([3])));
// wasm-bindgen emits no constructor, so `new` makes an empty shell; it carries no Rust handle and is refused.
assert.throws(() => vault.wrap_to(new navia.VerifiedOperatorKey(), new Uint8Array([3])));
assert.deepEqual(
  Object.getOwnPropertyNames(navia.VerifiedOperatorKey).filter((n) => typeof navia.VerifiedOperatorKey[n] === "function" && !n.startsWith("__")).sort(),
  ["from_fingerprint", "from_invite_tag"],
  "the class has exactly the two checked statics",
);
const me = operator.verified("org-1", "op-1");
assert.equal(vault.wrap_to(me, new Uint8Array([3])).length, 92);
const other = navia.OperatorKey.generate();
const inviteSecret = navia.generate_invite_secret();
const grant = operator.grant_invite("org-1", "op-2", inviteSecret);
const claim = other.claim_invite("org-1", "op-2", inviteSecret);
assert.equal(operator.verify_invited("org-1", "op-2", other.identity(), grant, claim).operator_id(), "op-2");
assert.throws(() => operator.verify_invited("org-1", "op-2", navia.OperatorKey.generate().identity(), grant, claim), /^Error: \[operator_unverified\] operator key is not verified$/);
// The invite's auth token and inviter tag, and the invitee's pin of the inviter by the tag.
assert.equal(navia.invite_auth(inviteSecret).length, 32);
assert.throws(() => navia.invite_auth(inviteSecret.slice(0, 31)), /^Error: \[invalid_argument\]/);
const inviterTag = navia.invite_inviter_tag(inviteSecret, "org-1", "op-2", "op-1", operator.identity());
assert.equal(inviterTag.length, 32);
assert.equal(navia.VerifiedOperatorKey.from_invite_tag(inviteSecret, "org-1", "op-2", "op-1", operator.identity(), inviterTag).operator_id(), "op-1");
assert.throws(() => navia.VerifiedOperatorKey.from_invite_tag(inviteSecret, "org-1", "op-3", "op-1", operator.identity(), inviterTag), /^Error: \[operator_unverified\]/);
assert.throws(() => navia.VerifiedOperatorKey.from_invite_tag(inviteSecret, "org-1", "op-2", "op-1", other.identity(), inviterTag), /^Error: \[operator_unverified\]/);
assert.throws(() => navia.VerifiedOperatorKey.from_fingerprint("org-1", "op-2", other.identity(), operator.fingerprint("org-1", "op-2")), /^Error: \[operator_unverified\]/);
assert.ok(navia.VerifiedOperatorKey.from_fingerprint("org-1", "op-2", other.identity(), other.fingerprint("org-1", "op-2").toLowerCase()));

// A seat opens only the vault key it sealed to itself: the anonymous open of a wrap is not in the
// shipped module, and nothing a gateway can make opens as a vault key.
assert.equal(navia.OperatorKey.prototype.unwrap_vault, undefined, "no anonymous open of a vault key");
const own = operator.seal_vault(vault, "org-1", "op-1", 2);
assert.equal(own.length, 64);
operator.open_vault("org-1", "op-1", 2, own).free();
const unauthenticated = /^Error: \[vault_unauthenticated\] vault key is not the one this seat sealed$/;
// The gateway's anonymous box to the seat's public key.
assert.throws(() => operator.open_vault("org-1", "op-1", 2, vault.wrap_to(me, new Uint8Array([3]))), unauthenticated);
// Another key's own seal, and this seat's seal read for another seat.
assert.throws(() => operator.open_vault("org-1", "op-1", 2, other.seal_vault(navia.Vault.generate(), "org-1", "op-1", 2)), unauthenticated);
assert.throws(() => operator.open_vault("org-1", "op-2", 2, own), unauthenticated);
// A genuine seal of another epoch is named, and is not passed off as the expected one.
assert.throws(() => operator.open_vault("org-1", "op-1", 3, own), /^Error: \[vault_epoch\] vault key is sealed for another epoch$/);

// A rotation: the new vault key wrapped to a seat and signed, linked to the vault key it replaces,
// and opened only by that seat from the rotator it holds a handle for, at that epoch, holding that
// vault key. Every failure is the same error.
const seat = navia.OperatorKey.generate();
const seatHandle = navia.VerifiedOperatorKey.from_fingerprint("org-1", "op-2", seat.identity(), seat.fingerprint("org-1", "op-2"));
const successor = navia.Vault.generate();
const rotation = operator.wrap_rotation(vault, successor, seatHandle, 2);
assert.equal(rotation.length, 156);
seat.open_rotation(vault, "org-1", "op-2", me, 2, rotation).free();
assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", me, 3, rotation), unauthenticated);
assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", seatHandle, 2, rotation), unauthenticated);
assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", me, 2, rotation.slice(0, 155)), unauthenticated);
assert.throws(() => operator.open_rotation(vault, "org-1", "op-2", me, 2, rotation), unauthenticated);
// A rotator or opener that holds another vault key than the one being replaced is refused: a seat
// that a rotation removed holds only an older one.
assert.throws(() => seat.open_rotation(successor, "org-1", "op-2", me, 2, rotation), unauthenticated);
const forged = operator.wrap_rotation(navia.Vault.generate(), successor, seatHandle, 2);
assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", me, 2, forged), unauthenticated);
assert.throws(() => operator.wrap_rotation(vault, successor, seatHandle, 0), /\[invalid_argument\]/);
// The epoch is a whole number from 1 to 4294967295 and is never reduced to another one by the call:
// 2 ** 32 + 2, a fraction, a negative that wraps to 2, a string and a BigInt are not epoch 2.
for (const epoch of [2 ** 32 + 2, 2 ** 33 + 2, -(2 ** 32) + 2, 2.5, "2", 2n, NaN, Infinity, null, undefined]) {
  assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", me, epoch, rotation), unauthenticated, String(epoch));
  assert.throws(() => operator.wrap_rotation(vault, successor, seatHandle, epoch), /\[invalid_argument\]/, String(epoch));
}
seat.open_rotation(vault, "org-1", "op-2", me, 2.0, rotation).free();
seat.open_rotation(vault, "org-1", "op-2", me, 4294967295, operator.wrap_rotation(vault, successor, seatHandle, 4294967295)).free();
// The rotator is a handle, never bytes.
assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", operator.identity(), 2, rotation));
assert.throws(() => seat.open_rotation(vault, "org-1", "op-2", new navia.VerifiedOperatorKey(), 2, rotation));
// A signed vault wrap: any vault key to a verified seat, under the caller's aad, opened only from
// the sender the opener holds a handle for. Every failure is the same error.
const grantAad = new TextEncoder().encode("thread/org-1/op-2/thread-1/k1/e1");
const wrap = operator.wrap_vault(successor, seatHandle, grantAad);
assert.equal(wrap.length, 156);
// The sender is a KeyGiver: a seat this key signed as one, never one that is only vouched for.
assert.equal(navia.OperatorKey.prototype.verify_key_giver.length, 4);
const trust = seat.trust_key_giver(me);
assert.equal(trust.length, 64);
const giver = seat.verify_key_giver("org-1", "op-1", operator.identity(), trust);
assert.equal(giver.operator_id(), "op-1");
assert.deepEqual(giver.identity(), operator.identity());
const notVerified = /^Error: \[operator_unverified\] operator key is not verified$/;
assert.throws(() => seat.verify_key_giver("org-1", "op-1", operator.identity(), seat.endorse(me)), notVerified, "an endorsement is not a key giver");
assert.throws(() => seat.verify_endorsed("org-1", "op-1", operator.identity(), trust), notVerified, "a key giver is not an endorsement");
assert.throws(() => seat.verify_key_giver("org-1", "op-1", operator.identity(), other.trust_key_giver(me)), notVerified, "another seat's signature");
assert.throws(() => seat.verify_key_giver("org-1", "op-1", operator.identity(), trust.slice(0, 63)), /^Error: \[invalid_argument\]/);
assert.deepEqual(
  Object.getOwnPropertyNames(navia.KeyGiver).filter((n) => typeof navia.KeyGiver[n] === "function" && !n.startsWith("__")),
  [],
  "the class has no static that builds one",
);
seat.open_wrap(giver, grantAad, wrap).free();
assert.throws(() => seat.open_wrap(giver, new TextEncoder().encode("thread/org-1/op-2/thread-1/k2/e1"), wrap), unauthenticated);
assert.throws(() => seat.open_wrap(giver, grantAad, wrap.slice(0, 155)), unauthenticated);
assert.throws(() => operator.open_wrap(giver, grantAad, wrap), unauthenticated);
assert.throws(() => seat.open_wrap(me, grantAad, wrap), "a vouched handle is no key giver");
assert.throws(() => seat.open_wrap(seatHandle, grantAad, wrap), "a vouched handle is no key giver");
assert.throws(() => seat.open_wrap(operator.identity(), grantAad, wrap));
assert.throws(() => seat.open_wrap(new navia.KeyGiver(), grantAad, wrap));
assert.throws(() => seat.open_wrap(giver, grantAad, rotation), unauthenticated);
assert.throws(() => operator.wrap_vault(successor, seatHandle, new Uint8Array(1025)), /\[invalid_argument\]/);
// A thread's vault key sits under the org vault key.
const childSealed = vault.seal_child(successor, grantAad);
vault.open_child(grantAad, childSealed).free();
assert.throws(() => successor.open_child(grantAad, childSealed), /^Error: \[decrypt\]/);
// DID secrets move to the new vault key and come back sealed, never in the clear.
const moved = navia.generate_did("https://x.test", "[]", vault);
const newVault = navia.Vault.generate();
const resealed = vault.reseal_secrets(moved.did, moved.sealed_secrets, newVault);
assert.equal(typeof resealed, "string");
assert.ok(!resealed.includes('"d"'), "no private key in the clear");
assert.throws(() => vault.reseal_secrets(moved.did, resealed, newVault), /^Error: \[decrypt\]/);
assert.throws(() => newVault.reseal_secrets("did:peer:2.other", resealed, vault), /^Error: \[decrypt\]/);
newVault.reseal_secrets(moved.did, resealed, vault);

const ck = navia.ContentKey.generate();
const sealedText = ck.seal(new Uint8Array([9]), new Uint8Array([42]));
assert.deepEqual([...ck.open(new Uint8Array([9]), sealedText)], [42]);
assert.throws(() => ck.open(new Uint8Array([8]), sealedText), /^Error: \[decrypt\]/);
assert.throws(() => navia.generate_did("https://x.test", '["did:peer:2"]', vault), /\[invalid_argument\]/);

// A ratchet round trip in the optimised build (vodozemac draws its keys from getrandom's JS backend).
const pickleKey = new Uint8Array(32).fill(7);
const engine = new navia.RatchetEngine(pickleKey);
const aliceAccount = engine.new_account();
const bundle = engine.bundle(engine.new_account());
const outbound = engine.start_outbound(aliceAccount, bundle.ik, bundle.otk, bundle.kem, bundle.caps);
const sent = engine.encrypt(outbound, new TextEncoder().encode("ratchet hello"));
assert.equal(navia.ratchet_message_kind(sent.ct), "pre_key");
const inbound = engine.accept_inbound(bundle.account, engine.identity_key(aliceAccount), sent.ct);
assert.equal(new TextDecoder().decode(inbound.plaintext), "ratchet hello");
const reply = engine.encrypt(inbound.session, new TextEncoder().encode("ratchet reply"));
assert.equal(new TextDecoder().decode(engine.decrypt(sent.session, reply.ct).plaintext), "ratchet reply");
assert.throws(() => new navia.RatchetEngine(new Uint8Array(31)), (e) => e.name === "RatchetError" && e.code === "invalid_argument");
assert.throws(() => engine.decrypt(aliceAccount, reply.ct), (e) => e.code === "bad_pickle");

console.log("navia-wasm smoke: ok");
