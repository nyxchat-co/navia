#!/usr/bin/env python3
"""Regenerates devices_kat.json and the list members of sync_v1.json.

The signature is made with a pure-Python Ed25519 that follows RFC 8032 section 5.1 and uses
nothing from navia, so the vector is independent of the Rust code that checks it. The X25519 public
keys follow RFC 7748. The root key is the RFC 8032 section 7.1 test 2 key and its signature path is
checked against that RFC's own test vector before anything is written. Every key here is public
test data, derived from fixed labels.

    python3 make_devices_kat.py

Run it from this directory. The Rust tests (tests/devices_test.rs) read the two files it writes.
"""
import base64
import hashlib
import json
import struct

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)


def inv(x):
    return pow(x, P - 2, P)


def xrecover(y):
    xx = (y * y - 1) * inv(D * y * y + 1)
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * I % P
    if x % 2 != 0:
        x = P - x
    return x


BY = 4 * inv(5) % P
B = (xrecover(BY), BY)


def add(p, q):
    x1, y1 = p
    x2, y2 = q
    t = D * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * inv(1 + t) % P, (y1 * y2 + x1 * x2) * inv(1 - t) % P)


def mul(p, e):
    result = (0, 1)
    while e:
        if e & 1:
            result = add(result, p)
        p = add(p, p)
        e >>= 1
    return result


def encode(p):
    x, y = p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def clamp(h):
    a = int.from_bytes(h[:32], "little")
    return (a & ((1 << 254) - 8)) | (1 << 254)


def ed_public(seed):
    return encode(mul(B, clamp(hashlib.sha512(seed).digest())))


def ed_sign(seed, message):
    h = hashlib.sha512(seed).digest()
    a = clamp(h)
    pub = encode(mul(B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % Q
    big_r = encode(mul(B, r))
    k = int.from_bytes(hashlib.sha512(big_r + pub + message).digest(), "little") % Q
    return big_r + int.to_bytes((r + k * a) % Q, 32, "little")


def x25519_public(seed):
    k = bytearray(hashlib.sha256(seed).digest())
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    scalar = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    a24 = 121665
    for t in reversed(range(255)):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + a24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return int.to_bytes(x2 * inv(z2) % P, 32, "little")


ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(data):
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = ALPHABET[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


SERVICE = b64url(
    b'{"t":"dm","s":{"uri":"https://mediator.example","a":["didcomm/v2"],"r":[]}}'
)


def did_peer2(ed_pub, x_pub):
    v = "z" + base58(b"\xed\x01" + ed_pub)
    e = "z" + base58(b"\xec\x01" + x_pub)
    return f"did:peer:2.V{v}.E{e}.S{SERVICE}"


def device_did(label):
    seed = hashlib.sha256(b"nyx devices kat " + label).digest()
    x_seed = hashlib.sha256(b"nyx devices kat x25519 " + label).digest()
    return did_peer2(ed_public(seed), x25519_public(x_seed))


def blob(version, root_did, devices, root_seed):
    out = b"NYXD" + b"\x01" + struct.pack(">I", version)
    out += struct.pack(">H", len(root_did)) + root_did.encode()
    out += bytes([len(devices)])
    for did, ik in devices:
        out += struct.pack(">H", len(did)) + did.encode() + ik
    signature = ed_sign(root_seed, b"nyx-devices/v1\x00" + out)
    return out + signature, signature


def main():
    # RFC 8032 section 7.1, test 2: the check that this Ed25519 is the standard one.
    rfc_seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    assert ed_public(rfc_seed).hex() == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    assert ed_sign(rfc_seed, b"\x72").hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )

    with open("devices_kat.json") as f:
        kat = json.load(f)
    root_did = kat["root"]["did"]
    assert root_did.split(".")[1] == "V" + "z" + base58(b"\xed\x01" + ed_public(rfc_seed)), "root DID key"
    old_root_ik = [d["ik"] for d in kat["list"]["devices"]]
    devices = [(device_did(b"device 1"), bytes.fromhex(old_root_ik[0])),
               (device_did(b"device 2"), bytes.fromhex(old_root_ik[1]))]
    root_v = root_did.split(".")[1]
    for did, _ in devices:
        assert did.split(".")[1] != root_v, "a device key equals the root key"
    assert devices[0][0].split(".")[1] != devices[1][0].split(".")[1]

    old = [d["did"] for d in kat["list"]["devices"]]
    data, signature = blob(7, root_did, devices, rfc_seed)
    digest = hashlib.sha256(data).digest()[:8]
    kat["about"] = (
        "Known-answer vector of the signed device list (navia/1.0/devices). blob = 'NYXD' || 0x01 || "
        "u32 version || u16 len || root DID || u8 n || n x (u16 len || device DID || ik[32]) || sig[64], "
        "all integers big-endian; sig = Ed25519(root #key-1, 'nyx-devices/v1' || 0x00 || every byte "
        "before sig); tag = SHA-256(blob)[..8]. The root key is the RFC 8032 section 7.1 test 2 key, put "
        "into a did:peer:2 DID. The signature, the device keys and the blob were made by "
        "make_devices_kat.py in this directory, a pure-Python RFC 8032 Ed25519 that shares no code with "
        "navia. Device 1 and device 2 each have a signing key and an agreement key of their own, "
        "different from the root's and from each other's. Every key here is public test data."
    )
    kat["list"]["devices"] = [{"did": d, "ik": ik.hex()} for d, ik in devices]
    kat["list"]["blob_hex"] = data.hex()
    kat["list"]["blob_b64url"] = b64url(data)
    kat["list"]["signature"] = signature.hex()
    kat["list"]["tag"] = digest.hex()
    kat["list"]["tag_b64url"] = b64url(digest)
    with open("devices_kat.json", "w") as f:
        json.dump(kat, f, indent=2, ensure_ascii=False)

    with open("sync_v1.json") as f:
        text = f.read()
    mapping = {old[0]: devices[0][0], old[1]: devices[1][0]}
    old_list = None
    sync = json.loads(text)
    old_list = sync["devices"]["body"]["list"]
    old_tag = sync["dl_of_list"]
    for before, after in mapping.items():
        text = text.replace(before, after)
    text = text.replace(old_list, b64url(data)).replace(old_tag, b64url(digest))
    sync = json.loads(text)

    def rename(node):
        if isinstance(node, dict):
            if "otk" in node and "kem" in node and "did" in node:
                node["owner"] = node.pop("did")
            for v in node.values():
                rename(v)
        elif isinstance(node, list):
            for v in node:
                rename(v)

    rename(sync)
    sync["about"] = sync["about"].replace(
        "Every body is the JSON", "A bundle names the device it belongs to as owner. Every body is the JSON"
    ) if "as owner" not in sync["about"] else sync["about"]
    with open("sync_v1.json", "w") as f:
        json.dump(sync, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
