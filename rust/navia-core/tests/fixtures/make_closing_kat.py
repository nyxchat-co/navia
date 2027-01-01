#!/usr/bin/env python3
"""Regenerates closing_kat.json and writes the closing members of sync_v1.json (the `close` of `device-keys`, the items
`closings-want` and `closings`). The Ed25519 is the pure-Python one of make_devices_kat.py, which follows RFC 8032 section 5.1 and
uses nothing from navia, so the vector is independent of the Rust code that checks it. The DID and
its key are the root of devices_kat.json (the RFC 8032 section 7.1 test 2 key), so that the two
vectors show that a list and a closing signed by one key are never taken for each other. Every key
here is public test data.

    python3 make_closing_kat.py

Run it from this directory. The Rust tests (tests/closing_test.rs) and the mediator's tests read
the file it writes.
"""
import hashlib
import json
import struct

from make_devices_kat import b64url, device_did, ed_public, ed_sign

LABEL = b"nyx-close/v1\x00"


def unsigned(did, magic=b"NYXC", version=1):
    return magic + bytes([version]) + struct.pack(">H", len(did)) + did.encode()


def closing(did, seed, label=LABEL, **header):
    body = unsigned(did, **header)
    return body + ed_sign(seed, label + body)


def device_closing(label):
    """The closing of `device_did(label)`, signed with its own key."""
    did = device_did(label)
    return closing(did, hashlib.sha256(b"nyx devices kat " + label).digest())


def sync_members():
    """`device 1` is the DID of the `device-keys` item; the linked device's account and link DIDs
    are two more of the same kind."""
    with open("sync_v1.json") as f:
        sync = json.load(f)
    items = [i for i in sync["sync"]["body"]["items"] if i["t"] not in ("closings-want", "closings")]
    keys = next(i for i in items if i["t"] == "device-keys")
    assert keys["did"] == device_did(b"device 1"), "the device DID of the fixture"
    keys["close"] = b64url(device_closing(b"device 1"))
    items.append({"t": "closings-want"})
    items.append({
        "t": "closings",
        "account": b64url(device_closing(b"linked account")),
        "link": b64url(device_closing(b"linked link")),
        "rows": [keys["close"]],
    })
    sync["sync"]["body"]["items"] = items
    with open("sync_v1.json", "w") as f:
        json.dump(sync, f, indent=2, ensure_ascii=False)


def main():
    with open("devices_kat.json") as f:
        devices = json.load(f)
    root, other = devices["root"], devices["other_root"]
    did = root["did"]
    seed = bytes.fromhex(root["ed25519_secret"])
    assert ed_public(seed).hex() == root["ed25519_public"], "the DID's key"
    other_seed = bytes.fromhex(other["ed25519_secret"])

    blob = closing(did, seed)
    signature = blob[-64:]
    refused = [
        ("signed with the label of a device list", closing(did, seed, label=b"nyx-devices/v1\x00")),
        ("signed with the key of another DID", closing(did, other_seed)),
        ("one byte after the signature", blob + b"\x00"),
        ("one byte after the DID", unsigned(did) + b"\x00" + signature),
        ("cut by one byte", blob[:-1]),
        ("the magic of a device list", closing(did, seed, magic=b"NYXD")),
        ("format 2", closing(did, seed, version=2)),
        ("a changed signature", blob[:-1] + bytes([blob[-1] ^ 1])),
        ("another DID under the same signature", unsigned(other["did"]) + signature),
        ("a DID with a fragment", closing(did + "#key-1", seed)),
        ("a DID of another method", closing("did:web:mediator.example", seed)),
    ]

    kat = {
        "about": (
            "Known-answer vector of the closing of a DID (navia/1.0/did-close). blob = 'NYXC' || "
            "0x01 || u16 len || DID || sig[64], big-endian; sig = Ed25519(DID #key-1, "
            "'nyx-close/v1' || 0x00 || every byte before sig). 'refused' holds blobs that close "
            "nothing. Made by make_closing_kat.py in this directory, a pure-Python RFC 8032 "
            "Ed25519 that shares no code with navia. Every key here is public test data."
        ),
        "label": "nyx-close/v1",
        "did": root,
        "other_did": other,
        "closing": {
            "blob_hex": blob.hex(),
            "blob_b64url": b64url(blob),
            "signature": signature.hex(),
        },
        "refused": [
            {"why": why, "blob_hex": data.hex(), "blob_b64url": b64url(data)}
            for why, data in refused
        ],
    }
    with open("closing_kat.json", "w") as f:
        json.dump(kat, f, indent=2, ensure_ascii=False)
        f.write("\n")

    sync_members()


if __name__ == "__main__":
    main()
