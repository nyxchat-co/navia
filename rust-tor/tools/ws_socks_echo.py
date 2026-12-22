#!/usr/bin/env python3
"""websocat stand-in (not installed on the host): WebSocket echo through a SOCKS5 proxy.
Usage: ws_socks_echo.py <proxy-port> <proxy-secret> <host> [message]; logs in with the secret (RFC 1929,
username "ws-echo") and sends the host as a domain name (ATYP 3)."""
import base64, os, socket, struct, sys

port, secret, host = int(sys.argv[1]), sys.argv[2].encode(), sys.argv[3]
msg = (sys.argv[4] if len(sys.argv) > 4 else "hello-ws-t1").encode()
s = socket.create_connection(("127.0.0.1", port), timeout=90)
s.sendall(b"\x05\x01\x02")
assert s.recv(2) == b"\x05\x02", "socks method"
user = b"ws-echo"
s.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
assert s.recv(2) == b"\x01\x00", "socks credentials refused"
s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", 80))
rep = s.recv(10)
if rep[1] != 0:
    print("SOCKS refused, reply code", rep[1]); sys.exit(2)
key = base64.b64encode(os.urandom(16)).decode()
s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
buf = b""
while b"\r\n\r\n" not in buf:
    buf += s.recv(4096)
head, _, rest = buf.partition(b"\r\n\r\n")
print(head.split(b"\r\n")[0].decode())
mask = os.urandom(4)
s.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
data = rest
while len(data) < 2 or len(data) < 2 + (data[1] & 0x7F):
    data += s.recv(4096)
print("echo:", data[2:2 + (data[1] & 0x7F)].decode())
