#!/usr/bin/env python3
"""CI loopback peer: speaks GlassConnect protocol v1 like the desktop.
Waits for the Android app (emulator, via 10.0.2.2) to connect, pairs,
then checks ping/pong, clipboard and a small file offer. Prints PASS lines.
Requires: pip install cryptography
"""
import base64, hashlib, json, os, socket, struct, sys, threading, time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

def b64(b): return base64.b64encode(b).decode()
def unb64(s): return base64.b64decode(s)

def read_frame(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk: raise ConnectionError("closed")
        hdr += chunk
    n = struct.unpack(">I", hdr)[0]
    assert n <= 64 * 1024 * 1024
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(min(1 << 20, n - len(buf)))
        if not chunk: raise ConnectionError("closed mid-frame")
        buf += chunk
    return buf

def write_frame(conn, payload):
    conn.sendall(struct.pack(">I", len(payload)) + payload)

class Half:
    def __init__(self, key, direction):
        self.cipher = ChaCha20Poly1305(key); self.direction = direction; self.counter = 0
    def nonce(self):
        return struct.pack(">I", self.direction) + struct.pack(">Q", self.counter)
    def encrypt(self, plain):
        nonce = self.nonce(); self.counter += 1
        return nonce + self.cipher.encrypt(nonce, plain, None)
    def decrypt(self, wire):
        assert wire[:12] == self.nonce(), "nonce/replay mismatch"
        self.counter += 1
        return self.cipher.decrypt(wire[:12], wire[12:], None)

def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1717
    secret = X25519PrivateKey.generate()
    pub = secret.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    server = socket.socket(); server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port)); server.listen(1); server.settimeout(180)
    print("fake peer listening", port, flush=True)
    conn, addr = server.accept()
    print("connected from", addr, flush=True)
    hello = json.loads(read_frame(conn))
    assert hello["type"] == "hello" and hello["device_type"] == "phone", hello
    my_nonce = os.urandom(16)
    write_frame(conn, json.dumps({
        "type": "hello_ack", "id": "ci-fake-desktop", "name": "CI Desktop",
        "device_type": "desktop", "pubkey": b64(pub), "nonce": b64(my_nonce),
        "pairing": True}).encode())
    shared = secret.exchange(X25519PublicKey.from_public_bytes(unb64(hello["pubkey"])))
    key = HKDF(SHA256(), 32, unb64(hello["nonce"]) + my_nonce, b"glassconnect-v1").derive(shared)
    code = "%06d" % (struct.unpack(">I", hashlib.sha256(key + b"pair-code").digest()[:4])[0] % 1000000)
    print("pairing code", code, flush=True)
    send = Half(key, 1); recv = Half(key, 0)
    def send_msg(obj):
        write_frame(conn, send.encrypt(json.dumps(obj).encode()))
    def recv_msg():
        return json.loads(recv.decrypt(read_frame(conn)))

    got = {}
    deadline = time.time() + 120
    conn.settimeout(30)
    paired = False
    while time.time() < deadline:
        m = recv_msg()
        print("recv", m.get("type"), flush=True)
        got[m["type"]] = m
        if m["type"] == "pair_request" and not paired:
            send_msg({"type": "pair_accept"})
            paired = True
            print("PASS pair", flush=True)
            send_msg({"type": "ping", "msg": "ci hello"})
        elif m["type"] == "pong":
            print("PASS ping-pong", flush=True)
            send_msg({"type": "clipboard", "text": "ci clipboard"})
            data = b"glassconnect-ci-file" * 100
            send_msg({"type": "file_offer", "transfer_id": "ci1", "name": "ci.txt",
                      "size": len(data), "mime": "text/plain"})
            # stash for accept handling
            got["_file_data"] = data
        elif m["type"] == "file_accept":
            data = got["_file_data"]
            send_msg({"type": "file_chunk", "transfer_id": "ci1", "seq": 0,
                      "data_b64": b64(data)})
            send_msg({"type": "file_done", "transfer_id": "ci1",
                      "sha256": hashlib.sha256(data).hexdigest()})
            print("PASS file-offer", flush=True)
        elif m["type"] == "capabilities":
            print("PASS capabilities", m.get("features"), flush=True)
        elif m["type"] == "battery":
            print("PASS battery", m, flush=True)
        if paired and "pong" in got and "capabilities" in got and "battery" in got and "file_accept" in got:
            print("FAKE-PEER OK", flush=True)
            return 0
    print("FAKE-PEER TIMEOUT got", list(got), flush=True)
    return 1

if __name__ == "__main__":
    sys.exit(main())
