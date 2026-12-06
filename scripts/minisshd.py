"""A small SSH server that can lie: the tool of `scripts/client_hostile.py` (`docs/client.md` section 8).

It speaks what `ssh_client` speaks (curve25519-sha256 or mlkem768x25519-sha256, ssh-ed25519, chacha20-poly1305@openssh.com
or aes256-gcm@openssh.com) with Python's `cryptography`, as far as the service request, and every step can be done
wrongly on purpose: a signature over the wrong hash or by the wrong key, a share of the wrong length, a packet with a
changed bit. It is written from the RFCs, draft-ietf-sshm-mlkem-hybrid-kex and OpenSSH's PROTOCOL files, with the
packet code of `minissh.py` (the lying client, also not this package's code); `ssh_kex` is not read.

    server = Liar(lies={"sig_byte"})       # one connection, in a thread
    server.port, server.host_public; server.join(); server.log
"""
import hashlib
import os
import socket
import struct
import threading

from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from minissh import CHACHA, GCM, HYBRID, RAW, Closed, GcmKey, Reader, chacha, mpint, string, u32
from cryptography.hazmat.primitives.poly1305 import Poly1305

CURVE = "curve25519-sha256"


class Liar:
    """One connection, served in a thread, telling the lies named in `lies`."""

    def __init__(self, lies=(), kex=HYBRID + "," + CURVE, ciphers=CHACHA + "," + GCM, host_keys="ssh-ed25519",
                 strict=True, lines=0):
        self.lies = set(lies)
        self.kex_names = kex
        self.cipher_names = ciphers
        self.host_key_names = host_keys
        self.strict_offered = strict
        self.lines = lines
        self.key = Ed25519PrivateKey.generate()
        self.host_public = self.key.public_key().public_bytes(*RAW)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.log = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def join(self, timeout=20):
        self.thread.join(timeout)
        self.listener.close()

    # ---- bytes and packets (as `minissh.Client`, the other way round) ----

    def need(self, n):
        while len(self.buffer) < n:
            got = self.sock.recv(65536)
            if not got:
                raise Closed()
            self.buffer += got
        out, self.buffer = self.buffer[:n], self.buffer[n:]
        return out

    def seal(self, payload):
        if self.send_key is None:
            pad = 8 - (5 + len(payload)) % 8
            pad += 8 if pad < 4 else 0
            return u32(1 + len(payload) + pad) + bytes([pad]) + payload + os.urandom(pad)
        if isinstance(self.send_key, GcmKey):
            pad = 16 - (1 + len(payload)) % 16
            pad += 16 if pad < 4 else 0
            body = bytes([pad]) + payload + os.urandom(pad)
            sealed = u32(len(body)) + self.send_key.aead.encrypt(self.send_key.nonce(), body, u32(len(body)))
            self.send_key.step()
            return sealed
        pad = 8 - (1 + len(payload)) % 8
        pad += 8 if pad < 4 else 0
        body = bytes([pad]) + payload + os.urandom(pad)
        k2, k1 = self.send_key[:32], self.send_key[32:]
        length = chacha(k1, 0, self.send_seq, u32(len(body)))
        text = chacha(k2, 1, self.send_seq, body)
        mac = Poly1305(chacha(k2, 0, self.send_seq, bytes(32)))
        mac.update(length + text)
        return length + text + mac.finalize()

    def send(self, payload):
        wire = self.seal(payload)
        self.send_seq = (self.send_seq + 1) & 0xffffffff
        self.sock.sendall(wire)
        return wire

    def receive(self):
        if self.recv_key is None:
            n = struct.unpack(">I", self.need(4))[0]
            body = self.need(n)
        elif isinstance(self.recv_key, GcmKey):
            length = self.need(4)
            n = struct.unpack(">I", length)[0]
            body = self.recv_key.aead.decrypt(self.recv_key.nonce(), self.need(n + 16), length)
            self.recv_key.step()
        else:
            k2, k1 = self.recv_key[:32], self.recv_key[32:]
            length = self.need(4)
            n = struct.unpack(">I", chacha(k1, 0, self.recv_seq, length))[0]
            text, tag = self.need(n), self.need(16)
            mac = Poly1305(chacha(k2, 0, self.recv_seq, bytes(32)))
            mac.update(length + text)
            mac.verify(tag)
            body = chacha(k2, 1, self.recv_seq, text)
        self.recv_seq = (self.recv_seq + 1) & 0xffffffff
        return body[1:len(body) - body[0]]

    def expect(self, kind):
        p = self.receive()
        if p[0] != kind:
            raise AssertionError("expected message %d, got %d" % (kind, p[0]))
        return p

    # ---- the server, with its lies ----

    def kexinit(self):
        names = self.kex_names + (",kex-strict-s-v00@openssh.com" if self.strict_offered else "")
        lists = [names, self.host_key_names, self.cipher_names, self.cipher_names, "hmac-sha2-256", "hmac-sha2-256",
                 "none", "none", "", ""]
        return bytes([20]) + os.urandom(16) + b"".join(string(l.encode()) for l in lists) + b"\0" + u32(0)

    def serve(self):
        self.sock, _ = self.listener.accept()
        self.sock.settimeout(15)
        self.buffer = b""
        self.send_seq = self.recv_seq = 0
        self.send_key = self.recv_key = None
        try:
            self.run()
        except (Closed, ConnectionError, socket.timeout, AssertionError, OSError) as e:
            self.log.append("ended: %r" % (e,))
        self.sock.close()

    def run(self):
        lie = self.lies
        for k in range(self.lines):
            self.sock.sendall(b"a line before the identification %d\r\n" % k)
        banner = b"SSH-2.0-minisshd"
        self.sock.sendall(banner + b"\r\n")
        line = b""
        while not line.endswith(b"\n"):
            line += self.need(1)
        client_banner = line.rstrip(b"\r\n")
        if "ignore_first" in lie:
            self.send(bytes([2]) + string(b""))
        mine = self.kexinit()
        self.send(mine)
        theirs = self.expect(20)
        r = Reader(theirs)
        r.at = 17
        client_kex = r.string().decode().split(",")
        strict = self.strict_offered and "kex-strict-c-v00@openssh.com" in client_kex
        ours = self.kex_names.split(",")
        chosen = [k for k in client_kex if k in ours]
        if not chosen:
            self.log.append("no exchange in common")
            return
        kex = chosen[0]
        client_ciphers = r.string()
        client_ciphers = r.string().decode().split(",")
        common = [c for c in client_ciphers if c in self.cipher_names.split(",")]
        if not common:
            self.log.append("no cipher in common")
            return
        cipher = common[0]
        if "ignore_in_kex" in lie:
            self.send(bytes([2]) + string(b""))
        if "newkeys_early" in lie:
            self.send(bytes([21]))
        init = Reader(self.expect(30))
        init.byte()
        share = init.string()
        hybrid = kex == HYBRID
        secret = X25519PrivateKey.generate()
        x_public = secret.public_key().public_bytes(*RAW)
        if hybrid:
            assert len(share) == 1184 + 32
            ek = mlkem.MLKEM768PublicKey.from_public_bytes(share[:1184])
            kem_secret, ct = ek.encapsulate()
            x_shared = secret.exchange(X25519PublicKey.from_public_bytes(share[1184:]))
            k = hashlib.sha256(kem_secret + x_shared).digest()
            k_encoded = string(k)
            server_share = ct + x_public
        else:
            assert len(share) == 32
            k = secret.exchange(X25519PublicKey.from_public_bytes(share))
            k_encoded = mpint(k)
            server_share = x_public
        # The share as sent: what the lies make of it. The hash is over what is sent, as an honest server's would be.
        if "share_short" in lie:
            server_share = server_share[:-1]
        if "share_long" in lie:
            server_share = server_share + b"\0"
        if "share_other_kind" in lie:
            server_share = (os.urandom(1088) + x_public) if not hybrid else x_public
        if "low_order" in lie:
            server_share = server_share[:-32] + bytes(32)
        if "ct_bit" in lie and hybrid:
            server_share = bytes([server_share[0] ^ 1]) + server_share[1:]
        host_blob = string(b"ssh-ed25519") + string(self.host_public)
        if "host_key_rsa" in lie:
            host_blob = string(b"ssh-rsa") + string(b"\x01\x00\x01") + string(os.urandom(257))
        if "host_key_short" in lie:
            host_blob = b"\x00"
        h = hashlib.sha256(string(client_banner) + string(banner) + string(theirs) + string(mine) + string(host_blob)
                           + string(share) + string(server_share) + k_encoded).digest()
        signed = h
        if "sig_other_hash" in lie:
            signed = hashlib.sha256(b"another exchange" + h).digest()
        signer = Ed25519PrivateKey.generate() if "sig_other_key" in lie else self.key
        sig = signer.sign(signed)
        if "sig_byte" in lie:
            sig = sig[:20] + bytes([sig[20] ^ 0x40]) + sig[21:]
        reply = bytes([31]) + string(host_blob) + string(server_share) + string(string(b"ssh-ed25519") + string(sig))
        self.send(reply)
        self.send(bytes([21]))
        session_id = h

        def made(letter):
            k1 = hashlib.sha256(k_encoded + h + letter + session_id).digest()
            return k1 + hashlib.sha256(k_encoded + h + k1).digest()

        def key(iv_letter, key_letter):
            if cipher == GCM:
                return GcmKey(made(key_letter)[:32], made(iv_letter)[:12])
            return made(key_letter)
        self.send_key = key(b"B", b"D")
        if strict and "no_seq_reset" not in lie:
            self.send_seq = 0
        self.expect(21)
        self.recv_key = key(b"A", b"C")
        if strict:
            self.recv_seq = 0
        service = Reader(self.expect(5))
        service.byte()
        assert service.string() == b"ssh-userauth"
        if "replay" in lie:
            sent = self.send(bytes([2]) + string(b"once"))
            self.sock.sendall(sent)
        accept = bytes([6]) + string(b"ssh-userauth")
        if "bit_after_keys" in lie:
            wire = bytearray(self.seal(accept))
            self.send_seq += 1
            wire[6] ^= 1
            self.sock.sendall(bytes(wire))
        else:
            self.send(accept)
        self.log.append("accepted")
        # What the client says next: a DISCONNECT when it is done.
        while True:
            p = self.receive()
            if p[0] == 1:
                self.log.append("client disconnected, reason %d" % struct.unpack(">I", p[1:5])[0])
                return
