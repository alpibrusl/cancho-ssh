"""A small SSH server that can lie: the tool of `scripts/client_hostile.py` (`docs/client.md` section 8).

It speaks what `ssh_client` speaks (curve25519-sha256 or mlkem768x25519-sha256, ssh-ed25519, chacha20-poly1305@openssh.com
or aes256-gcm@openssh.com) with Python's `cryptography`: the key exchange, a re-key it starts itself, the login (whose
signature it checks, RFC 4252 section 7), one session channel with `exec`, and the end. Every step can be done wrongly
on purpose: a signature over the wrong hash or by the wrong key, a share of the wrong length, a packet with a changed
bit, a login answered out of turn, a channel message before the channel is open, an exit status twice. The command is
not run: the input is sent back, then `ran <command>` on the output and `err` on the errors, and the status is 3. It is written from the RFCs, draft-ietf-sshm-mlkem-hybrid-kex and OpenSSH's PROTOCOL files, with the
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
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from minissh import CHACHA, GCM, HYBRID, RAW, Closed, GcmKey, Reader, chacha, mpint, string, u32
from cryptography.hazmat.primitives.poly1305 import Poly1305

CURVE = "curve25519-sha256"
CERT = b"ssh-ed25519-cert-v01@openssh.com"


class Liar:
    """One connection, served in a thread, telling the lies named in `lies`."""

    def __init__(self, lies=(), kex=HYBRID + "," + CURVE, ciphers=CHACHA + "," + GCM, host_keys="ssh-ed25519",
                 strict=True, lines=0, banner=None, ca=None, hostbound=False, host_cert=None, host_cert2=None):
        self.lies = set(lies)
        # Slice d (cancho-os docs/ssh-certificates.md 7.4): `host_cert`, the blob of a host certificate of this server's
        # key, sent as its host key; `host_cert2`, another certificate of the same key, for a re-key that changes it.
        self.host_cert = host_cert
        self.host_cert2 = host_cert2
        # Slice 7 (`docs/client.md` section 11): `ca`, the 32-byte key of a certificate authority whose user
        # certificates log in (and then only they do); `hostbound`, the EXT_INFO that names
        # `publickey-hostbound@openssh.com` sent after NEWKEYS, to a client that offered `ext-info-c`.
        self.ca = ca
        self.hostbound = hostbound
        self.bound = False
        self.banner = banner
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

    def kexinit(self, first=True):
        names = self.kex_names + (",kex-strict-s-v00@openssh.com" if self.strict_offered and first else "")
        lists = [names, self.host_key_names, self.cipher_names, self.cipher_names, "hmac-sha2-256", "hmac-sha2-256",
                 "none", "none", "", ""]
        return bytes([20]) + os.urandom(16) + b"".join(string(l.encode()) for l in lists) + b"\0" + u32(0)

    def serve(self):
        self.sock, _ = self.listener.accept()
        self.sock.settimeout(15)
        self.buffer = b""
        self.send_seq = self.recv_seq = 0
        self.send_key = self.recv_key = None
        self.session_id = None
        try:
            self.run()
        except (Closed, ConnectionError, socket.timeout, AssertionError, OSError, InvalidSignature) as e:
            self.log.append("ended: %r" % (e,))
        self.sock.close()

    def negotiate(self, theirs):
        """The exchange and the cipher agreed from the client's KEXINIT, the client's order deciding; None for none."""
        r = Reader(theirs)
        r.at = 17
        client_kex = r.string().decode().split(",")
        if self.session_id is None:
            # Strict key exchange is agreed at the first exchange, and holds for the connection.
            self.strict = self.strict_offered and "kex-strict-c-v00@openssh.com" in client_kex
        chosen = [k for k in client_kex if k in self.kex_names.split(",")]
        if not chosen:
            self.log.append("no exchange in common")
            return None
        r.string()
        client_ciphers = r.string().decode().split(",")
        common = [c for c in client_ciphers if c in self.cipher_names.split(",")]
        if not common:
            self.log.append("no cipher in common")
            return None
        self.kex, self.cipher = chosen[0], common[0]
        return True

    def exchange(self, mine, theirs, first):
        """The share, the reply and NEWKEYS both ways, with the lies that belong to them; `first` for the first exchange."""
        lie = self.lies if first else set()
        if first and "ignore_in_kex" in lie:
            self.send(bytes([2]) + string(b""))
        if first and "newkeys_early" in lie:
            self.send(bytes([21]))
        init = Reader(self.expect(30))
        init.byte()
        share = init.string()
        hybrid = self.kex == HYBRID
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
        if self.host_cert is not None:
            host_blob = self.host_cert
        if not first and "rekey_other_cert" in self.lies:
            host_blob = self.host_cert2
        self.host_blob = host_blob
        if "cert_garbage" in lie:
            host_blob = string(CERT) + os.urandom(60)
        if "cert_too_long" in lie:
            host_blob = host_blob + bytes(1100)
        if "cert_plain" in lie:
            host_blob = string(b"ssh-ed25519") + string(self.host_public)
        if "host_key_rsa" in lie:
            host_blob = string(b"ssh-rsa") + string(b"\x01\x00\x01") + string(os.urandom(257))
        if "host_key_short" in lie:
            host_blob = b"\x00"
        signer = self.key
        if not first and "rekey_other_host" in self.lies:
            signer = Ed25519PrivateKey.generate()
            host_blob = string(b"ssh-ed25519") + string(signer.public_key().public_bytes(*RAW))
        h = hashlib.sha256(string(self.client_banner) + string(self.banner_line) + string(theirs) + string(mine) + string(host_blob)
                           + string(share) + string(server_share) + k_encoded).digest()
        signed = h
        if "sig_other_hash" in lie:
            signed = hashlib.sha256(b"another exchange" + h).digest()
        if "sig_other_key" in lie:
            signer = Ed25519PrivateKey.generate()
        sig = signer.sign(signed)
        if "sig_byte" in lie:
            sig = sig[:20] + bytes([sig[20] ^ 0x40]) + sig[21:]
        reply = bytes([31]) + string(host_blob) + string(server_share) + string(string(b"ssh-ed25519") + string(sig))
        self.send(reply)
        self.send(bytes([21]))
        if self.session_id is None:
            self.session_id = h
        session_id = self.session_id

        def made(letter):
            k1 = hashlib.sha256(k_encoded + h + letter + session_id).digest()
            return k1 + hashlib.sha256(k_encoded + h + k1).digest()

        def key(iv_letter, key_letter):
            if self.cipher == GCM:
                return GcmKey(made(key_letter)[:32], made(iv_letter)[:12])
            return made(key_letter)
        # Under strict key exchange the sequence numbers go back to 0 after every NEWKEYS, not only the first
        # (OpenSSH's PROTOCOL, "This behaviour persists for the duration of the connection").
        self.send_key = key(b"B", b"D")
        if self.strict and "no_seq_reset" not in lie:
            self.send_seq = 0
        self.expect(21)
        self.recv_key = key(b"A", b"C")
        if self.strict:
            self.recv_seq = 0

    def rekey(self):
        """A key exchange this server starts, as any server may at any time after the first (RFC 4253 section 9)."""
        mine = self.kexinit(first=False)
        self.send(mine)
        while True:
            theirs = self.receive()
            if theirs[0] == 20:
                break
            # What the client sent before it read this KEXINIT: kept, as the session's.
            self.early.append(theirs)
        if not self.negotiate(theirs):
            return
        self.exchange(mine, theirs, False)
        self.log.append("re-keyed")

    def client_rekey(self, theirs):
        """A key exchange the client started with `theirs`. Before this server's KEXINIT, the lies that send what a
        server may still send before it has seen the client's: then the exchange, in which `expect` takes nothing but
        its messages, so a client that sent anything else in that time is caught. After NEWKEYS the answers the client
        owed come first. Answers False when the session is over (the CLOSE sent before)."""
        lie = self.lies
        first = not self.client_rekeyed
        self.client_rekeyed = True
        if first and "held_requests" in lie:
            self.send(bytes([98]) + u32(0) + string(b"keepalive@openssh.com") + b"\1")
            self.send(bytes([80]) + string(b"keepalive@openssh.com") + b"\1")
            self.send(bytes([94]) + u32(0) + string(b"held "))
        if first and "held_close" in lie:
            self.send(bytes([96]) + u32(0))
            self.send(bytes([97]) + u32(0))
        mine = self.kexinit(first=False)
        self.send(mine)
        if not self.negotiate(theirs):
            return False
        self.exchange(mine, theirs, False)
        self.log.append("re-keyed by the client")
        if first and "held_requests" in lie:
            self.log.append("held answers %d %d" % (self.answer(), self.answer()))
        if first and "held_close" in lie:
            self.log.append("after the re-key the client sent %d" % self.answer())
            return False
        return True

    def answer(self):
        """The number of the client's answer to a request: the next message that is not data, EOF or a window, which
        are kept for the session."""
        while True:
            p = self.receive()
            if p[0] not in (93, 94, 96):
                return p[0]
            self.early.append(p)

    def next_message(self):
        if self.early:
            return self.early.pop(0)
        return self.receive()

    def run(self):
        lie = self.lies
        self.early = []
        self.client_rekeyed = False
        for k in range(self.lines):
            self.sock.sendall(b"a line before the identification %d\r\n" % k)
        self.banner_line = b"SSH-2.0-minisshd"
        self.sock.sendall(self.banner_line + b"\r\n")
        line = b""
        while not line.endswith(b"\n"):
            line += self.need(1)
        self.client_banner = line.rstrip(b"\r\n")
        if "ignore_first" in lie:
            self.send(bytes([2]) + string(b""))
        mine = self.kexinit()
        self.send(mine)
        theirs = self.expect(20)
        if not self.negotiate(theirs):
            return
        self.exchange(mine, theirs, True)
        offered = Reader(theirs[17:]).string().split(b",")
        if b"ext-info-c" in offered:
            self.log.append("ext-info-c offered")
        if self.hostbound and b"ext-info-c" in offered:
            ext = bytes([7]) + u32(1) + string(b"publickey-hostbound@openssh.com") + string(b"0")
            self.send(ext)
            if "ext_info_twice" in lie:
                self.send(ext)
            self.bound = True
        service = Reader(self.expect(5))
        service.byte()
        assert service.string() == b"ssh-userauth"
        if "replay" in lie:
            sent = self.send(bytes([2]) + string(b"once"))
            self.sock.sendall(sent)
        if "success_early" in lie:
            self.send(bytes([52]))
        accept = bytes([6]) + string(b"ssh-userauth")
        if "bit_after_keys" in lie:
            wire = bytearray(self.seal(accept))
            self.send_seq += 1
            wire[6] ^= 1
            self.sock.sendall(bytes(wire))
        else:
            self.send(accept)
        self.log.append("accepted")
        self.login()

    def login(self):
        lie = self.lies
        request = self.expect(50)
        r = Reader(request)
        r.byte()
        user, service, method = r.string(), r.string(), r.string()
        signed = r.byte()
        algorithm, blob = r.string(), r.string()
        if self.bound:
            # OpenSSH's PROTOCOL, section 2.5: the server's host key after the user's, under the signature.
            assert r.string() == self.host_blob, "the login is bound to another host key"
        before = r.at
        sig_blob = r.string()
        assert r.at == len(request), "bytes after the signature"
        wanted = b"publickey-hostbound-v00@openssh.com" if self.bound else b"publickey"
        assert (service, method, signed) == (b"ssh-connection", wanted, 1), "method %r, %r wanted" % (method, wanted)
        if self.ca is not None:
            assert algorithm == CERT, "a plain key where a certificate is wanted"
            public = self.certified(blob, user)
        else:
            assert algorithm == b"ssh-ed25519"
            b = Reader(blob)
            assert b.string() == b"ssh-ed25519"
            public = b.string()
        s = Reader(sig_blob)
        assert s.string() == b"ssh-ed25519"
        signature = s.string()
        Ed25519PublicKey.from_public_bytes(public).verify(signature, string(self.session_id) + request[:before])
        self.log.append("signed right by the user's key, as %s" % user.decode())
        if self.bound:
            self.log.append("bound to this host")
        self.user_public = public
        if "kexinit_in_login" in lie:
            self.rekey()
        if self.banner is not None:
            self.send(bytes([53]) + string(self.banner) + string(b""))
        if "pk_ok" in lie:
            self.send(bytes([60]) + string(b"ssh-ed25519") + string(blob))
        if "auth_failure" in lie:
            self.send(bytes([51]) + string(b"publickey") + b"\0")
        if "auth_partial" in lie:
            self.send(bytes([51]) + string(b"publickey") + b"\1")
        if "data_before_open" in lie:
            self.send(bytes([52]))
            self.send(bytes([94]) + u32(0) + string(b"early"))
        self.send(bytes([52]))
        if "ext_info_late" in lie:
            self.send(bytes([7]) + u32(0))
        if "banner_after_success" in lie:
            self.send(bytes([53]) + string(b"too late") + string(b""))
        self.log.append("logged in")
        self.session()

    def certified(self, blob, user):
        """The key an `ssh-ed25519-cert-v01@openssh.com` user certificate certifies, once the CA's signature over it,
        its type and its principals are checked (OpenSSH's PROTOCOL.certkeys); dates and options are not judged here."""
        c = Reader(blob)
        assert c.string() == CERT
        c.string()
        public = c.string()
        serial = struct.unpack(">Q", c.data[c.at:c.at + 8])[0]
        c.at += 8
        kind = c.u32()
        key_id = c.string()
        principals, p = [], Reader(c.string())
        while p.at < len(p.data):
            principals.append(p.string())
        c.at += 16
        c.string()
        c.string()
        c.string()
        signer = Reader(c.string())
        assert signer.string() == b"ssh-ed25519" and signer.string() == self.ca, "a certificate by another authority"
        signed_to = c.at
        sig = Reader(c.string())
        assert c.at == len(blob), "bytes after the certificate's signature"
        assert sig.string() == b"ssh-ed25519"
        Ed25519PublicKey.from_public_bytes(self.ca).verify(sig.string(), blob[:signed_to])
        assert kind == 1, "not a user certificate"
        assert user in principals, "%r is not a principal" % user
        self.log.append("a certificate by the authority, %s serial %d, for %s" % (key_id.decode(), serial, user.decode()))
        return public

    def session(self):
        lie = self.lies
        opened = Reader(self.expect(90))
        opened.byte()
        assert opened.string() == b"session"
        chan, window, most = opened.u32(), opened.u32(), opened.u32()
        assert chan == 0 and window > 0 and most > 0
        if "open_failure" in lie:
            self.send(bytes([92]) + u32(chan) + u32(1) + string(b"no") + string(b""))
        if "global_request" in lie:
            self.send(bytes([80]) + string(b"keepalive@openssh.com") + b"\1")
            self.log.append("global request: client answered %d" % self.answer())
        recipient = chan + 1 if "confirm_other_channel" in lie else chan
        self.send(bytes([91]) + u32(recipient) + u32(5) + u32(0x200000) + u32(32768))
        if "confirm_twice" in lie:
            self.send(bytes([91]) + u32(recipient) + u32(5) + u32(0x200000) + u32(32768))
        request = Reader(self.expect(98))
        request.byte()
        assert request.u32() == 5
        kind = request.string()
        assert request.byte() == 1
        terminal = kind == b"pty-req"
        if terminal:
            term, columns, rows, width, height, modes = request.string(), request.u32(), request.u32(), request.u32(), request.u32(), request.string()
            assert request.at == len(request.data) and (width, height, modes) == (0, 0, b"\0")
            self.log.append("pty-req %s %dx%d" % (term.decode(), columns, rows))
            self.send(bytes([100 if "pty_failure" in lie else 99]) + u32(chan))
            request = Reader(self.expect(98))
            request.byte()
            assert request.u32() == 5
            kind = request.string()
            assert request.byte() == 1
        if kind == b"shell":
            command = b"shell"
            self.log.append("shell")
        else:
            assert kind == b"exec"
            command = request.string()
            self.log.append("exec %r" % command)
        if "exec_failure" in lie or "shell_failure" in lie and kind == b"shell":
            self.send(bytes([100]) + u32(chan))
        self.send(bytes([99]) + u32(chan))
        if "answer_twice" in lie:
            self.send(bytes([99]) + u32(chan))
        if "kexinit_in_data" in lie:
            self.send(bytes([94]) + u32(chan) + string(b"before "))
            self.rekey()
            self.send(bytes([94]) + u32(chan) + string(b"after\n"))
        if "channel_request" in lie:
            self.send(bytes([98]) + u32(chan) + string(b"keepalive@openssh.com") + b"\1")
            self.log.append("channel request: client answered %d" % self.answer())
        if "debug_in_session" in lie:
            self.send(bytes([4]) + b"\1" + string(b"a debug message") + string(b""))
            self.send(bytes([2]) + string(b"ignored"))
        # The input, until the client's EOF; under a terminal, until a Ctrl-D at a line's start, as a terminal's line
        # discipline ends it (the client sends no EOF there: Dropbear 2025.89 closes the terminal on one).
        given = b""
        while True:
            p = self.next_message()
            if p[0] == 94:
                d = Reader(p)
                d.byte()
                d.u32()
                given += d.string()
                if terminal and given.endswith(b"\4") and (len(given) == 1 or given[-2:-1] in (b"\n", b"\4")):
                    given = given.replace(b"\4", b"")
                    break
            elif p[0] == 96:
                assert not terminal, "the channel's EOF under a terminal"
                break
            elif p[0] == 20:
                if not self.client_rekey(p):
                    return
            elif p[0] != 93:
                raise AssertionError("expected data or EOF, got %d" % p[0])
        self.log.append("input %d bytes, then %s" % (len(given), "Ctrl-D" if terminal else "EOF"))
        target = 7 if "other_channel" in lie else chan
        for k in range(0, len(given), 30000):
            self.send(bytes([94]) + u32(target) + string(given[k:k + 30000]))
        self.send(bytes([94]) + u32(target) + string(b"ran " + command + b"\n"))
        self.send(bytes([95]) + u32(chan) + u32(1) + string(b"err\n"))
        if "extended_other" in lie:
            self.send(bytes([95]) + u32(chan) + u32(2) + string(b"other\n"))
        if "exit_signal" in lie:
            self.send(bytes([98]) + u32(chan) + string(b"exit-signal") + b"\0" + string(b"TERM") + b"\0" + string(b"") + string(b""))
        elif "no_status" not in lie:
            self.send(bytes([98]) + u32(chan) + string(b"exit-status") + b"\0" + u32(3))
        if "exit_twice" in lie:
            self.send(bytes([98]) + u32(chan) + string(b"exit-status") + b"\0" + u32(4))
        self.send(bytes([96]) + u32(chan))
        self.send(bytes([97]) + u32(chan))
        self.log.append("closed")
        # What the client says next: its CLOSE, then a DISCONNECT.
        while True:
            p = self.next_message()
            if p[0] == 20:
                self.client_rekey(p)
            if p[0] == 97:
                self.log.append("client closed")
            if p[0] == 1:
                self.log.append("client disconnected, reason %d" % struct.unpack(">I", p[1:5])[0])
                return
