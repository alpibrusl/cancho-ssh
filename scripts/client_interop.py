#!/usr/bin/env python3
"""The client against real servers (`docs/client.md` section 8): `examples/ssh` with OpenSSH's `sshd` where it is
installed, Dropbear's server, asyncssh's and paramiko's.

    CANCHO=/path/to/cancho python3 scripts/client_interop.py [--first-failure]

Slice 3: with each, under each setting and each cipher it has, the key exchange, the login and a command; and, with
each as it comes, the command's output, errors and exit status kept apart, an exit by a signal, output and input
larger than the windows, the banner shown, a user key the server does not know refused, and a server whose key the
known hosts file does not list refused. A server that is not installed is said and skipped, except OpenSSH's when
CLIENT_NEED_SSHD=1 (CI installs it); Dropbear logs nobody in without root (`servers.Dropbear`), which is said, and is
a failure when CLIENT_NEED_LOGINS=1 (CI's container is root). Exit status 0 if every check passed.
"""
import os
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import servers  # noqa: E402
from record import build  # noqa: E402

HYBRID = "mlkem768x25519-sha256"
CURVE = "curve25519-sha256"
CHACHA = "chacha20-poly1305@openssh.com"
GCM = "aes256-gcm@openssh.com"
failed = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else "\n     " + detail.replace("\n", "\n     ")))
    if not ok:
        failed.append(name)
        if "--first-failure" in sys.argv:
            sys.exit(1)


def offers_hybrid(port):
    """Does the server on `port` list the hybrid? Read from its own KEXINIT, which it sends in the clear after the
    identification lines, by a socket of this script's: the server's word, not the client's, and not a table of
    versions (Dropbear 2022.83 has no hybrid and 2025.89 has).
    """
    import socket
    import struct
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(b"SSH-2.0-probe\r\n")
        data = b""
        while True:
            while b"\n" not in data:
                got = s.recv(4096)
                if not got:
                    return False
                data += got
            line, data = data.split(b"\n", 1)
            if line.startswith(b"SSH-"):
                break
        while len(data) < 4 or len(data) < 4 + struct.unpack(">I", data[:4])[0]:
            got = s.recv(65536)
            if not got:
                return False
            data += got
        payload = data[5:]
        if payload[0] != 20:
            return False
        n = struct.unpack(">I", payload[17:21])[0]
        return HYBRID in payload[21:21 + n].decode().split(",")


BANNER = b"Welcome\x07 here\n"
SHOWN = "Welcome? here\n"


def main():
    binary = build()
    work = tempfile.mkdtemp(prefix="cancho-ssh-client-")
    user = os.path.join(work, "user")
    with open(user, "wb") as f:
        f.write(os.urandom(32))
    with open(user, "rb") as f:
        user_public = public_of(f.read())
    other = os.path.join(work, "other_user")
    with open(other, "wb") as f:
        f.write(os.urandom(32))
    rng = random.Random(3)
    big_input = os.path.join(work, "big_input")
    big = bytes(rng.getrandbits(8) for _ in range(700000))
    with open(big_input, "wb") as f:
        f.write(big)
    empty = os.path.join(work, "empty")
    open(empty, "wb").close()
    seq = "".join("%d\n" % k for k in range(1, 400001)).encode()

    def run(server, pq, command=(), known=None, key=None, input=None):
        args = [binary, "127.0.0.1", str(server.port), known or server.known_hosts, key or user, server.user, "--pq", pq]
        if input:
            args += ["--input", input]
        if command:
            args += ["--"] + list(command)
        r = subprocess.run(args, capture_output=True, timeout=120)
        return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")

    def told(code, out, err, server):
        return "exit %d\nstdout %r\nstderr %s\nserver %s" % (code, out[:300], err[-800:], server.log()[-800:])

    # Each server once as it comes, and once narrowed to AES-256-GCM where it can be (Dropbear's cannot from the command line).
    narrowed = {"openssh": {"ciphers": GCM}, "asyncssh": {"ciphers": GCM}}
    for cls in servers.every():
        for options in ({},) + ((narrowed[cls.name],) if cls.name in narrowed else ()):
            label = cls.name + (" with AES-256-GCM only" if options else "")
            try:
                with cls(work, user_public=user_public, banner=BANNER, **options) as server:
                    hybrid = offers_hybrid(server.port)
                    if not server.logins:
                        if os.environ.get("CLIENT_NEED_LOGINS") == "1":
                            check("%s logs the test's user in (CLIENT_NEED_LOGINS=1)" % label, False, "it cannot here: not root")
                        else:
                            print("skip %s's logins: it can log the test's user in only as root" % label)
                    for pq in ("offer", "off", "require"):
                        if pq == "require" and not hybrid:
                            code, out, err = run(server, pq, ["echo", "hello"])
                            check("%s, --pq require, is refused: it has no hybrid" % label,
                                  code == 255 and "refused: ssh-no-common-algorithm" in err, told(code, out, err, server))
                            continue
                        group = HYBRID if (pq != "off" and hybrid) else CURVE
                        if server.logins:
                            code, out, err = run(server, pq, ["echo", "hello"])
                            check("%s, --pq %s: %s, the login, and a command's output" % (label, pq, group),
                                  code == 0 and out == b"hello\n" and ("exchanged " + group + "\n") in err, told(code, out, err, server))
                        else:
                            code, out, err = run(server, pq)
                            check("%s, --pq %s: %s, and the key not taken" % (label, pq, group),
                                  code == 255 and ("exchanged " + group + "\n") in err and "refused: ssh-auth-refused" in err,
                                  told(code, out, err, server))
                    if options:
                        continue
                    if server.logins:
                        code, out, err = run(server, "offer", ["printf out; printf err >&2; exit 3"])
                        check("%s: output and errors kept apart, and the exit status" % label,
                              code == 3 and out == b"out" and err.count("err") == 1 and "ssh: refused" not in err, told(code, out, err, server))
                        check("%s: the banner shown before the login, its control byte as ?" % label, SHOWN in err, told(code, out, err, server))
                        code, out, err = run(server, "offer", ["seq 1 400000"])
                        check("%s: 2.7 MB of output, past the window this side offers" % label, code == 0 and out == seq,
                              told(code, out, err, server))
                        code, out, err = run(server, "offer", ["seq 1 400000 >&2"])
                        check("%s: 2.7 MB of errors, past the window" % label,
                              code == 0 and out == b"" and err.encode().count(b"\n399999\n") == 1, told(code, out, err, server)[:600])
                        code, out, err = run(server, "offer", ["cat"], input=big_input)
                        check("%s: 700 KB of input, past the server's window, back through cat" % label, code == 0 and out == big,
                              told(code, out, err, server))
                        code, out, err = run(server, "offer", ["cat; echo done"], input=empty)
                        check("%s: no input, and its end seen" % label, code == 0 and out == b"done\n", told(code, out, err, server))
                        code, out, err = run(server, "offer", ["kill -TERM $$"])
                        by_signal = "ended by a signal" in err or cls.name == "paramiko"
                        check("%s: a command ended by a signal" % label, code == 255 and by_signal, told(code, out, err, server))
                        code, out, err = run(server, "offer", ["echo " + "a" * 251])
                        check("%s: a command of 256 bytes, the most" % label, code == 0 and out == b"a" * 251 + b"\n",
                              told(code, out, err, server))
                        code, out, err = run(server, "offer", ["echo", "hello"], key=other)
                        check("%s: a user key the server does not know is refused" % label,
                              code == 255 and out == b"" and "refused: ssh-auth-refused" in err, told(code, out, err, server))
                    stranger = os.path.join(work, "stranger")
                    with open(stranger, "w") as f:
                        f.write("[127.0.0.1]:%d %s\n" % (server.port, servers.key_line(os.urandom(32))))
                    code, out, err = run(server, "offer", ["echo", "hello"], known=stranger)
                    check("%s: a key the known hosts file does not list is refused" % label,
                          code == 255 and out == b"" and "refused: ssh-host-key-refused" in err, told(code, out, err, server))
                    # The name is the address and the port: the same key under port 22's name is not this server's.
                    wrong = os.path.join(work, "wrong_name")
                    with open(wrong, "w") as f:
                        f.write("127.0.0.1 %s\n" % servers.key_line(server.host_public))
                    code, out, err = run(server, "offer", ["echo", "hello"], known=wrong)
                    check("%s: the key under another name is refused" % label,
                          code == 255 and "refused: ssh-host-key-refused" in err, told(code, out, err, server))
            except servers.Missing as e:
                if cls.name == "openssh" and os.environ.get("CLIENT_NEED_SSHD") == "1":
                    check("OpenSSH's sshd is installed (CLIENT_NEED_SSHD=1)", False, str(e))
                else:
                    print("skip %s: %s is not installed" % (label, e))
                break
    # A hashed known hosts file is said to be one, not passed over in silence.
    with servers.Asyncssh(work) as server:
        hashed = os.path.join(work, "hashed")
        with open(hashed, "w") as f:
            f.write("|1|c2FsdHNhbHRzYWx0c2FsdHNhbHQ=|aGFzaGhhc2hoYXNoaGFzaGhhc2g= %s\n" % servers.key_line(server.host_public))
        code, out, err = run(server, "offer", ["echo", "hello"], known=hashed)
        check("a hashed known hosts file is refused, saying it is hashed",
              code == 255 and "hashed names" in err and "refused: ssh-host-key-refused" in err, err)
    print("all passed" if not failed else "%d failed" % len(failed))
    return 1 if failed else 0


def public_of(seed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


if __name__ == "__main__":
    sys.exit(main())
