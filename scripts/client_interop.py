#!/usr/bin/env python3
"""The client against real servers (`docs/client.md` section 8): `examples/ssh` with OpenSSH's `sshd` where it is
installed, Dropbear's server, asyncssh's and paramiko's.

    CANCHO=/path/to/cancho python3 scripts/client_interop.py [--first-failure]

Slice 2: the key exchange with each, under each setting and each cipher it has, and a server whose key the known hosts
file does not list refused. A server that is not installed is said and skipped, except OpenSSH's when
CLIENT_NEED_SSHD=1 (CI installs it). Exit status 0 if every check passed.
"""
import os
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


def main():
    binary = build()
    work = tempfile.mkdtemp(prefix="cancho-ssh-client-")
    user = os.path.join(work, "user")
    with open(user, "wb") as f:
        f.write(os.urandom(32))

    def run(server, pq, known=None):
        r = subprocess.run([binary, "127.0.0.1", str(server.port), known or server.known_hosts, user, "alice", "--pq", pq],
                           capture_output=True, timeout=60)
        return r.returncode, r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")

    # Each server once as it comes, and once narrowed to AES-256-GCM where it can be (Dropbear's cannot from the command line).
    narrowed = {"openssh": {"ciphers": GCM}, "asyncssh": {"ciphers": GCM}}
    for cls in servers.every():
        for options in ({},) + ((narrowed[cls.name],) if cls.name in narrowed else ()):
            label = cls.name + (" with AES-256-GCM only" if options else "")
            try:
                with cls(work, **options) as server:
                    hybrid = offers_hybrid(server.port)
                    for pq in ("offer", "off", "require"):
                        code, said = run(server, pq)
                        if pq == "require" and not hybrid:
                            check("%s, --pq require, is refused: it has no hybrid" % label,
                                  code == 1 and "refused: ssh-no-common-algorithm" in said, said + server.log()[-600:])
                        else:
                            group = HYBRID if (pq != "off" and hybrid) else CURVE
                            check("%s, --pq %s: the exchange is %s and the service is accepted under its keys" % (label, pq, group),
                                  code == 0 and ("exchanged " + group + "\n") in said, said + server.log()[-600:])
                    if not options:
                        stranger = os.path.join(work, "stranger")
                        with open(stranger, "w") as f:
                            f.write("[127.0.0.1]:%d %s\n" % (server.port, servers.key_line(os.urandom(32))))
                        code, said = run(server, "offer", stranger)
                        check("%s: a key the known hosts file does not list is refused" % label,
                              code == 1 and "refused: ssh-host-key-refused" in said, said)
                        # The name is the address and the port: the same key under port 22's name is not this server's.
                        wrong = os.path.join(work, "wrong_name")
                        with open(wrong, "w") as f:
                            f.write("127.0.0.1 %s\n" % servers.key_line(server.host_public))
                        code, said = run(server, "offer", wrong)
                        check("%s: the key under another name is refused" % label,
                              code == 1 and "refused: ssh-host-key-refused" in said, said)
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
        code, said = run(server, "offer", hashed)
        check("a hashed known hosts file is refused, saying it is hashed",
              code == 1 and "hashed names" in said and "refused: ssh-host-key-refused" in said, said)
    print("all passed" if not failed else "%d failed" % len(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
