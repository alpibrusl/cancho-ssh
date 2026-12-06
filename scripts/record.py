#!/usr/bin/env python3
"""Records connections of `examples/ssh` to other servers, for `tests/client_test.cho` (`docs/client.md` section 8).

    CANCHO=/path/to/cancho python3 scripts/record.py      # writes tests/recorded.cho

The client is given fixed entropy and a fixed user key (`--entropy`), so that its secrets, its share and so every byte it
sends are the same when the test runs it again. Each logs in with that key and runs `echo hello` with no input. A relay
between it and the server keeps what each side sent. The test then feeds the server's bytes to a client started the
same way, and must send the same bytes back, ask about the same host key, and end the way the recording did: `hello`
on the output, exit status 0, the server's CLOSE answered and DISCONNECT sent. The exchange hash, the signature, the
keys, the login's signature and the session are so checked against servers that are not this package's code. Dropbear
logs the user in only as root (`servers.Dropbear`). A recording is made once and committed; run this again only when what
the client sends changes on purpose (a new list, a new message), and say so in the commit.
"""
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import servers  # noqa: E402

ENTROPY = bytes(range(1, 33))
USER_SEED = bytes(range(101, 133))

COMMAND = "echo hello"
# The packets the client's buffers are sized for: the client says its largest packet in CHANNEL_OPEN, so the test must
# size its buffers the same, and a buffer for `packet_max()` (71 KB) is more than a test's region gives one slice.
PACKET = 16384

# name, server class and its options, the client's setting, and the exchange the recording must have agreed.
RECORDINGS = [
    ("dropbear_curve", servers.Dropbear, {}, "offer", 1),
    ("asyncssh_hybrid", servers.Asyncssh, {"banner": b"recorded banner\n"}, "offer", 2),
    ("asyncssh_curve_gcm", servers.Asyncssh, {"kex": "curve25519-sha256", "ciphers": "aes256-gcm@openssh.com"}, "offer", 1),
    ("paramiko_hybrid_gcm", servers.Paramiko, {}, "require", 2),
]


def build():
    cancho = os.environ.get("CANCHO", "cancho")
    out = os.path.join(ROOT, "build", "ssh")
    files = [os.path.join(ROOT, "examples", "ssh", f) for f in sorted(os.listdir(os.path.join(ROOT, "examples", "ssh"))) if f.endswith(".cho")]
    files.append(os.path.join(ROOT, "examples", "sshd", "keys.cho"))
    files += [os.path.join(ROOT, "src", f) for f in sorted(os.listdir(os.path.join(ROOT, "src"))) if f.endswith(".cho")]
    subprocess.run([cancho, "build", *files, "--std", "-o", out], check=True)
    return out


def relay(listener, port, kept):
    """One connection through: what the client sent into kept["client"], the server's into kept["server"]."""
    a, _ = listener.accept()
    b = socket.create_connection(("127.0.0.1", port))
    kept["client"] = b""
    kept["server"] = b""
    open_ = {a: True, b: True}
    while open_[a] and open_[b]:
        ready, _, _ = select.select([a, b], [], [], 10)
        if not ready:
            break
        for s in ready:
            data = s.recv(65536)
            if not data:
                open_[s] = False
                continue
            if s is a:
                kept["client"] += data
                b.sendall(data)
            else:
                kept["server"] += data
                a.sendall(data)
    a.close()
    b.close()


def record(binary, work, cls, options, pq):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    public = Ed25519PrivateKey.from_private_bytes(USER_SEED).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with cls(work, user_public=public, **options) as server:
        if not server.logins:
            raise RuntimeError("%s cannot log the user in here (Dropbear needs root)" % server.name)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        proxy = listener.getsockname()[1]
        known = os.path.join(work, "known_relay")
        with open(known, "w") as f:
            f.write("[127.0.0.1]:%d %s\n" % (proxy, servers.key_line(server.host_public)))
        kept = {}
        t = threading.Thread(target=relay, args=(listener, server.port, kept))
        t.start()
        r = subprocess.run([binary, "127.0.0.1", str(proxy), known, os.path.join(work, "user"), server.user, "--pq", pq,
                            "--entropy", os.path.join(work, "entropy"), "--packet", str(PACKET), "--", COMMAND], capture_output=True, timeout=60)
        t.join(30)
        listener.close()
        if r.returncode != 0 or r.stdout != b"hello\n":
            raise RuntimeError("the client did not run the command on %s: %r %r" % (server.name, r.stdout, r.stderr))
        return kept["client"], kept["server"], server.host_public, r.stderr.decode(), server.user


def chunks(text, width):
    return [text[i:i + width] for i in range(0, len(text), width)]


def main():
    binary = build()
    work = tempfile.mkdtemp(prefix="cancho-ssh-record-")
    with open(os.path.join(work, "entropy"), "wb") as f:
        f.write(ENTROPY)
    with open(os.path.join(work, "user"), "wb") as f:
        f.write(USER_SEED)
    out = ["edition 7;", "module client_recorded;", "",
           "// Connections of `examples/ssh` to servers that are not this package's, each a login and `echo hello`, written",
           "// by `scripts/record.py`: do not edit. Each is what the client sent and what the server sent, in hex, for the",
           "// entropy and the user key below, which `tests/client_test.cho` starts a client with again.", "",
           "pub fn entropy() -> [] &static [byte] {", '    return "%s";' % ENTROPY.hex(), "}", "",
           "pub fn user_seed() -> [] &static [byte] {", '    return "%s";' % USER_SEED.hex(), "}", "",
           "pub fn count() -> [] int {", "    return %d;" % len(RECORDINGS), "}", ""]
    out += ["pub fn command() -> [] &static [byte] {", '    return "%s";' % COMMAND, "}", ""]
    out += ["pub fn packet() -> [] int {", "    return %d;" % PACKET, "}", ""]
    parts = {"client": [], "server": [], "host": [], "pq": [], "group": [], "name": [], "user": [], "banner": []}
    for i, (name, cls, options, pq, group) in enumerate(RECORDINGS):
        client, server, host, said, user = record(binary, work, cls, options, pq)
        want = "exchanged " + ("mlkem768x25519-sha256" if group == 2 else "curve25519-sha256")
        if want not in said:
            raise RuntimeError("%s: %s, not %s" % (name, said, want))
        print("%s: client %d bytes, server %d bytes" % (name, len(client), len(server)))
        parts["client"].append((i, client.hex()))
        parts["server"].append((i, server.hex()))
        parts["host"].append((i, host.hex()))
        parts["pq"].append((i, {"off": 0, "offer": 1, "require": 2}[pq]))
        parts["group"].append((i, group))
        parts["name"].append((i, name))
        parts["user"].append((i, user))
        parts["banner"].append((i, options.get("banner", b"").decode().replace("\n", "\\n")))
    texts = ("name", "user", "banner")
    for field in ("name", "user", "banner", "pq", "group"):
        kind = "&static [byte]" if field in texts else "int"
        out.append("pub fn %s(i: int) -> [] %s {" % (field, kind))
        for i, v in parts[field]:
            out += ["    if i == %d {" % i, ('        return "%s";' if field in texts else "        return %d;") % v, "    }"]
        out += ['    return %s;' % ('""' if field in texts else "0"), "}", ""]
    for field in ("host", "client", "server"):
        out.append("// In hex.")
        out.append("pub fn %s(i: int) -> [] &static [byte] {" % field)
        for i, v in parts[field]:
            out += ["    if i == %d {" % i, '        return "%s";' % v, "    }"]
        out += ['    return "";', "}", ""]
    with open(os.path.join(ROOT, "tests", "recorded.cho"), "w") as f:
        f.write("\n".join(out))
    print("wrote tests/recorded.cho")


if __name__ == "__main__":
    main()
