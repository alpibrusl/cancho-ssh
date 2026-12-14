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

    lines = os.path.join(work, "lines")
    sent_lines = b"".join(b"line %06d of the re-key check, padded to be long enough to count\n" % k for k in range(6000))
    with open(lines, "wb") as f:
        f.write(sent_lines)
    typed_line = os.path.join(work, "typed_line")
    with open(typed_line, "wb") as f:
        f.write(b"typed\npartial")
    shell_input = os.path.join(work, "shell_input")
    with open(shell_input, "wb") as f:
        f.write(b"echo hi from the shell\nexit 3\n")

    def run(server, pq, command=(), known=None, key=None, input=None, extra=()):
        args = [binary, "127.0.0.1", str(server.port), known or server.known_hosts, key or user, server.user, "--pq", pq]
        args += list(extra)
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
                        # Slice 4: re-keys this side starts, 6,000 lines out and back with a limit of 16 KiB; a shell; a terminal.
                        code, out, err = run(server, "offer", ["cat"], input=lines, extra=["--rekey", "16384"])
                        check("%s: 6,000 lines through cat, across re-keys this side starts" % label,
                              code == 0 and out == sent_lines and exchanges(err) >= 10, told(code, out, err, server))
                        # Each way alone: what is read counts towards a re-key, and what is written does. A server goes on sending
                        # until it reads this side's KEXINIT, up to the window (1 MiB), so a re-key comes after the limit and
                        # what was on its way: 2.7 MB under a limit of 64 KiB is at least two.
                        code, out, err = run(server, "offer", ["seq 1 400000"], extra=["--rekey", "65536"])
                        check("%s: 2.7 MB of output, across re-keys this side starts" % label,
                              code == 0 and out == seq and exchanges(err) >= 3, told(code, out, err, server))
                        code, out, err = run(server, "offer", ["cat > /dev/null"], input=big_input, extra=["--rekey", "32768"])
                        check("%s: 700 KB of input, across re-keys this side starts" % label,
                              code == 0 and out == b"" and exchanges(err) >= 10, told(code, out, err, server))
                        code, out, err = run(server, "offer", input=shell_input, extra=["--shell"])
                        check("%s: a shell, its input, and its exit status" % label,
                              code == 3 and out == b"hi from the shell\n", told(code, out, err, server))
                        # `test -t 0`, not `tty`, whose newline some systems leave out; what a server writes on the terminal
                        # before the command (OpenSSH's debug lines, as root) comes before it.
                        code, out, err = run(server, "offer", ["test -t 0 && echo terminal; echo $TERM; stty size"],
                                             extra=["--terminal", "xterm-256color", "--size", "100x30"])
                        check("%s: a terminal, its name and its size" % label,
                              code == 0 and out.endswith(b"terminal\r\nxterm-256color\r\n30 100\r\n"),
                              told(code, out, err, server))
                        # With a terminal the input is ended by Ctrl-D, as typed, not by the channel's EOF (which Dropbear
                        # 2025.89 answers by closing the terminal): twice when it does not end a line.
                        code, out, err = run(server, "offer", ["cat; echo done"], input=typed_line, extra=["--terminal", "xterm"])
                        check("%s: a terminal's input ends with Ctrl-D, at a line's end and in the middle of one" % label,
                              code == 0 and b"partial" in out and out.endswith(b"done\r\n"), told(code, out, err, server))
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
    # Re-keys the server starts: OpenSSH's `RekeyLimit`, asyncssh's and paramiko's own limits, of 16 KiB (Dropbear's is
    # fixed when it is built).
    for cls in (servers.Openssh, servers.Asyncssh, servers.Paramiko):
        try:
            with cls(work, user_public=user_public, rekey=16384) as server:
                if not server.logins:
                    continue
                code, out, err = run(server, "offer", ["cat"], input=lines)
                # paramiko starts one and no more under its limit; OpenSSH and asyncssh start one each 16 KiB.
                check("%s: 6,000 lines through cat, across re-keys the server starts (%d exchanges)" % (cls.name, exchanges(err)),
                      code == 0 and out == sent_lines and exchanges(err) >= 2, told(code, out, err, server))
        except servers.Missing as e:
            print("skip %s's re-keys: %s is not installed" % (cls.name, e))
    certificates(run, told, work, user)
    host_certificates(run, told, work, user, user_public)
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


def certificate(work, user, name, principal, validity="-1m:+1h", option=None):
    """A certificate of the user's key by the authority `work/ca`, made by `ssh-keygen -s`; the path of its blob."""
    import base64
    ca = os.path.join(work, "ca")
    if not os.path.exists(ca):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ca], check=True)
    pub = os.path.join(work, name + ".pub")
    with open(user, "rb") as f:
        with open(pub, "w") as out:
            out.write("ssh-ed25519 %s\n" % base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + public_of(f.read())).decode())
    args = ["ssh-keygen", "-q", "-s", ca, "-I", "board:agent:7", "-n", principal, "-V", validity, "-z", "7"]
    if option:
        args += ["-O", option]
    subprocess.run(args + [pub], check=True)
    blob = os.path.join(work, name + ".cert")
    with open(os.path.join(work, name + "-cert.pub")) as f, open(blob, "wb") as out:
        out.write(base64.b64decode(f.read().split()[1]))
    with open(ca + ".pub") as f:
        words = f.read().split()
    return blob, words[0] + " " + words[1]


def certificates(run, told, work, user):
    """Slice 7 (`docs/client.md` section 11): the login with a certificate, the host signing (`--signer`), bound to the
    server where it says it can be. OpenSSH's `sshd` trusts the authority by `TrustedUserCAKeys` and judges the
    certificate's principal, window and `source-address`; asyncssh's by a `cert-authority` line, without hostbound."""
    import pwd
    me = pwd.getpwuid(os.geteuid()).pw_name
    good, ca = certificate(work, user, "good", me)
    other, _ = certificate(work, user, "other", "someone-else")
    old, _ = certificate(work, user, "old", me, validity="20200101:20200102")
    elsewhere, _ = certificate(work, user, "elsewhere", me, option="source-address=10.9.9.9/32")
    cases = [(servers.Openssh, {"trusted_ca": ca}), (servers.Asyncssh, {"authorized_text": "cert-authority " + ca + "\n"})]
    for cls, options in cases:
        try:
            with cls(work, **options) as server:
                bound = cls.name == "openssh"
                code, out, err = run(server, "offer", ["echo", "hello"], extra=["--certificate", good, "--signer"])
                said = "signed, bound to the server" if bound else "signed (publickey)"
                check("%s: a certificate, the host signing%s" % (cls.name, ", bound to the server" if bound else ""),
                      code == 0 and out == b"hello\n" and said in err, told(code, out, err, server))
                if bound:
                    log = server.log()
                    check("openssh: its log names the bound method and the certificate's key ID and serial",
                          "publickey-hostbound-v00@openssh.com" in log and "ID board:agent:7 (serial 7)" in log, log[-1500:])
                code, out, err = run(server, "offer", ["echo", "hello"], extra=["--certificate", good])
                check("%s: a certificate, the client signing" % cls.name, code == 0 and out == b"hello\n", told(code, out, err, server))
                for blob, why in ((other, "for another principal"), (old, "whose window has passed"), (elsewhere, "for another source address")):
                    if blob == elsewhere and not bound:
                        continue
                    code, out, err = run(server, "offer", ["echo", "hello"], extra=["--certificate", blob, "--signer"])
                    check("%s: a certificate %s is refused" % (cls.name, why), code == 255 and "refused: ssh-auth-refused" in err,
                          told(code, out, err, server))
        except servers.Missing as e:
            if cls.name == "openssh" and os.environ.get("CLIENT_NEED_SSHD") == "1":
                check("openssh's sshd is installed (CLIENT_NEED_SSHD=1)", False, str(e))
            else:
                print("skip %s's certificates: %s is not installed" % (cls.name, e))


def ca_key(work, name):
    """A CA's key at `work/name` (made once by `ssh-keygen`); its private key's path and its `ssh-ed25519 <base64>`."""
    path = os.path.join(work, name)
    if not os.path.exists(path):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
    with open(path + ".pub") as f:
        words = f.read().split()
    return path, words[0] + " " + words[1]


def host_certificates(run, told, work, user, user_public):
    """Slice d (cancho-os docs/ssh-certificates.md 7.4): a server presents a host certificate made by `ssh-keygen -s -h`,
    and the client trusts it by a `@cert-authority` line of the known hosts file, with no line for the host's own key;
    `@revoked` refuses the host's key, the certified key or the CA; a certificate not accepted is judged by its key as a
    plain key. Against asyncssh's server (`server_host_certs`) and OpenSSH's `sshd` (`HostCertificate`)."""
    import pwd
    me = pwd.getpwuid(os.geteuid()).pw_name
    ca, ca_line = ca_key(work, "host_ca")
    other_ca, other_line = ca_key(work, "other_host_ca")
    good = {"ca": ca, "principals": "127.0.0.1"}
    cases = [
        ("a host certificate is accepted by its CA", good, "@cert-authority [127.0.0.1]:* {ca}\n", True, "host certificate accepted"),
        ("a host certificate is accepted under a pattern that names the port", good, "@cert-authority 10.*,[127.0.0.1]:{port} {ca}\n", True, "host certificate accepted"),
        ("a host certificate for another name is refused", {"ca": ca, "principals": "elsewhere.example"}, "@cert-authority * {ca}\n", False, "cert.principal"),
        ("a host certificate whose window has passed is refused", dict(good, validity="20200101:20200102"), "@cert-authority * {ca}\n", False, "cert.expired"),
        ("a host certificate whose window has not begun is refused", dict(good, validity="+1d:+2d"), "@cert-authority * {ca}\n", False, "cert.not-yet"),
        ("a host certificate by another CA is refused", {"ca": other_ca, "principals": "127.0.0.1"}, "@cert-authority * {ca}\n", False, "cert.other-ca"),
        ("a user certificate presented as a host's is refused", dict(good, user=True), "@cert-authority * {ca}\n", False, "cert.wrong-kind"),
        ("a CA a ! pattern takes away from the host is not asked", good, "@cert-authority *,![127.0.0.1]:{port} {ca}\n", False, "not in the known hosts file"),
        ("a revoked CA refuses its certificate outright", good, "@cert-authority * {ca}\n@revoked * {ca}\n{own}\n", False, "CA of the host certificate is revoked"),
        ("a revoked certified key refuses its certificate outright", good, "@cert-authority * {ca}\n@revoked * {key}\n{own}\n", False, "key is revoked"),
        ("a certificate refused is judged by its key, and a listed key goes on", {"ca": other_ca, "principals": "127.0.0.1"}, "@cert-authority * {ca}\n{own}\n", True, "judged by its key"),
    ]
    for cls in (servers.Asyncssh, servers.Openssh):
        try:
            for why, spec, text, ok, said in cases:
                with cls(work, user_public=user_public, host_cert=spec) as server:
                    known = os.path.join(work, "host_cert_known")
                    with open(known, "w") as f:
                        f.write(text.format(ca=ca_line, port=server.port, key=servers.key_line(server.host_public),
                                            own="[127.0.0.1]:%d %s" % (server.port, servers.key_line(server.host_public))))
                    if not server.logins:
                        continue
                    code, out, err = run(server, "offer", ["echo", "hello"], known=known)
                    if ok:
                        check("%s: %s" % (cls.name, why), code == 0 and out == b"hello\n" and said in err, told(code, out, err, server))
                    else:
                        check("%s: %s" % (cls.name, why), code == 255 and "refused: ssh-host-key-refused" in err and said in err
                              and "userauth" not in server.log().lower(), told(code, out, err, server))
            with cls(work, user_public=user_public, host_cert=good) as server:
                known = os.path.join(work, "host_cert_known")
                with open(known, "w") as f:
                    f.write("@cert-authority * %s\n" % ca_line)
                # The hybrid where the server has it (OpenSSH 9.6 on the gate's runner has not).
                for pq in ("off", "require") if offers_hybrid(server.port) else ("off",):
                    code, out, err = run(server, pq, ["echo", "hello"], known=known)
                    check("%s: a host certificate with --pq %s" % (cls.name, pq),
                          code == 0 and out == b"hello\n" and "host certificate accepted" in err, told(code, out, err, server))
                code, out, err = run(server, "offer", ["cat"], known=known, input=os.path.join(work, "lines"), extra=["--rekey", "65536"])
                check("%s: a host certificate across re-keys" % cls.name,
                      code == 0 and len(out) > 300000 and exchanges(err) > 1, told(code, out, err, server))
                code, out, err = run(server, "offer", ["echo", "hello"], known=known, extra=["--signer"])
                check("%s: the host signing, bound to a certificate host key where the server binds" % cls.name,
                      code == 0 and out == b"hello\n", told(code, out, err, server))
                if cls.name == "openssh":
                    log = server.log()
                    check("openssh: its log names the bound method under a certificate host key",
                          "publickey-hostbound-v00@openssh.com" in log, log[-1500:])
        except servers.Missing as e:
            if cls.name == "openssh" and os.environ.get("CLIENT_NEED_SSHD") == "1":
                check("openssh's sshd is installed (CLIENT_NEED_SSHD=1)", False, str(e))
            else:
                print("skip %s's host certificates: %s is not installed" % (cls.name, e))


def exchanges(err):
    """How many key exchanges the client said it made: 1 when it said nothing."""
    for line in err.splitlines():
        if line.startswith("ssh: key exchanges: "):
            return int(line.split(": ")[2])
    return 1


def public_of(seed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


if __name__ == "__main__":
    sys.exit(main())
