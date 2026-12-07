#!/usr/bin/env python3
"""Runs the package as built for `aarch64-none-elf`, both ways round. The server: logs in to it with OpenSSH's client,
and with asyncssh over the hybrid key exchange where asyncssh has it. The client (`docs/client.md`, slice 5): logs in
with it to the servers of `scripts/servers.py` that are here, asyncssh's over the hybrid. The AArch64 code of
`std.mlkem` is run by nothing else here, its encapsulation by the server and its decapsulation by the client.

    CANCHO=/path/to/cancho python3 scripts/bare_run.py

`tests/probes/bare.cho` is a host shaped like a kernel's (no heap, the connection in a region, four foreign functions
for the drivers). It is built with `--target aarch64-none-elf --emit obj`, linked with `tests/probes/board.c`, which
makes the four functions out of a socket, and run under `qemu-aarch64`. `tests/probes/bare_client.cho` is the client
in the same kind of host, with six (`tests/probes/board_client.c`). What runs is the code a kernel links: the bare
runtime, the regions out of the link's heap, strict alignment, and AArch64.

As `scripts/client_interop.py`, a server that is not installed, or that cannot log the test's user in, is skipped and
said, unless CLIENT_NEED_SSHD=1 (OpenSSH's) or CLIENT_NEED_LOGINS=1 make it a failure.

Needs `aarch64-linux-gnu-gcc` and `qemu-aarch64`; where either is missing it says so and exits 0, having checked
nothing (`scripts/gate.sh` reports that as a skip).
"""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_fixture import cancho, free_port  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
failed = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else "\n     " + detail.replace("\n", "\n     ")))
    if not ok:
        failed.append(name)


def package():
    return sorted(os.path.join(ROOT, "src", f) for f in os.listdir(os.path.join(ROOT, "src")) if f.endswith(".cho"))


def bare_sources():
    return [os.path.join(ROOT, "tests", "probes", "bare.cho"), os.path.join(ROOT, "examples", "sshd", "shell.cho")] + package()


def link(gcc, sources, board, work, name):
    """The probe built for aarch64-none-elf, linked with its board into a static AArch64 Linux program."""
    obj = os.path.join(work, name + ".o")
    exe = os.path.join(work, name)
    subprocess.run([cancho(), "build", *sources, "--std", "--target", "aarch64-none-elf", "--emit", "obj", "-o", obj], check=True)
    # The bare runtime has a heap of its own since cancho's freestanding.md section 8 (`malloc`, `free` and `calloc`
    # over the link's heap). The object keeps them to itself here, as a kernel has no other; the C library that the
    # board stands on has its own.
    subprocess.run([gcc.replace("-gcc", "-objcopy"), "-L", "malloc", "-L", "free", "-L", "calloc", obj], check=True)
    subprocess.run([gcc, "-static", "-O1", "-o", exe, os.path.join(ROOT, "tests", "probes", board), obj], check=True)
    return exe


def client_runs(qemu, exe, work):
    """The bare client against each server that is here: a command, its errors and its status; 108,894 bytes back
    whole across re-keys (it re-keys every 16 KiB); a host key it was not given, refused."""
    import servers
    from client_interop import HYBRID, offers_hybrid
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = os.urandom(32)
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    seq = "".join("%d\n" % k for k in range(1, 20001)).encode()

    def run(server, command, host_key):
        keys = os.path.join(work, "client_keys")
        name = server.user.encode()
        with open(keys, "wb") as f:
            f.write(seed + public + host_key + name + b"\0" * (32 - len(name)))
        env = dict(os.environ, BOARD_PORT=str(server.port), BOARD_KEYS=keys, BOARD_COMMAND=command)
        r = subprocess.run([qemu, exe], env=env, capture_output=True, timeout=120)
        return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")

    def told(got, server):
        return "exit %r\nstdout %r\nstderr %s\nserver %s" % (got[0], got[1][:200], got[2][-600:], server.log()[-600:])

    for cls in servers.every():
        work_dir = tempfile.mkdtemp(dir=work)
        try:
            with cls(work_dir, user_public=public) as server:
                if not server.logins:
                    if os.environ.get("CLIENT_NEED_LOGINS") == "1":
                        check("%s logs the bare client's user in (CLIENT_NEED_LOGINS=1)" % server.name, False, "it cannot here: not root")
                    else:
                        print("skip the bare client with %s: it can log the test's user in only as root" % server.name)
                    continue
                group = HYBRID if offers_hybrid(server.port) else "curve25519-sha256"
                got = run(server, "echo hello; echo err >&2; exit 7", server.host_public)
                # The command's errors are the last the server sent: OpenSSH as root with `LogLevel DEBUG1` puts its own
                # debug lines on the session's errors before the command's (as `client_interop.py` found).
                errors = "".join(l + "\n" for l in got[2].splitlines() if not l.startswith("bare: "))
                check("%s: the bare client, on AArch64, runs a command (%s), its errors apart, its exit status" % (server.name, group),
                      got[0] == 7 and got[1] == b"hello\n" and errors.endswith("err\n") and ("bare: exchanged %s\n" % group) in got[2],
                      told(got, server))
                got = run(server, "seq 1 20000", server.host_public)
                counted = [int(l.split()[-1]) for l in got[2].splitlines() if l.startswith("bare: key exchanges: ")]
                check("%s: 108,894 bytes back whole, across re-keys the bare client starts" % server.name,
                      got[0] == 0 and got[1] == seq and counted and counted[0] >= 2, told(got, server))
                got = run(server, "echo never", os.urandom(32))
                check("%s: a host key the bare client was not given is refused" % server.name,
                      got[0] == 255 and got[1] == b"" and "bare: refused: ssh-host-key-refused" in got[2], told(got, server))
        except servers.Missing as e:
            if cls is servers.Openssh and os.environ.get("CLIENT_NEED_SSHD") == "1":
                check("OpenSSH's sshd is installed (CLIENT_NEED_SSHD=1)", False, str(e))
            else:
                print("skip the bare client with %s: %s is not installed" % (cls.name, e))


def main():
    gcc = shutil.which("aarch64-linux-gnu-gcc")
    qemu = shutil.which("qemu-aarch64")
    if not gcc or not qemu:
        print("skip bare_run: needs aarch64-linux-gnu-gcc and qemu-aarch64")
        return 0
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    work = tempfile.mkdtemp(prefix="cancho-ssh-bare-")
    try:
        exe = link(gcc, bare_sources(), "board.c", work, "bare")

        identity = os.path.join(work, "id")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", identity], check=True)
        with open(identity + ".pub") as f:
            allowed = base64.b64decode(f.read().split()[1])[19:]
        seed = os.urandom(32)
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys = os.path.join(work, "keys")
        with open(keys, "wb") as f:
            f.write(seed + public + allowed)
        blob = b"\0\0\0\x0bssh-ed25519\0\0\0 " + public

        def openssh(port, known, args, stdin):
            r = subprocess.run(["ssh", "-F", "none", "-p", str(port), "-i", identity, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + known,
                                "-o", "GlobalKnownHostsFile=/dev/null", *args], input=stdin, capture_output=True, timeout=120)
            return r.returncode, r.stdout, r.stderr[-400:]

        def session(name, args, stdin, want_status, want_out, client=openssh):
            port = free_port()
            known = os.path.join(work, "known_hosts")
            with open(known, "w") as f:
                f.write("[127.0.0.1]:%d ssh-ed25519 %s\n" % (port, base64.b64encode(blob).decode()))
            log = open(os.path.join(work, "board.log"), "wb")
            board = subprocess.Popen([qemu, exe], env=dict(os.environ, BOARD_PORT=str(port), BOARD_KEYS=keys), stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.time() + 20
                while b"listening" not in open(os.path.join(work, "board.log"), "rb").read():
                    if board.poll() is not None or time.time() > deadline:
                        check(name, False, "the board did not start")
                        return
                    time.sleep(0.02)
                try:
                    got = client(port, known, args, stdin)
                except Exception as e:  # a client that could not log in is a check that failed, not a script that did
                    got = (None, b"", repr(e).encode())
                try:
                    status = board.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    status = "still running"
                check(name, got[0] == want_status and got[1] == want_out and status == 0, repr((got, status)))
            finally:
                if board.poll() is None:
                    board.kill()
                board.wait()
                log.close()

        session("the bare object, on AArch64, runs a command for OpenSSH", ["root@127.0.0.1", "echo", "from the bare target"], b"", 0, b"from the bare target\n")
        session("it runs a shell and passes its exit status", ["-T", "root@127.0.0.1"], b"whoami\nexit 9\n", 9, b"root\n")
        session("it does the same over AES-256-GCM", ["-o", "Ciphers=aes256-gcm@openssh.com", "root@127.0.0.1", "echo", "gcm"], b"", 0, b"gcm\n")
        lines = b"".join(b"echo line %05d\n" % i for i in range(3000))
        session("it survives re-keying", ["-T", "-o", "RekeyLimit=16K", "root@127.0.0.1"], lines, 0, b"".join(b"line %05d\n" % i for i in range(3000)))

        # ML-KEM on AArch64: the only place the code LLVM makes of `std.mlkem` for this target is run. The other end
        # is asyncssh, whose ML-KEM is OpenSSL's.
        hybrid = "mlkem768x25519-sha256"
        try:
            import asyncio
            import asyncssh
            if hybrid.encode() not in asyncssh.kex.get_kex_algs():
                asyncssh = None
        except ImportError:
            asyncssh = None
        if asyncssh is None:
            if os.environ.get("INTEROP_NEED_HYBRID"):
                check("asyncssh with %s is installed" % hybrid, False)
            else:
                print("skip the hybrid on the bare object: needs asyncssh with %s" % hybrid)
        else:
            def with_asyncssh(port, known, args, stdin):
                async def run():
                    async with asyncssh.connect("127.0.0.1", port=port, username="root", client_keys=[identity], known_hosts=known,
                                                kex_algs=[hybrid], agent_path=None, config=None) as conn:
                        r = await conn.run(" ".join(args), check=False)
                        return r.exit_status, r.stdout.encode(), b""
                return asyncio.run(asyncio.wait_for(run(), 60))

            session("it agrees %s with asyncssh and runs a command" % hybrid, ["echo", "after", "the", "hybrid"], b"", 0, b"after the hybrid\n", with_asyncssh)

        client = link(gcc, [os.path.join(ROOT, "tests", "probes", "bare_client.cho")] + package(), "board_client.c", work, "bare_client")
        client_runs(qemu, client, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%d failed" % len(failed) if failed else "all passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
