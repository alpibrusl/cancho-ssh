#!/usr/bin/env python3
"""How fast the server is: logins a second under each key exchange, and bytes a second under each cipher, on this
machine (`examples/sshd`) and on AArch64 under qemu (the bare object, `tests/probes/bare.cho` with `board.c`, the code
a kernel links). Not a stage of the gate: a measurement, whose numbers go in `docs/design.md` section 9 with the
machine they were taken on.

    CANCHO=/path/to/cancho python3 scripts/bench.py [--logins N] [--qemu-logins N] [--mb M] [--qemu-mb M] [--skip-qemu]

The client is asyncssh (its ML-KEM and its ciphers are OpenSSL's), one connection at a time, as the server serves
them. For each login it opens a connection, agrees the exchange, logs in with an Ed25519 key, runs `echo` and closes.
For the bytes it opens one shell without a terminal on one connection and sends lines of `echo` and 200 characters,
which the shell sends back: the same number of bytes each way, each decrypted and encrypted once by the server.

What is said for each:
- wall: what the client saw, from the first connection to the last answer. That includes asyncssh's own work, in
  Python, which is the larger part on this machine: it is what one client gets, not what the server could do.
- cpu: the server's own time, user and system, from /proc (on this machine) or from the process's resources once it
  has ended (under qemu, where it includes starting the emulator; the time a login is also given from the client's
  side there, which does not).
Under qemu the AArch64 code is emulated instruction by instruction on this machine: the numbers say how the bare
object compares with itself under the two exchanges and ciphers, not how fast a board is.
"""
import argparse
import asyncio
import base64
import os
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sshd_fixture import Server, cancho, free_port  # noqa: E402

import asyncssh  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCHANGES = ["curve25519-sha256", "mlkem768x25519-sha256"]
CIPHERS = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]
LINE = b"echo " + b"x" * 200 + b"\n"


def cpu_of(pid):
    """User and system seconds of a running process, from /proc."""
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


async def login(port, identity, known, kex, cipher=None):
    opts = dict(port=port, username="bench", client_keys=[identity], known_hosts=known, kex_algs=[kex],
                agent_path=None, config=None)
    if cipher:
        opts["encryption_algs"] = [cipher]
    async with asyncssh.connect("127.0.0.1", **opts) as conn:
        r = await conn.run("echo a login", check=False)
        if r.stdout != "a login\n":
            raise RuntimeError("the login answered %r" % (r.stdout,))


async def stream(port, identity, known, cipher, megabytes):
    """One shell without a terminal: `lines` lines of `echo`, each sent back. Returns the bytes each way."""
    lines = max(1, int(megabytes * 1e6 / len(LINE)))
    want = lines * (len(LINE) - len(b"echo "))
    async with asyncssh.connect("127.0.0.1", port=port, username="bench", client_keys=[identity], known_hosts=known,
                                kex_algs=["curve25519-sha256"], encryption_algs=[cipher], agent_path=None,
                                config=None) as conn:
        proc = await conn.create_process(term_type=None, encoding=None)
        got = 0

        async def reader():
            nonlocal got
            while got < want:
                data = await proc.stdout.read(65536)
                if not data:
                    break
                got += data.count(b"x") + data.count(b"\n")

        task = asyncio.ensure_future(reader())
        chunk = LINE * 256
        sent = 0
        while sent < lines:
            n = min(256, lines - sent)
            proc.stdin.write(chunk if n == 256 else LINE * n)
            await proc.stdin.drain()
            sent += n
        await task
        proc.stdin.write(b"exit\n")
        proc.stdin.write_eof()
        await proc.wait_closed()
        if got < want:
            raise RuntimeError("%d bytes came back of %d" % (got, want))
        return lines * len(LINE), want


def linux(args, out):
    print("## examples/sshd on this machine")
    with Server(ROOT) as server:
        for kex in EXCHANGES:
            asyncio.run(login(server.port, server.identity, server.known_hosts, kex))  # one first, not counted
            c0, t0 = cpu_of(server.process.pid), time.perf_counter()
            for _ in range(args.logins):
                asyncio.run(login(server.port, server.identity, server.known_hosts, kex))
            wall, cpu = time.perf_counter() - t0, cpu_of(server.process.pid) - c0
            say(out, "linux", "logins", kex, "%d logins: %.0f a second (wall), server cpu %.2f ms a login"
                % (args.logins, args.logins / wall, 1000 * cpu / args.logins))
        for cipher in CIPHERS:
            c0, t0 = cpu_of(server.process.pid), time.perf_counter()
            sent, back = asyncio.run(stream(server.port, server.identity, server.known_hosts, cipher, args.mb))
            wall, cpu = time.perf_counter() - t0, cpu_of(server.process.pid) - c0
            say(out, "linux", "bytes", cipher, "%.1f MB in and %.1f MB out: %.1f MB/s each way (wall), server cpu %.0f ms,"
                " %.0f MB/s of server cpu (in and out together)" % (sent / 1e6, back / 1e6, sent / 1e6 / wall, 1000 * cpu,
                                                                   (sent + back) / 1e6 / cpu if cpu else 0))


def qemu(args, out):
    gcc, emulator = shutil.which("aarch64-linux-gnu-gcc"), shutil.which("qemu-aarch64")
    if not gcc or not emulator:
        print("skip qemu: needs aarch64-linux-gnu-gcc and qemu-aarch64")
        return
    from bare_run import bare_sources, link
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    print("## the bare object (aarch64-none-elf) under qemu-aarch64")
    work = tempfile.mkdtemp(prefix="cancho-ssh-bench-")
    try:
        exe = link(gcc, bare_sources(), "board.c", work, "bare")
        identity = os.path.join(work, "id")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "bench", "-f", identity], check=True)
        with open(identity + ".pub") as f:
            allowed = base64.b64decode(f.read().split()[1])[19:]
        seed = os.urandom(32)
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys = os.path.join(work, "keys")
        with open(keys, "wb") as f:
            f.write(seed + public + allowed)
        blob = b"\0\0\0\x0bssh-ed25519\0\0\0 " + public

        def board(job):
            """One board, one connection: `job(port, known)` against it. Returns its result, the client's seconds,
            and the board's cpu seconds."""
            port = free_port()
            known = os.path.join(work, "known_hosts")
            with open(known, "w") as f:
                f.write("[127.0.0.1]:%d ssh-ed25519 %s\n" % (port, base64.b64encode(blob).decode()))
            log_path = os.path.join(work, "board.log")
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            with open(log_path, "wb") as log:
                p = subprocess.Popen([emulator, exe], env=dict(os.environ, BOARD_PORT=str(port), BOARD_KEYS=keys),
                                     stdout=log, stderr=subprocess.STDOUT)
                try:
                    deadline = time.time() + 20
                    while b"listening" not in open(log_path, "rb").read():
                        if p.poll() is not None or time.time() > deadline:
                            raise RuntimeError("the board did not start")
                        time.sleep(0.01)
                    t0 = time.perf_counter()
                    got = job(port, known)
                    wall = time.perf_counter() - t0
                    p.wait(timeout=60)
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.wait()
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            return got, wall, (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)

        for kex in EXCHANGES:
            walls, cpus = [], []
            for _ in range(args.qemu_logins):
                _, wall, cpu = board(lambda port, known: asyncio.run(login(port, identity, known, kex)))
                walls.append(wall)
                cpus.append(cpu)
            say(out, "qemu", "logins", kex, "%d logins, one board each: median %.0f ms a login from the client (%.1f a"
                " second), board cpu median %.0f ms (the emulator's start included)"
                % (args.qemu_logins, 1000 * statistics.median(walls), 1 / statistics.median(walls), 1000 * statistics.median(cpus)))
        for cipher in CIPHERS:
            (sent, back), wall, cpu = board(lambda port, known: asyncio.run(stream(port, identity, known, cipher, args.qemu_mb)))
            say(out, "qemu", "bytes", cipher, "%.1f MB in and %.1f MB out: %.2f MB/s each way (wall), board cpu %.0f ms"
                % (sent / 1e6, back / 1e6, sent / 1e6 / wall, 1000 * cpu))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def say(out, where, what, name, text):
    line = "%-5s %-6s %-30s %s" % (where, what, name, text)
    print(line, flush=True)
    out.append(line)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--logins", type=int, default=200)
    p.add_argument("--qemu-logins", type=int, default=10)
    p.add_argument("--mb", type=float, default=20)
    p.add_argument("--qemu-mb", type=float, default=2)
    p.add_argument("--skip-qemu", action="store_true")
    args = p.parse_args()
    out = []
    print("# %s, %s, %d cpus; compiler %s; asyncssh %s" % (platform.machine(), platform.processor() or "-",
                                                         os.cpu_count(), cancho(), asyncssh.__version__))
    linux(args, out)
    if not args.skip_qemu:
        qemu(args, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
