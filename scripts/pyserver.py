#!/usr/bin/env python3
"""A server of asyncssh's or paramiko's, for the client's tests (`scripts/servers.py`).

    pyserver.py asyncssh|paramiko <port> <host-key-file> --kex NAMES --ciphers NAMES --authorized FILE [--banner FILE]
        [--rekey BYTES] [--host-cert FILE]

Listens on 127.0.0.1:<port>, with the Ed25519 host key in <host-key-file> (OpenSSH's format), and takes connections
until it is killed. `--kex` and `--ciphers`, comma-separated, narrow what it offers; empty leaves the library's own.
The keys in the `--authorized` file (OpenSSH's `authorized_keys`) may log in as anyone, by public key only, and run a
command, by `sh -c`, or a shell (`sh`), with its input, output, errors and exit status (or signal) passed through.
A session that asked for a terminal (`pty-req`) runs under a pseudo-terminal of that name and size, with its output
and errors on the one stream, as a terminal has them. `--banner` is sent before the login. `--rekey` makes the server start a re-key after that many bytes. `--host-cert` (asyncssh only) presents an OpenSSH host certificate (`-cert.pub`) beside the key.
"""
import base64
import fcntl
import os
import pty
import struct
import subprocess
import sys
import termios
import threading


def in_terminal(command, term, columns, rows, read, write):
    """Runs `command` (`sh` when None) under a pseudo-terminal of `columns` by `rows` named `term`: what `read()` gives
    (b"" at the end) is typed, until the end, then Ctrl-D; what it writes goes to `write`. Answers its exit code, or
    minus the signal that ended it."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
    env = dict(os.environ, TERM=term)
    child = subprocess.Popen(command or "sh", shell=True, stdin=slave, stdout=slave, stderr=slave, env=env,
                             start_new_session=True)
    os.close(slave)

    def feed():
        while True:
            data = read()
            if not data:
                break
            os.write(master, data)
        os.write(master, b"\x04")

    threading.Thread(target=feed, daemon=True).start()
    while True:
        try:
            data = os.read(master, 32768)
        except OSError:
            break
        if not data:
            break
        write(data)
    code = child.wait()
    os.close(master)
    return code


def authorized_keys(path):
    """The 32-byte Ed25519 keys of an `authorized_keys` file, a certificate authority's (`cert-authority`) among them."""
    keys = []
    with open(path) as f:
        for line in f:
            parts = line.split()
            if parts[:1] == ["cert-authority"]:
                parts = parts[1:]
            if len(parts) >= 2 and parts[0] == "ssh-ed25519":
                keys.append(base64.b64decode(parts[1])[19:51])
    return keys


def run_asyncssh(port, key, kex, ciphers, authorized, banner, rekey, host_cert=None):
    import asyncio
    import signal
    import asyncssh
    import logging
    import os
    if os.environ.get("PYSERVER_DEBUG"):
        logging.basicConfig(level=logging.DEBUG)
        asyncssh.set_debug_level(2)

    class Server(asyncssh.SSHServer):
        def connection_made(self, conn):
            self.conn = conn

        def begin_auth(self, username):
            if banner:
                self.conn.send_auth_banner(banner)
            return True

    async def handle(process):
        command = process.command
        term = process.get_terminal_type()
        if term:
            loop = asyncio.get_running_loop()
            columns, rows = process.get_terminal_size()[:2]

            def read():
                return asyncio.run_coroutine_threadsafe(process.stdin.read(32768), loop).result()

            def write(data):
                asyncio.run_coroutine_threadsafe(process.stdout.drain(), loop).result()
                loop.call_soon_threadsafe(process.stdout.write, data)
            code = await loop.run_in_executor(None, in_terminal, command, term, columns, rows, read, write)
            await process.stdout.drain()
        else:
            code = await plain(process, command or "sh")
        if code < 0:
            process.exit_with_signal(signal.Signals(-code).name[3:])
        else:
            process.exit(code)

    async def plain(process, command):
        child = await asyncio.create_subprocess_shell(command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                      stderr=asyncio.subprocess.PIPE)

        async def feed():
            while True:
                data = await process.stdin.read(32768)
                if not data:
                    break
                child.stdin.write(data)
                await child.stdin.drain()
            child.stdin.close()

        async def drain(source, sink):
            while True:
                data = await source.read(32768)
                if not data:
                    break
                sink.write(data)
                await sink.drain()

        feeding = asyncio.ensure_future(feed())
        await asyncio.gather(drain(child.stdout, process.stdout), drain(child.stderr, process.stderr))
        code = await child.wait()
        feeding.cancel()
        return code

    async def main():
        # asyncssh refuses an `authorized_keys` file with no line in it: no file then, and nobody logs in.
        options = {"authorized_client_keys": authorized} if authorized_keys(authorized) else {}
        if kex:
            options["kex_algs"] = kex
        if ciphers:
            options["encryption_algs"] = ciphers
        if rekey:
            options["rekey_bytes"] = rekey
        if host_cert:
            options["server_host_certs"] = [host_cert]
        # No line editor: what a terminal session types goes to the pseudo-terminal as it came.
        await asyncssh.listen("127.0.0.1", port, server_host_keys=[key], server_factory=Server, process_factory=handle,
                              encoding=None, line_editor=False, **options)
        await asyncio.Event().wait()

    asyncio.run(main())


def run_paramiko(port, key, kex, ciphers, authorized, banner, rekey):
    import socket
    import paramiko
    import logging
    import os
    if os.environ.get("PYSERVER_DEBUG"):
        logging.basicConfig(level=logging.DEBUG)

    host_key = paramiko.Ed25519Key.from_private_key_file(key)
    if rekey:
        # paramiko has no option for it: its limit is the packetizer's, for every connection.
        paramiko.packet.Packetizer.REKEY_BYTES = rekey
    allowed = authorized_keys(authorized)

    class Server(paramiko.ServerInterface):
        def __init__(self):
            self.terminals = {}

        def get_allowed_auths(self, username):
            return "publickey"

        def get_banner(self):
            if banner:
                return (banner, "en")
            return (None, None)

        def check_auth_publickey(self, username, key):
            if key.get_name() == "ssh-ed25519" and key.asbytes()[19:51] in allowed:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def check_channel_request(self, kind, chanid):
            if kind == "session":
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
            self.terminals[channel.get_id()] = (term.decode() if isinstance(term, bytes) else term, width, height)
            return True

        def check_channel_exec_request(self, channel, command):
            terminal = self.terminals.get(channel.get_id())
            threading.Thread(target=run_command, args=(channel, command, terminal), daemon=True).start()
            return True

        def check_channel_shell_request(self, channel):
            terminal = self.terminals.get(channel.get_id())
            threading.Thread(target=run_command, args=(channel, None, terminal), daemon=True).start()
            return True

    def run_command(channel, command, terminal):
        if terminal:
            code = in_terminal(command, terminal[0], terminal[1], terminal[2], lambda: channel.recv(32768), channel.sendall)
            channel.send_exit_status(code if code >= 0 else 255)
            channel.shutdown_write()
            channel.close()
            return
        # The command's input goes through a buffer of 128 KiB, written only when full or at the end (Python 3.14's
        # default, named so every Python does it): a client that waits to read before it has written all it may
        # waits for ever (`docs/client.md` section 11).
        child = subprocess.Popen(command or "sh", shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 bufsize=131072)

        def feed():
            while True:
                data = channel.recv(32768)
                if not data:
                    break
                child.stdin.write(data)
            child.stdin.close()

        def drain(source, send):
            while True:
                data = source.read1(32768)
                if not data:
                    break
                send(data)

        threads = [threading.Thread(target=feed, daemon=True),
                   threading.Thread(target=drain, args=(child.stderr, channel.sendall_stderr), daemon=True)]
        for t in threads:
            t.start()
        drain(child.stdout, channel.sendall)
        threads[1].join()
        code = child.wait()
        channel.send_exit_status(code if code >= 0 else 255)
        channel.shutdown_write()
        channel.close()

    def serve(conn):
        t = paramiko.Transport(conn)
        options = t.get_security_options()
        if kex:
            options.kex = kex
        if ciphers:
            options.ciphers = ciphers
        t.add_server_key(host_key)
        try:
            t.start_server(server=Server())
            # A channel paramiko gives back and nobody holds is closed when it is collected: keep them.
            channels = []
            while t.is_active():
                channels.append(t.accept(1))
        except Exception:
            pass
        t.close()

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def main():
    which, port, key = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    args = sys.argv[4:]

    def option(name):
        if name in args and args[args.index(name) + 1]:
            return args[args.index(name) + 1]
        return None
    kex = option("--kex").split(",") if option("--kex") else None
    ciphers = option("--ciphers").split(",") if option("--ciphers") else None
    authorized = option("--authorized")
    banner = None
    if option("--banner"):
        with open(option("--banner"), "rb") as f:
            banner = f.read().decode("utf-8", "replace")
    rekey = int(option("--rekey")) if option("--rekey") else None
    if which == "asyncssh":
        run_asyncssh(port, key, kex, ciphers, authorized, banner, rekey, option("--host-cert"))
    else:
        run_paramiko(port, key, kex, ciphers, authorized, banner, rekey)


if __name__ == "__main__":
    main()
