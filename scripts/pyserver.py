#!/usr/bin/env python3
"""A server of asyncssh's or paramiko's, for the client's tests (`scripts/servers.py`).

    pyserver.py asyncssh|paramiko <port> <host-key-file> --kex NAMES --ciphers NAMES

Listens on 127.0.0.1:<port>, with the Ed25519 host key in <host-key-file> (OpenSSH's format), and takes connections
until it is killed. `--kex` and `--ciphers`, comma-separated, narrow what it offers; empty leaves the library's own.
It lets nobody log in: the key exchange and the service request are what slice 2 of the client asks of it.
"""
import sys


def run_asyncssh(port, key, kex, ciphers):
    import asyncio
    import asyncssh

    async def main():
        options = {}
        if kex:
            options["kex_algs"] = kex
        if ciphers:
            options["encryption_algs"] = ciphers
        await asyncssh.listen("127.0.0.1", port, server_host_keys=[key], **options)
        await asyncio.Event().wait()

    asyncio.run(main())


def run_paramiko(port, key, kex, ciphers):
    import socket
    import threading
    import paramiko

    host_key = paramiko.Ed25519Key.from_private_key_file(key)

    class Nobody(paramiko.ServerInterface):
        def get_allowed_auths(self, username):
            return "publickey"

        def check_auth_publickey(self, username, key):
            return paramiko.AUTH_FAILED

    def serve(conn):
        t = paramiko.Transport(conn)
        options = t.get_security_options()
        if kex:
            options.kex = kex
        if ciphers:
            options.ciphers = ciphers
        t.add_server_key(host_key)
        try:
            t.start_server(server=Nobody())
            t.join(30)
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
    kex = args[args.index("--kex") + 1].split(",") if "--kex" in args and args[args.index("--kex") + 1] else None
    ciphers = args[args.index("--ciphers") + 1].split(",") if "--ciphers" in args and args[args.index("--ciphers") + 1] else None
    if which == "asyncssh":
        run_asyncssh(port, key, kex, ciphers)
    else:
        run_paramiko(port, key, kex, ciphers)


if __name__ == "__main__":
    main()
