#!/usr/bin/env python3
"""The client against servers that lie (`docs/client.md` section 8): `examples/ssh` against `scripts/minisshd.py`.

    CANCHO=/path/to/cancho python3 scripts/client_hostile.py [--first-failure]

Each case starts a lying server for one connection and runs the client at it, with the command `echo hello`; the
client must end with the refusal named, by its tag, and never trap (an exit status of 255 and a tag on standard error,
or the command's; a trap is a signal). The honest cases are the control: the same server telling no lie is served,
the client's signature is checked by it, and the session ends with the command's status, 3, the server's CLOSE
answered and a DISCONNECT by application. Exit status 0 if every case passed.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from minisshd import CURVE, GCM, HYBRID, Liar  # noqa: E402
from record import build  # noqa: E402
from servers import key_line  # noqa: E402

failed = []

# name, the server's options, the client's setting, and the tag it must end with (None: the exchange is done). Under
# ChaCha20-Poly1305 a packet read with the wrong sequence number has its length decrypted with the wrong key: a number
# that is almost never below the buffer's size, so it is refused as too large before its tag is read (`ssh_slot.
# next_packet`, as the server does). Those cases name both tags, as `TOO_LARGE_OR_MAC`.
# The input of a re-key's case, past the 16 KiB `--rekey` the case gives, and a shell's.
LINES = b"".join(b"line %06d of the re-key check, padded to be long enough to count\n" % k for k in range(6000))
REKEY = ["--rekey", "16384", "--input", "LINES"]
CERT = ["--certificate", "CERT"]

TOO_LARGE_OR_MAC = ("ssh-packet-too-large", "ssh-bad-mac")
# A server that offers a host certificate (made for its key by `ssh-keygen -s -h`) before its plain key.
HOSTCERT = {"host_keys": "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519", "host_cert": True}
CASES = [
    ("an honest server, the hybrid", {}, "offer", None),
    ("an honest server, curve25519-sha256", {"kex": CURVE}, "offer", None),
    ("an honest server, AES-256-GCM", {"ciphers": GCM}, "offer", None),
    ("an honest server without strict key exchange", {"strict": False}, "offer", None),
    ("an honest server with 16 lines before its identification", {"lines": 16}, "offer", None),
    ("17 lines before the identification", {"lines": 17}, "offer", "ssh-bad-identification"),
    ("a signature with a byte changed", {"lies": {"sig_byte"}}, "offer", "ssh-bad-host-signature"),
    ("a signature with a byte changed, curve25519-sha256", {"lies": {"sig_byte"}, "kex": CURVE}, "offer", "ssh-bad-host-signature"),
    ("a signature over another exchange's hash", {"lies": {"sig_other_hash"}}, "offer", "ssh-bad-host-signature"),
    ("a signature by another key", {"lies": {"sig_other_key"}}, "offer", "ssh-bad-host-signature"),
    ("a key the known hosts file does not list", {"lies": {"stranger"}}, "offer", "ssh-host-key-refused"),
    ("a host key of another algorithm", {"lies": {"host_key_rsa"}}, "offer", "ssh-decode"),
    ("a host key blob one byte long", {"lies": {"host_key_short"}}, "offer", "ssh-decode"),
    ("the hybrid's share one byte short", {"lies": {"share_short"}}, "offer", "ssh-bad-key-share"),
    ("the hybrid's share one byte long", {"lies": {"share_long"}}, "offer", "ssh-bad-key-share"),
    ("curve25519's share one byte short", {"lies": {"share_short"}, "kex": CURVE}, "offer", "ssh-bad-key-share"),
    ("curve25519's share one byte long", {"lies": {"share_long"}, "kex": CURVE}, "offer", "ssh-bad-key-share"),
    ("curve25519's share where the hybrid was agreed", {"lies": {"share_other_kind"}}, "offer", "ssh-bad-key-share"),
    ("the hybrid's share where curve25519 was agreed", {"lies": {"share_other_kind"}, "kex": CURVE}, "offer", "ssh-bad-key-share"),
    ("an X25519 half of low order, the hybrid", {"lies": {"low_order"}}, "offer", "ssh-bad-key-share"),
    ("an X25519 half of low order, curve25519-sha256", {"lies": {"low_order"}, "kex": CURVE}, "offer", "ssh-bad-key-share"),
    ("ML-KEM's ciphertext with one bit changed, found at the signature", {"lies": {"ct_bit"}}, "offer", "ssh-bad-host-signature"),
    ("no key exchange in common", {"kex": "diffie-hellman-group14-sha256"}, "offer", "ssh-no-common-algorithm"),
    ("no hybrid, and the client requires it", {"kex": CURVE}, "require", "ssh-no-common-algorithm"),
    ("a host key list without ssh-ed25519", {"host_keys": "rsa-sha2-256"}, "offer", "ssh-no-common-algorithm"),
    ("no cipher in common", {"ciphers": "aes128-ctr"}, "offer", "ssh-no-common-algorithm"),
    ("strict key exchange: IGNORE before KEXINIT", {"lies": {"ignore_first"}}, "offer", "ssh-strict-kex"),
    ("strict key exchange: IGNORE during the exchange", {"lies": {"ignore_in_kex"}}, "offer", "ssh-strict-kex"),
    ("strict key exchange: the sequence number not reset", {"lies": {"no_seq_reset"}}, "offer", TOO_LARGE_OR_MAC),
    ("NEWKEYS before the reply", {"lies": {"newkeys_early"}, "strict": False}, "offer", "ssh-unexpected-message"),
    ("a packet with a bit changed under the new keys", {"lies": {"bit_after_keys"}}, "offer", "ssh-bad-mac"),
    ("a packet with a bit changed under AES-256-GCM", {"lies": {"bit_after_keys"}, "ciphers": GCM}, "offer", "ssh-bad-mac"),
    ("a packet replayed", {"lies": {"replay"}}, "offer", TOO_LARGE_OR_MAC),
    ("a packet replayed under AES-256-GCM", {"lies": {"replay"}, "ciphers": GCM}, "offer", "ssh-bad-mac"),
    ("strict key exchange: the sequence number not reset, AES-256-GCM", {"lies": {"no_seq_reset"}, "ciphers": GCM}, "offer", None),
    # Slice 3: the login and the session.
    ("the login refused", {"lies": {"auth_failure"}}, "offer", "ssh-auth-refused"),
    ("the login refused, partly", {"lies": {"auth_partial"}}, "offer", "ssh-auth-refused"),
    ("USERAUTH_SUCCESS before the service is accepted", {"lies": {"success_early"}}, "offer", "ssh-unexpected-message"),
    ("PK_OK, to a query never made", {"lies": {"pk_ok"}}, "offer", "ssh-unexpected-message"),
    ("a banner after the login", {"lies": {"banner_after_success"}}, "offer", "ssh-unexpected-message"),
    ("a banner of 3,000 bytes, shown", {"banner": b"x" * 2999 + b"\n"}, "offer", None),
    ("a banner with control bytes, shown as ?", {"banner": b"\x1b[31mred\x07\n"}, "offer", None),
    ("CHANNEL_DATA before the channel is open", {"lies": {"data_before_open"}}, "offer", "ssh-channel-violation"),
    ("the channel refused", {"lies": {"open_failure"}}, "offer", "ssh-channel-refused"),
    ("the channel confirmed for another channel", {"lies": {"confirm_other_channel"}}, "offer", "ssh-channel-violation"),
    ("the channel confirmed twice", {"lies": {"confirm_twice"}}, "offer", "ssh-unexpected-message"),
    ("exec refused", {"lies": {"exec_failure"}}, "offer", "ssh-channel-refused"),
    ("output for a channel that is not open", {"lies": {"other_channel"}}, "offer", "ssh-channel-violation"),
    ("exit-status twice", {"lies": {"exit_twice"}}, "offer", "ssh-channel-violation"),
    ("a global request that wants an answer, answered", {"lies": {"global_request"}}, "offer", None),
    ("a channel request that wants an answer, answered", {"lies": {"channel_request"}}, "offer", None),
    ("IGNORE and DEBUG in the session, passed over", {"lies": {"debug_in_session"}}, "offer", None),
    ("extended data of a kind other than errors, dropped", {"lies": {"extended_other"}}, "offer", None),
    ("a KEXINIT in the middle of the login, answered", {"lies": {"kexinit_in_login"}}, "offer", None),
    ("a KEXINIT in the middle of the output, answered", {"lies": {"kexinit_in_data"}}, "offer", None),
    ("a KEXINIT in the middle of the output, AES-256-GCM", {"lies": {"kexinit_in_data"}, "ciphers": GCM}, "offer", None),
    ("a KEXINIT in the middle of the output, curve25519-sha256", {"lies": {"kexinit_in_data"}, "kex": CURVE}, "offer", None),
    ("a re-key by another host key", {"lies": {"kexinit_in_login", "rekey_other_host"}}, "offer", "ssh-host-key-refused"),
    ("an exit by a signal", {"lies": {"exit_signal"}}, "offer", None),
    ("no exit status", {"lies": {"no_status"}}, "offer", None),
    # Slice 4: re-keys this side starts (`--rekey`, 400 KB of input), a terminal, a shell. In a re-key the client
    # starts the lying server takes nothing but the exchange's messages from it until NEWKEYS (`Liar.client_rekey`).
    ("a re-key this side starts", {"args": REKEY}, "offer", None),
    ("a re-key this side starts, AES-256-GCM", {"args": REKEY, "ciphers": GCM}, "offer", None),
    ("a re-key this side starts, curve25519-sha256", {"args": REKEY, "kex": CURVE}, "offer", None),
    ("requests and data before the server's KEXINIT, answered after NEWKEYS", {"args": REKEY, "lies": {"held_requests"}}, "offer", None),
    ("CLOSE before the server's KEXINIT, answered after NEWKEYS", {"args": REKEY, "lies": {"held_close"}}, "offer", None),
    ("a terminal, then the command", {"args": ["--terminal", "xterm-256color", "--size", "100x30"]}, "offer", None),
    ("a shell", {"args": ["--shell", "--input", "TYPED"]}, "offer", None),
    ("a shell under a terminal", {"args": ["--shell", "--terminal", "vt100", "--input", "TYPED"]}, "offer", None),
    ("pty-req refused", {"args": ["--terminal", "xterm"], "lies": {"pty_failure"}}, "offer", "ssh-channel-refused"),
    ("shell refused", {"args": ["--shell"], "lies": {"shell_failure"}}, "offer", "ssh-channel-refused"),
    ("an answer more than was asked for", {"lies": {"answer_twice"}}, "offer", "ssh-unexpected-message"),
    # Slice 7: a certificate (made by `ssh-keygen -s`, checked by the server's own code), a host that signs (`--signer`),
    # and `publickey-hostbound-v00@openssh.com` where the server names it in EXT_INFO.
    ("a certificate, signed by the client", {"ca": True, "args": CERT}, "offer", None),
    ("a certificate, signed by the host", {"ca": True, "args": CERT + ["--signer"]}, "offer", None),
    ("a plain key, signed by the host", {"args": ["--signer"]}, "offer", None),
    ("bound to the host, signed by the host", {"hostbound": True, "args": ["--signer"]}, "offer", None),
    ("a certificate bound to the host, signed by the host", {"ca": True, "hostbound": True, "args": CERT + ["--signer"]}, "offer", None),
    ("a certificate bound to the host, signed by the client", {"ca": True, "hostbound": True, "args": CERT}, "offer", None),
    ("a key with a seed and no certificate: ext-info-c not offered, not bound", {"hostbound": True}, "offer", None),
    ("EXT_INFO twice after NEWKEYS", {"hostbound": True, "lies": {"ext_info_twice"}, "args": ["--signer"]}, "offer", "ssh-unexpected-message"),
    ("EXT_INFO after the login", {"hostbound": True, "lies": {"ext_info_late"}, "args": ["--signer"]}, "offer", "ssh-unexpected-message"),
    # Slice d (cancho-os docs/ssh-certificates.md 7.4): a host certificate, trusted by a `@cert-authority` line.
    ("an honest server with a host certificate", dict(HOSTCERT), "offer", None),
    ("an honest server with a host certificate, curve25519-sha256", dict(HOSTCERT, kex=CURVE), "offer", None),
    ("a host certificate bound to the host, signed by the host", dict(HOSTCERT, hostbound=True, args=["--signer"]), "offer", None),
    ("a host certificate across a re-key this side starts", dict(HOSTCERT, args=REKEY), "offer", None),
    ("a re-key by another certificate of the same key", dict(HOSTCERT, lies={"kexinit_in_login", "rekey_other_cert"}), "offer", "ssh-host-key-refused"),
    ("a host certificate that does not parse", dict(HOSTCERT, lies={"cert_garbage"}), "offer", "ssh-decode"),
    ("a host certificate longer than 1,024 bytes", dict(HOSTCERT, lies={"cert_too_long"}), "offer", "ssh-decode"),
    ("a plain key where a certificate was agreed", dict(HOSTCERT, lies={"cert_plain"}), "offer", "ssh-decode"),
    ("a certificate where a plain key was agreed", dict(HOSTCERT, plain_known=True), "offer", "ssh-decode"),
    ("a host certificate's exchange signed by another key", dict(HOSTCERT, lies={"sig_other_key"}), "offer", "ssh-bad-host-signature"),
    ("a host certificate whose CA the known hosts file revokes", dict(HOSTCERT, revoke_ca=True), "offer", "ssh-host-key-refused"),
]

# What an honest end looks like, for each case that has one: the exit status, what the output ends with, and what must
# be in standard error and in the server's log, beyond the control's.
ENDS = {
    "a banner of 3,000 bytes, shown": {"err": "x" * 2999 + "\n"},
    "a banner with control bytes, shown as ?": {"err": "?[31mred?\n"},
    "a global request that wants an answer, answered": {"log": "global request: client answered 82"},
    "a channel request that wants an answer, answered": {"log": "channel request: client answered 100"},
    "a KEXINIT in the middle of the login, answered": {"log": "re-keyed"},
    "a KEXINIT in the middle of the output, answered": {"log": "re-keyed", "out": b"before after\nran echo hello\n"},
    "a KEXINIT in the middle of the output, AES-256-GCM": {"log": "re-keyed", "out": b"before after\nran echo hello\n"},
    "a KEXINIT in the middle of the output, curve25519-sha256": {"log": "re-keyed", "out": b"before after\nran echo hello\n"},
    "an exit by a signal": {"code": 255, "err": "ssh: the command ended by a signal\n"},
    "a re-key this side starts": {"log": "re-keyed by the client", "out": LINES + b"ran echo hello\n", "err": "key exchanges: "},
    "a re-key this side starts, AES-256-GCM": {"log": "re-keyed by the client", "out": LINES + b"ran echo hello\n"},
    "a re-key this side starts, curve25519-sha256": {"log": "re-keyed by the client", "out": LINES + b"ran echo hello\n"},
    "requests and data before the server's KEXINIT, answered after NEWKEYS": {"log": "held answers 100 82",
                                                                            "out": LINES + b"ran echo hello\n"},
    "CLOSE before the server's KEXINIT, answered after NEWKEYS": {"only": True, "code": 255, "log": "after the re-key the client sent 97",
                                                                "err": "ssh: the command ended without an exit status\n"},
    "a terminal, then the command": {"log": "pty-req xterm-256color 100x30"},
    "a shell": {"log": "shell", "out": b"typed\nran shell\n"},
    "a shell under a terminal": {"log": "pty-req vt100 80x24", "out": b"typed\nran shell\n"},
    "no exit status": {"code": 255, "err": "ssh: the command ended without an exit status\n"},
    "a certificate, signed by the client": {"log": "a certificate by the authority, board:agent:7 serial 7, for alice", "absent": "bound"},
    "a certificate, signed by the host": {"log": "a certificate by the authority, board:agent:7 serial 7", "err": "ssh: signed (publickey)\n"},
    "a plain key, signed by the host": {"log": "ext-info-c offered", "err": "ssh: signed (publickey)\n"},
    "bound to the host, signed by the host": {"log": "bound to this host", "err": "ssh: signed, bound to the server"},
    "a certificate bound to the host, signed by the host": {"log": "bound to this host", "err": "ssh: signed, bound to the server"},
    "a certificate bound to the host, signed by the client": {"log": "bound to this host"},
    "a key with a seed and no certificate: ext-info-c not offered, not bound": {"absent": "ext-info-c"},
    "an honest server with a host certificate": {"err": "ssh: host certificate accepted\n"},
    "an honest server with a host certificate, curve25519-sha256": {"err": "ssh: host certificate accepted\n"},
    "a host certificate bound to the host, signed by the host": {"log": "bound to this host", "err": "ssh: signed, bound to the server"},
    "a host certificate across a re-key this side starts": {"log": "re-keyed by the client", "out": LINES + b"ran echo hello\n",
                                                            "err": "key exchanges: "},
}


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else "\n     " + detail.replace("\n", "\n     ")))
    if not ok:
        failed.append(name)
        if "--first-failure" in sys.argv:
            sys.exit(1)


def main():
    binary = build()
    work = tempfile.mkdtemp(prefix="cancho-ssh-hostile-")
    user = os.path.join(work, "user")
    with open(user, "wb") as f:
        f.write(os.urandom(32))
    lines = os.path.join(work, "lines")
    with open(lines, "wb") as f:
        f.write(LINES)
    typed = os.path.join(work, "typed")
    with open(typed, "wb") as f:
        f.write(b"typed\n")
    # A certificate authority, and a certificate of the user's key by it for `alice`, as a person would make one.
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import base64
    with open(user, "rb") as f:
        user_key = Ed25519PrivateKey.from_private_bytes(f.read())
    with open(user + ".pub", "wb") as f:
        f.write(user_key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH))
    ca_file = os.path.join(work, "ca")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ca_file], check=True)
    subprocess.run(["ssh-keygen", "-q", "-s", ca_file, "-I", "board:agent:7", "-n", "alice", "-V", "-1m:+1h", "-z", "7",
                    user + ".pub"], check=True)
    cert = os.path.join(work, "cert")
    with open(user + "-cert.pub") as f, open(cert, "wb") as out:
        out.write(base64.b64decode(f.read().split()[1]))
    with open(ca_file + ".pub") as f:
        ca_public = base64.b64decode(f.read().split()[1])[19:51]
    # Slice d: a CA of hosts; `host_certs` makes two certificates of a server's key by it.
    host_ca = os.path.join(work, "host_ca")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host_ca], check=True)
    with open(host_ca + ".pub") as f:
        host_ca_line = " ".join(f.read().split()[:2])

    def host_certs(server):
        pub = os.path.join(work, "host.pub")
        with open(pub, "wb") as f:
            f.write(server.key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH))
        blobs = []
        for serial in ("9", "10"):
            subprocess.run(["ssh-keygen", "-q", "-s", host_ca, "-h", "-I", "host:test", "-n", "127.0.0.1", "-V", "-1m:+1h",
                            "-z", serial, pub], check=True, capture_output=True)
            with open(os.path.join(work, "host-cert.pub")) as f:
                blobs.append(base64.b64decode(f.read().split()[1]))
        server.host_cert, server.host_cert2 = blobs
    for name, options, pq, tag in CASES:
        options = dict(options)
        if options.get("ca"):
            options["ca"] = ca_public
        args = options.pop("args", [])
        lies = set(options.pop("lies", set()))
        stranger = "stranger" in lies
        lies.discard("stranger")
        with_cert = options.pop("host_cert", False)
        plain_known = options.pop("plain_known", False)
        revoke_ca = options.pop("revoke_ca", False)
        server = Liar(lies=lies, **options)
        known = os.path.join(work, "known")
        public = server.host_public if not stranger else os.urandom(32)
        with open(known, "w") as f:
            if with_cert:
                host_certs(server)
            if with_cert and not plain_known:
                f.write("@cert-authority * %s\n" % host_ca_line)
                if revoke_ca:
                    f.write("@revoked * %s\n" % host_ca_line)
            else:
                f.write("[127.0.0.1]:%d %s\n" % (server.port, key_line(public)))
        files = {"LINES": lines, "TYPED": typed, "CERT": cert}
        args = [files.get(a, a) for a in args]
        command = [] if "--shell" in args else ["--", "echo hello"]
        r = subprocess.run([binary, "127.0.0.1", str(server.port), known, user, "alice", "--pq", pq] + args + command,
                           capture_output=True, timeout=60)
        server.join()
        err = r.stderr.decode("utf-8", "replace")
        said = "exit %d\nstdout %r\nstderr %s\nlog %r" % (r.returncode, r.stdout[:300], err[-600:], server.log)
        if tag is None and ENDS.get(name, {}).get("only"):
            # An end of its own: only what it names, and a clean DISCONNECT.
            end = ENDS[name]
            log = " | ".join(server.log)
            check(name, r.returncode == end["code"] and end["err"] in err and end["log"] in log and "refused" not in err, said)
        elif tag is None:
            end = ENDS.get(name, {})
            log = " | ".join(server.log)
            check(name, r.returncode == end.get("code", 3) and "exchanged " in err and "signed right by the user's key, as alice" in log
                  and r.stdout.endswith(end.get("out", b"ran echo hello\n")) and "err\n" in err and end.get("err", "") in err
                  and end.get("log", "") in log and end.get("absent", "\0") not in log and "client closed" in log and "client disconnected, reason 11" in log
                  and "refused" not in err, said)
        else:
            tags = tag if isinstance(tag, tuple) else (tag,)
            check(name, r.returncode == 255 and any(("refused: " + t + "\n") in err for t in tags), said)
    print("all passed" if not failed else "%d failed" % len(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
