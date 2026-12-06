#!/usr/bin/env python3
"""The client against servers that lie (`docs/client.md` section 8): `examples/ssh` against `scripts/minisshd.py`.

    CANCHO=/path/to/cancho python3 scripts/client_hostile.py [--first-failure]

Each case starts a lying server for one connection and runs the client at it; the client must end with the refusal
named, by its tag, and never trap (an exit status of 0, 1, or a tag on standard error; a trap is a signal). The honest
cases are the control: the same server telling no lie is served. Exit status 0 if every case passed.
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
TOO_LARGE_OR_MAC = ("ssh-packet-too-large", "ssh-bad-mac")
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
]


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
    for name, options, pq, tag in CASES:
        options = dict(options)
        lies = set(options.pop("lies", set()))
        stranger = "stranger" in lies
        lies.discard("stranger")
        server = Liar(lies=lies, **options)
        known = os.path.join(work, "known")
        public = server.host_public if not stranger else os.urandom(32)
        with open(known, "w") as f:
            f.write("[127.0.0.1]:%d %s\n" % (server.port, key_line(public)))
        r = subprocess.run([binary, "127.0.0.1", str(server.port), known, user, "alice", "--pq", pq],
                           capture_output=True, timeout=60)
        server.join()
        said = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
        if tag is None:
            check(name, r.returncode == 0 and "exchanged " in said and "accepted" in server.log
                  and "client disconnected, reason 11" in server.log, said + repr(server.log))
        else:
            tags = tag if isinstance(tag, tuple) else (tag,)
            check(name, r.returncode == 1 and any(("refused: " + t + "\n") in said for t in tags), "exit %d: %s %r" % (r.returncode, said, server.log))
    print("all passed" if not failed else "%d failed" % len(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
