# cancho-ssh

SSH for software agents and machines first, people second. A server and a client written in
[cancho](https://github.com/alpibrusl/cancho) that own no socket, no clock, no file and no heap: they are given bytes
and give bytes back, and every decision a login involves (which host key to trust, which user key may log in, what a
session runs) is asked of the program around them. That program is meant to be a kernel's shell, an agent's harness or
another machine, which logs in and is logged into without a person at a terminal: the first is
[cancho-os](https://github.com/alpibrusl/cancho-os), whose only way in this is, and which logs in elsewhere with it.
The same files serve a login on Linux and build for a machine with nothing under them (`--target aarch64-none-elf`).
A person can use it with OpenSSH's `ssh`, as below.

```
$ cancho build                      # builds examples/sshd into build/sshd
$ head -c 32 /dev/urandom > host_key
$ build/sshd 2222 host_key ~/.ssh/authorized_keys
host key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA+yWAXV...
authorized keys 1
listening 127.0.0.1 port 2222

$ ssh -p 2222 you@127.0.0.1
cancho-ssh demonstration shell; `help` lists the commands
cancho> whoami
you
```

**Status: it works against real clients, and nobody but its author has read it.** OpenSSH 9.6, asyncssh 2.24,
Dropbear 2022.83 and paramiko 5.1 log in and run commands; OpenSSH also gets exit statuses and shells and survives
re-keying under both ciphers. The object built for the bare target does the same for OpenSSH when run on AArch64
under qemu, and the client built for it logs in to Dropbear's, asyncssh's and paramiko's servers there (OpenSSH's in CI).
[cancho-os](https://github.com/alpibrusl/cancho-os) runs the server as its only way in: booted in QEMU on every
change, and on one real Raspberry Pi 4, where OpenSSH 10 logged in by the hybrid (cancho-os 0.0.106, 2026-12-05,
one board, one session). It has not been reviewed, has not been run on macOS (the gate was run on Linux x86-64),
and should not guard anything yet. [`docs/design.md`](docs/design.md) says what was decided, what was measured and
what is not done.

## For agents

Three things an agent's login needs, and where each is:

- **What post-quantum costs, measured.** The hybrid exchange (`mlkem768x25519-sha256`, the default) costs the server
  about 0.3 ms more a login than X25519 alone: 1.40 to 1.45 against 1.15 ms of CPU, and 120 to 127 against 143 to 146
  logins a second for one Python client, on an x86-64 machine in two runs. ChaCha20-Poly1305 moves 68 to 79 MB a
  CPU-second; AES-256-GCM, a software path everywhere, 23; the client's order decides, so an agent should list ChaCha20 first, as OpenSSH does.
  Under qemu, as AArch64, the bare object's AES-GCM is 2.4 to 2.7 times slower than its ChaCha20 as well. The script
  is `scripts/bench.py`; the numbers and their machine are in [`docs/design.md`](docs/design.md) section 9. Constant
  time is by construction where this code touches secrets, and not measured (section 10).
- **A machine's identity is Ed25519, which a quantum computer would break: so it should not live long.** Only the key
  exchange is hybrid; ML-DSA is in neither cancho nor SSH's protocol yet. What is built against that is short-lived
  credentials: the client logs in with an OpenSSH user certificate, can leave the signing to its host so that it never
  holds the key, and binds the login to the server (`publickey-hostbound`) ([`docs/client.md`](docs/client.md), slice
  7); `ssh_cert` makes and checks certificates byte for byte as `ssh-keygen -s`
  ([`docs/certificates.md`](docs/certificates.md)). cancho-os's design gives each run a key of its own under a
  certificate the board signs, so that no agent holds a key at all
  ([`ssh-certificates.md`](https://github.com/alpibrusl/cancho-os/blob/main/docs/ssh-certificates.md): decided, being
  built).
- **What a model is told is not what the connection may do.** The package has no configuration a prompt could talk
  into anything: it asks its host at each decision (`want_host_key`, `want_auth`) and the host answers in code. In
  cancho-os the hosts the board trusts come only from `KNOWN.TXT`, written by `known` once a person has compared a
  fingerprint; a line that names its own trusted key is refused; the user key is input, never a word of the line or a
  file; an agent's key is refused until a grant names the host; and every connection is a line of a chained record
  ([`ssh-client.md`](https://github.com/alpibrusl/cancho-os/blob/main/docs/ssh-client.md)).

## What it speaks

One algorithm of each kind, a second cipher and a second key exchange, all of them already in cancho's standard library:

| | |
|---|---|
| key exchange | `mlkem768x25519-sha256` (ML-KEM-768 with X25519, what OpenSSH 10 prefers), `curve25519-sha256` |
| host key | `ssh-ed25519` |
| cipher | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` |
| user authentication | `publickey`, with `ssh-ed25519` keys |
| channels | one `session` at a time: a shell or a command, with or without a terminal |

with OpenSSH's strict key exchange (the Terrapin countermeasure) and re-keying when the client asks. No passwords,
no forwarding, no SFTP. A client that shares no algorithm is refused and told why. The client,
[`docs/client.md`](docs/client.md), logs in with one Ed25519 key, the hybrid included, runs one command or a shell,
with a terminal if asked, and re-keys, on the bare target too. It can present an OpenSSH user certificate, leave the
signing to its host, which then never lends it the key, and bind the login to the server (`publickey-hostbound`,
slice 7). It asks for a server's host certificate when its host wants one, and hands it over to be judged by the CAs
the host trusts (slice d; `examples/ssh` reads `@cert-authority` and `@revoked`). [`docs/certificates.md`](docs/certificates.md): `ssh_cert` reads, checks and makes Ed25519
certificates, byte for byte what `ssh-keygen -s` writes. cancho-os's program around the client
([`ssh-client.md`](https://github.com/alpibrusl/cancho-os/blob/main/docs/ssh-client.md)) asks and keeps hosts' keys
(`known`), and runs a command on a host it trusts (`ssh`), in QEMU; agents' grants are not built.

## Using it

```
import ssh_server as ssh;

ssh.start(ints, bytes, host_seed, host_public, entropy);       // once a connection
// then, in a loop:
ssh.sent(ints, bytes, send(ssh.pending(ints, bytes)));         // what goes to the client
ssh.feed(ints, bytes, received);                               // what came from it
// ssh.wants(ints) says what the host must do next:
//   want_auth     may this key log in as this user?   ssh.auth_decide(ints, bytes, accept)
//   want_data     the client typed something          ssh.received(ints, bytes), ssh.consume(ints, bytes, n)
//   want_nothing  the connection is over              ssh.failure(ints), ssh.refusal_tag(code)
// and ssh.write(ints, bytes, output) / ssh.exit_session(ints, bytes, status) speak for the session.
```

The state is two slices the host provides and sizes. Who may log in, and what a session runs, are the host's
decisions. Three hosts are in this repository:

- [`examples/sshd`](examples/sshd/sshd.cho): Linux and macOS, over cancho's sockets, with a small shell.
- [`tests/probes/bare.cho`](tests/probes/bare.cho): the shape of a kernel's, with four foreign functions for its
  drivers and the connection in a region; [`bare_client.cho`](tests/probes/bare_client.cho) is the client in one, with six.
- [`docs/cancho-os.md`](docs/cancho-os.md): what cancho-os has to provide, and the loop.

As a dependency of another project (`cancho.toml`), pinned to a commit:

```
cancho add ssh https://github.com/alpibrusl/cancho-ssh --path .cancho-vcs/ssh_server
```

## The gate

```
scripts/gate.sh --cancho /path/to/cancho
```

Stages `fmt`, `files`, `check`, `bare`, `store`, `tests`, `interop`, `hostile`, `run`; [`docs/design.md`](docs/design.md)
section 8 says what each is. `interop` and `hostile` need Python 3 with `cryptography` and OpenSSH's client; `run`
needs `aarch64-linux-gnu-gcc` and `qemu-aarch64` and says so when it skips. `scripts/mutants.py` takes checks out of
the package one at a time and expects a test to fail each time.

## Licence

EUPL-1.2, copyright Alpibru S.L. ([`LICENSE`](LICENSE)), as cancho's own packages.
