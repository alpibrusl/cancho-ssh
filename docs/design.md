# An SSH server with no system under it

> **Status: built** (sections 2 to 8), with what was measured in section 9 and what is not done in section 10.
> Not reviewed by anyone but its author.
> The asker is [cancho-os](https://github.com/alpibrusl/cancho-os), a kernel for the Raspberry Pi written in cancho:
> it has a shell on the UART and wants the same shell over the network. The same package must also serve on Linux and
> macOS, where it can be tested against a real client. Claims are marked **[measured]** (run, with the command),
> **[read]** (from a source) or **[choice]** (a decision).

---

## 1. What was in the way

An SSH server is usually a program: it owns a socket, a clock, a file of keys, a random device and a child process
with a terminal. A kernel has none of these as an operating system gives them, and cancho's bare target
(`--target aarch64-none-elf`, `docs/freestanding.md` of cancho) refuses every builtin that needs a system.

Measured on the compiler at `e9cbde8`, with one probe program that calls each primitive SSH needs and is built with
`cancho build probe.cho --std --target aarch64-none-elf --emit obj`:

| primitive | module | bare target |
|---|---|---|
| X25519 | `std.x25519` | builds **[measured]** |
| Ed25519 sign and verify | `std.ed25519` | builds **[measured]** |
| SHA-512 (inside Ed25519) | `std.crypto` | builds **[measured]** |
| ChaCha20 block and XOR, Poly1305 | `std.chacha20` | builds **[measured]** |
| SHA-256 | `std.crypto` | **refused**, `unsupported-on-target` at `crypto.cho:268` **[measured]** |

The object without the SHA-256 call has three undefined symbols: the two heap bounds of the link script and the
probe's own foreign function. SHA-256 is refused because `std.crypto` asks `hw_sha256()` (the CPU's SHA instructions)
before choosing a path, and that builtin is one of those whose support is not written for the bare target.

So three things are decided here:

1. **The package owns no socket, clock, file or heap** (section 2). It is given bytes and gives bytes back.
2. **The package carries its own SHA-256** (`src/sha256.cho`), the software path of `std.crypto` with nothing else.
   When `std.crypto.sha256` builds for the bare target this file goes away **[choice]**.
3. **One algorithm of each kind, and a second cipher** (section 3), chosen so that everything else is already in
   `std`.

## 2. The shape: bytes in, bytes out

```
import ssh_server as ssh;

ssh.start(ints, bytes, host_seed, host_public, entropy);     // once a connection
let took = ssh.feed(ints, bytes, from_network);              // as bytes arrive
let out = ssh.pending(ints, bytes);                          // what to send; then ssh.sent(ints, n)
```

- **The state is two slices the host provides**, `ints: [int]` and `bytes: [byte]`, as `packages/tls` of cancho does.
  Nothing is allocated by the package except short work areas in a region of its own, so the same code runs where
  there is no heap. On Linux the host takes them from the heap (`box_slice`); in the kernel, from a region.
- **The host chooses the size.** `bytes` is a fixed part (keys, names, the hash) and two buffers of equal size, input
  and output. `ssh.bytes_len(packet)` says how long `bytes` must be for packets of at most `packet` bytes. A region is
  one 64 KiB chunk (`docs/region-limit.md` of cancho), so a kernel that keeps a connection in a region asks for a
  packet of 8,192 or so; a host with a heap asks for 35,000, the size RFC 4253 section 6.1 says an implementation
  must accept. A packet longer than the host's choice is a refusal (`ssh-packet-too-large`), not a trap.
- **No function is passed.** cancho-os writes no function type, so nothing here calls back. Where the host must
  decide something, `feed` stops and a question waits: `ssh.wants(ints)` says which.

| `wants` | the host | then |
|---|---|---|
| `want_input` | reads the network, calls `feed` | |
| `want_auth` | reads `auth_user` and `auth_key`, decides | `auth_decide(ints, bytes, accept)` |
| `want_data` | reads `received`, the bytes the client typed | `consume(ints, bytes, n)` |
| `want_nothing` | the connection is over: flush `pending`, close | `forget(ints, bytes)` |

The rest is level state the host reads when it likes: `session(ints)` (none, a shell or a command, with `command`),
`session_count` (so a host notices that one session ended and another began between two looks), `terminal`,
`terminal_columns`/`terminal_rows`, `peer_eof`. The host writes to the client with `write(ints, bytes, data)`, which
answers how many bytes it took (the client's window, the packet size and the output buffer all limit it), and ends a
session with `exit_session(ints, bytes, status)`.

**Back-pressure is the buffers.** `feed` takes what fits in the input buffer and says how much. While a question
waits no further packet is opened, so a client cannot make the server hold more than one buffer of its input. No
packet is opened either while the output buffer has less than 1,024 bytes free, so every reply has somewhere to go.

**Two rules for a host's loop**, both found by breaking them in `tests/probes/bare.cho` (section 9): the network is
read only when nothing else moved, and what `feed` did not take is kept and given again. [`cancho-os.md`](cancho-os.md)
section 3 has the loop.

**Randomness is the host's, once.** `start` takes 32 bytes of entropy; the package draws the KEXINIT cookie and each
ephemeral key from ChaCha20 under it, replacing the key after every draw (fast key erasure), so a later compromise
of the state does not give earlier ephemeral keys. On Linux the host reads `/dev/urandom`; a kernel reads its
hardware generator. **A host that passes a constant has no security at all**, and nothing here can detect that.

## 3. The protocol, and what is not offered

| | offered | not offered |
|---|---|---|
| key exchange | `mlkem768x25519-sha256` (first), `curve25519-sha256`, `curve25519-sha256@libssh.org` (the same thing) | everything else |
| host key | `ssh-ed25519` | RSA, ECDSA |
| cipher | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` | AES-128-GCM, AES-CTR with a MAC |
| compression | `none` | zlib |
| user authentication | `publickey` with `ssh-ed25519` | passwords, keyboard-interactive, host-based |
| channels | one `session` at a time: `pty-req`, `shell`, `exec`, `window-change` | forwarding, agents, subsystems (SFTP), X11 |

**[choice]** One of each, two ciphers, and since cancho's `docs/mlkem.md` two key exchanges. OpenSSH has offered the first of each since 6.5 (2014), and a second
algorithm is a second thing to get wrong. A client that shares none is refused with `ssh-no-common-algorithm`. MAC
names are in KEXINIT and are never used: both ciphers carry their own tag. They are the encrypt-then-MAC ones
(`hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`), server and client, so that an auditor such as
ssh-audit does not warn of encrypt-and-MAC for a name nothing uses **[measured]** (2026-12-10: the gate's `interop`,
and `scripts/record.py` again against OpenSSH, Dropbear, asyncssh and paramiko, every one agreed with these alone).

**The hybrid key exchange.** `mlkem768x25519-sha256` is ML-KEM-768 (`std.mlkem`, FIPS 203) and X25519 together,
as OpenSSH has had it since 9.9 and prefers it since 10.0 **[read]** (its `kexmlkem768x25519.c`): the client sends
an encapsulation key of 1,184 bytes and then its X25519 key, 1,216 bytes in message 30; this server answers a
ciphertext of 1,088 bytes and then its X25519 key, 1,120 bytes; the shared secret is SHA-256 of ML-KEM's secret and
then X25519's, and it goes into the exchange hash and the key derivation as a string, where `curve25519-sha256`'s
goes as a number. A session's keys are then safe while either of the two holds, and someone who keeps today's
traffic for a later quantum computer has to break ML-KEM as well. **It does not make the login post-quantum**: the
host key and the user's key are Ed25519, which such a computer forges, but only at the time of the login and not
afterwards from a recording.

The server's list has the hybrid first, and **the exchange is the first name of the client's list that this server
has** (RFC 4253 section 7.1), so a client that does not know the hybrid, or prefers the other, gets the other. A
client that sends a share before the names are agreed (`first_kex_packet_follows`) guessed right only if its first
name is this server's first; a share for the other exchange is then passed over, as the RFC says. *(This rule was
wrong for an afternoon: with the hybrid first, Dropbear's client, which guesses `curve25519-sha256`, was held to
its guess and the login failed. `interop` caught it; the unit test for it was written after.)* The server draws 32
more bytes from its generator for the encapsulation, makes no ML-KEM key of its own and keeps none. A key ML-KEM
refuses (a coefficient not reduced, FIPS 203 section 7.2) is `ssh-bad-key-share`, as an X25519 key of low order is.
An exchange takes a region of about 20 KB while it runs (16,640 bytes are `std.mlkem`'s work area) and nothing
after; the connection's own state does not grow, and the smallest buffer a host may ask for already holds the
client's 1,216 bytes.

*(Corrected: this section offered one cipher, and paramiko 5.1, which has no ChaCha20, was refused; the
interoperation test checked that refusal. `aes256-gcm@openssh.com` was added for it, and the test now checks that
paramiko logs in.)* **The second cipher is software only.** `std.gcm.prepare` asks the CPU for its AES instructions
through a builtin that is refused on the bare target, as SHA-256's is. `std.gcm`'s software functions
(`seal_in_place_software`, `open_in_place_software`) and `std.aes` ask nothing and build there **[measured]**: a
probe calling them, built for `aarch64-none-elf`, has no undefined symbol but the heap's bounds. So the key is
prepared in `src/cipher.cho`, into the layout those functions read, which is `std.gcm`'s own and not a promise of
its interface: a reference vector from another implementation holds the two together (`tests/cipher_test.cho`), and
a change of that layout fails the gate rather than a login. The client's order decides which cipher is used, each
way separately, so OpenSSH still gets ChaCha20.

**Strict key exchange** (`kex-strict-s-v00@openssh.com`) is offered and, when the client offers its half, enforced:
the first packet must be KEXINIT, nothing but key exchange messages may arrive before NEWKEYS, and both sequence
numbers return to 0 at NEWKEYS. This is the countermeasure to the prefix truncation attack (Terrapin,
CVE-2023-48795), which is against ChaCha20-Poly1305 as SSH uses it.

**Re-keying**: a KEXINIT from the client at any time after the first exchange is answered. The server does not start
one itself; it refuses to let a sequence number wrap instead (`ssh-sequence-exhausted`), which a client that re-keys
on its own schedule (OpenSSH: every 1 GiB by default for ChaCha20) never reaches. AES-GCM's nonce is a counter of 64
bits beside it, set afresh by every key exchange, and cannot repeat before the sequence number is exhausted.

**The cipher on `std.chacha20`.** OpenSSH's construction is not RFC 8439's AEAD: two keys, the length encrypted
under the second with the sequence number as nonce, the tag over the encrypted length and payload, no padding of the
tag's input. `std.chacha20` exposes `block`, `xor` and `poly1305`, which is enough: the 64-bit counter and 64-bit
nonce of the original ChaCha are the 32-bit counter and 96-bit nonce of RFC 8439 with four zero bytes in front of
the sequence number.

## 4. Who may log in is the host's

The package checks the signature (that the client holds the private key) and asks the host whether that key may log
in as that user. The host answers from wherever it keeps that: a file on Linux, a static table in a kernel.
`ssh.key_listed(list, key)` is a helper for the usual case, a list of 32-byte keys.

A query (`publickey` without a signature) asks the host the same question and answers `PK_OK`; the request with the
signature asks again, so a host that changes its mind in between is obeyed. The host is asked before the signature
is checked: a key that may not log in costs no verification. The sixth failed request ends the connection with
`ssh-auth-tries`, as OpenSSH's `MaxAuthTries` does. A user name is the bytes the client sent, at most 64, and is not
otherwise looked at. **How long a client may take to log in is the host's** (it has the clock): `examples/sshd`
allows 30 seconds.

## 5. What a session is, is the host's too

The package delivers bytes typed and takes bytes to show. It does not start a process, and it has no terminal
discipline: a client that asked for a terminal sends a carriage return for Enter and echoes nothing itself, so the
host echoes and edits the line, as a UART shell already does. `examples/sshd` is a small shell of this kind on
Linux and macOS, and it is what the interoperation test logs in to.

## 6. Refusals

Every failure is a negative code with a stable tag (`ssh.refusal_tag(code)`), and after one the connection is over:
`feed` answers the code, `wants` answers `want_nothing`, and where the protocol has a message for it (DISCONNECT)
that message is in `pending`. No input reaches a trap: every length is checked against what has arrived before
anything is indexed, and `scripts/hostile.py` (section 9) is the check.

## 7. Layout

| file | module | |
|---|---|---|
| `src/sha256.cho` | `ssh_sha256` | SHA-256, software, streaming, state in the caller's `[int]` |
| `src/wire.cho` | `ssh_wire` | the refusal codes; `uint32`, `string`, name-lists, `mpint`, read and written |
| `src/cipher.cho` | `ssh_cipher` | the two ciphers: seal and open one packet in place; the generator |
| `src/slot.cho` | `ssh_slot` | where everything lives in `ints` and `bytes`; the queues; packets in and out |
| `src/kex.cho` | `ssh_kex` | KEXINIT, the exchange, the exchange hash, the keys |
| `src/auth.cho` | `ssh_auth` | the service request and `publickey` |
| `src/channel.cho` | `ssh_channel` | the one session channel |
| `src/server.cho` | `ssh_server` | `start`, `feed`, the questions, and what the host calls |
| `src/cert.cho` | `ssh_cert` | OpenSSH's Ed25519 certificates read, checked and made (`docs/certificates.md`) |
| `examples/sshd/` | | a host for Linux and macOS: `sshd.cho` (the socket and the loop), `shell.cho` (a shell with no capability), `keys.cho` (OpenSSH's key lines) |
| `tests/probes/bare.cho` | | a host shaped like a kernel's; `board.c` beside it stands for the drivers when the object is run |
| `tests/probes/bare_client.cho` | | the client in such a host (`docs/client.md`, slice 5); `board_client.c` beside it |
| `.cancho-vcs/` | | the package as `cancho vcs publish --dir src` writes it, for a dependent to pin |

3,013 lines of cancho in `src/`; no file is over 664.

## 8. The gate

`scripts/gate.sh`, stages in order, stopping at the first that fails:

| stage | |
|---|---|
| `fmt` | `cancho fmt --check src examples tests` |
| `files` | no source file over 2,000 lines |
| `check` | the package type-checks with the examples, and with the two bare probes |
| `bare` | each probe builds for `aarch64-none-elf`; its module calls and does not define exactly its drivers (the server's four, the client's six); the object is an ELF |
| `store` | the committed `.cancho-vcs` is what publishing `src` writes |
| `tests` | `cancho test` over the four files of `tests/`, each with the number of tests it must pass (42 in all) |
| `interop` | `scripts/interop.py`: OpenSSH's client, asyncssh, Dropbear's client and paramiko against `examples/sshd` |
| `hostile` | `scripts/hostile.py`: 44 checks (43 connections from a client that misbehaves, each refused with the tag expected, and the server still running) |
| `run` | `scripts/bare_run.py`: the bare object, linked with `board.c`, run under `qemu-aarch64` and logged in to, by OpenSSH and by asyncssh over the hybrid; and the bare client, linked with `board_client.c`, logging in to the servers that are there (`docs/client.md`, slice 5) |

`.github/workflows/gate.yml` runs all of it on every push and pull request, with the compiler built from cancho's
seed at the revision `cancho.toml` names. Its first run passed every stage, `run` included, in 7 minutes 36 seconds
on `ubuntu-24.04`, of which 2 minutes 11 were the compiler (kept for the next run).

A second job, `openssh-hybrid`, runs `interop` in a container of Ubuntu 25.10, whose OpenSSH has the hybrid
(`ubuntu-24.04` has 9.6, which has not), with `INTEROP_NEED_HYBRID=1`: there a client without it fails the stage.

`scripts/mutants.py` is not a stage: it removes one check at a time and runs the stage that must then fail.

## 9. Measured

On Linux x86-64 (Xeon 2.1 GHz, 4 cores, clang 18.1.3), cancho at the revision `cancho.toml` names, at the commit
that adds the hybrid key exchange. *(The numbers of this section were first measured with cancho at `e9cbde8`;
where one moved with the compiler and not with this package, it says so.)*

**It interoperates.** `scripts/interop.py`, 23 checks here and 26 where OpenSSH has the hybrid, all pass:

- OpenSSH 9.6p1: a command and its output; exit statuses 7 and 127; a shell without a terminal, ended by end of
  input; a shell with a terminal (echo, prompt, `exit 3`); the user name; a key that is not authorized is refused
  (`Permission denied`); a client expecting another host key refuses the server; the client's own log says
  `will use strict KEX ordering`; 6,000 lines of output arrive intact across **13 re-keys** (`RekeyLimit=32K`);
  3 MiB of input pass the 1 MiB window.
- asyncssh 2.24.2 and Dropbear 2022.83 each log in and run a command. Dropbear's client guesses
  `curve25519-sha256` and sends its share with its names: it gets that exchange.
- **The hybrid, with a second implementation of it and of ML-KEM.** asyncssh offering only
  `mlkem768x25519-sha256` (its ML-KEM is OpenSSL's, through `cryptography` 50.0.1) logs in, and 400 lines arrive
  intact across a second exchange inside the session; its own log names the hybrid for both. The same with only
  `curve25519-sha256`, and OpenSSH with only `curve25519-sha256`: a client without the hybrid loses nothing.
- **The hybrid, with OpenSSH.** OpenSSH 9.6p1, which is what this machine and `ubuntu-24.04` have, does not have
  it, and its three checks are skipped here. They run in the workflow's `openssh-hybrid` job (section 8), with
  OpenSSH 10.2p1 (and passed with 10.0p2 in that job's first run): told to use only the hybrid, it runs a command
  and its log names the exchange; left to choose, its log names the hybrid again and it warns of nothing; and
  6,000 lines arrive intact across 13 re-keys by the hybrid. **These were seen in CI and not on the machine this
  was written on.** *(Corrected: a fourth check held the same client to `curve25519-sha256` and expected its warning
  about an exchange that is not post-quantum, as the control of "warns of nothing". OpenSSH prints that warning only
  when `KexAlgorithms` was not set (`sshconnect.c`, `ssh_login` **[read]**, 10.2p1), so the client so held warned of
  nothing, and the check was taken out. The control would need a server without the hybrid; it is not made.)*
- OpenSSH with `Ciphers=aes256-gcm@openssh.com`: a command, and the same 6,000 lines across 13 re-keys. With both
  ciphers listed and AES-GCM first, AES-GCM is what the client's log says was agreed.
- paramiko 5.1.0 logs in and runs a command, and its transport says the cipher is `aes256-gcm@openssh.com`.

**It refuses.** `scripts/hostile.py`, 44 checks, 43 of them connections from `scripts/minissh.py`, a client written from the RFCs with
Python's `cryptography` and not from this code: a changed bit in a sealed packet and a changed tag
(`ssh-bad-mac`); a replayed packet; a client that does not reset its sequence number; a forged signature, a
signature over another session's identifier, a stranger's key, a changed signature byte (each a failure, and the
honest request after them still logs in); the sixth failure (`ssh-auth-tries`); a key query, which is answered and
is not a login; a password; channels before a login; data for a channel that is not open; forwarding, a second
session, SFTP and an unknown message (each declined, and the session still works); a command longer than the host
keeps; data in the middle of a re-key; three re-keys by the client with the session used between them. Five are
over AES-GCM: a changed bit, a changed length (it is in the clear, and authenticated), a replayed packet, a nonce
used twice, and a login with a shell and three re-keys. Eleven are of the hybrid, for which the client has ML-KEM
from `cryptography`: a share one byte short and one byte long; each exchange's share where the other was agreed; an
encapsulation key with a coefficient at the modulus, and one with every bit set; an X25519 key of low order behind
a good encapsulation key (each `ssh-bad-key-share`); a full hybrid exchange under each cipher, then a service that
does not exist; and a login with a shell and three re-keys. The server process is running after all of them.

**No input reached a trap.** Besides the above, `tests/server_test.cho` feeds 4,000 connections of generated bytes
after a good identification line, half of them shaped as a packet: 3,000 or more are refused with a tag and none
traps. *(This is not a fuzzer with coverage; it is 4,000 inputs.)*

**The bare target.** `cancho build tests/probes/bare.cho examples/sshd/shell.cho src/*.cho --std --target
aarch64-none-elf --emit obj`: an ELF object of 148,959 bytes of text (135,188 without the hybrid, with the same
compiler: `std.mlkem` and `std.keccak` are 13,771; with cancho at `e9cbde8` it was 163,796) whose undefined symbols are
`__cancho_heap_start`, `__cancho_heap_end` and the probe's four `board_` functions (`llvm-nm -u`). Linked with
`tests/probes/board.c` by `aarch64-linux-gnu-gcc -static` and run under `qemu-aarch64` 8.2, OpenSSH logs in to it:
a command, a shell with an exit status, a command over AES-256-GCM, and 3,000 lines across re-keys
(`RekeyLimit=16K`); and asyncssh, offering only the hybrid, logs in and runs a command, which is the one place the
AArch64 code LLVM makes of `std.mlkem` is run against another implementation (cancho's `docs/mlkem-audit.md` could
not check that code's instructions). The bare runtime has had `malloc` and `free` of its own since cancho's
`docs/freestanding.md` section 8, so `scripts/bare_run.py` keeps those names local to the object before linking it
with a C library that has them too. This runs the bare
runtime, regions out of the link's heap, `-mstrict-align` and AArch64 code generation. It is **not** a kernel, an
MMU-off boot or a real network: those are cancho-os's.

**Two bugs this found, both in the probe host and neither in the package**: the host read the network before
writing what it had, and waited for ever on a client that was waiting for it; and it dropped what `feed` did not
take when the input buffer was full, after which the connection hung on a packet whose tail was gone. They are the
two rules of section 2.

**What the package can reach.** `cancho authority` on a program that calls `ssh.start` and nothing else of its own
says `performs nothing`, and `never touches` the console, the filesystem, the network, the heap, the command line,
signals, other programs and foreign code. The package holds no capability; a host lends it none. `examples/sshd`
reports what a server would: `net_in("")`, `conn_accept`, `conn_read`, `conn_write`, `poll`, `clock`,
`fs_read("")`, `heap`, `args`, and no foreign code (it is `UNBOUNDED` only in that it does not name its port in a
literal, since the port is an argument).

**A dependent can pin it.** A scratch project, `cancho add ssh https://github.com/alpibrusl/cancho-ssh --rev
f5a9718f2638026570b15804571eeee9d7b2fc89 --path .cancho-vcs/ssh_server`: 8 files installed, and a program that
imports `ssh_server` and calls `ssh.start` built and ran. *(Corrected: this said the repository was a local copy,
which is what was run before the first push.)*

**Cost**, `examples/sshd` on the machine above, from `/proc/<pid>/stat`: 50 logins that each run one command cost
380 ms of the server's CPU, **7.6 ms a login** (a key pair, a shared secret, a signature and a verification),
with cancho at `e9cbde8`. With the compiler pinned now, and asyncssh as the client: 1,000 logins over
`curve25519-sha256` cost 800 and 850 ms in two runs, and 1,000 over the hybrid 1,010 and 910 ms: **0.8 ms a login
and about 0.1 ms more for the hybrid**, which is one ML-KEM encapsulation (94 µs in cancho's
`docs/mlkem-results.md`). *(Why a login is nine times cheaper than it was at `e9cbde8` was not looked into here;
the compiler and its library moved, this package's login did not.)* 10.6 MB
in and 10.1 MB out through a shell without a terminal cost 190 ms: about **100 MB/s** of ChaCha20-Poly1305, in place.
Not measured on a Raspberry Pi.

**Both exchanges and both ciphers, side by side** (2026-12-08, `scripts/bench.py`, the same Xeon, 4 cores; cancho at
`d826520a` with its default backend, LLVM, not the pin; asyncssh 2.24.2 as the client, one connection at a time; two
runs). A login is a connection, the exchange, an Ed25519 login and `echo`; the bytes are lines of `echo` and 200
characters through a shell without a terminal, sent back by it, so each byte is decrypted and encrypted once:

| `examples/sshd`, x86-64 | server CPU | one client's wall clock |
|---|---|---|
| a login, `curve25519-sha256` | 1.15 ms, 1.15 ms | 143, 146 a second |
| a login, `mlkem768x25519-sha256` | 1.40 ms, 1.45 ms | 127, 120 a second |
| 20 MB each way, `chacha20-poly1305@openssh.com` | 500, 580 ms: 79, 68 MB a CPU-second | 36, 32 MB/s |
| 20 MB each way, `aes256-gcm@openssh.com` | 1,710, 1,700 ms: 23 MB a CPU-second | 11 MB/s |

The hybrid costs about 0.3 ms more of the server a login (the ML-KEM encapsulation and the larger hashes). The wall
clock is mostly asyncssh's, in Python: it is what one client gets, not what the server could serve. ChaCha20 here is
68 to 79 MB a CPU-second, not the 100 above: those lines were shorter, and the measure counted bytes differently, so
the two are not one series. **AES-256-GCM is about three times slower than ChaCha20**; the client's order decides which is
used (section 3), so a client of this server should list ChaCha20 first, as OpenSSH does.

The same under qemu: `tests/probes/bare.cho` with `board.c`, built for `aarch64-none-elf` as a kernel links it, run by
`qemu-aarch64` on the same machine, one board a connection (it serves one and ends):

| bare object, AArch64 under qemu | board CPU | the client's clock |
|---|---|---|
| a login, `curve25519-sha256` (median of 10) | 77, 70 ms with the emulator's start | 63, 66 ms |
| a login, `mlkem768x25519-sha256` (median of 10) | 87, 73 ms with the emulator's start | 73, 63 ms |
| 2 MB each way, ChaCha20-Poly1305 | 455, 513 ms | 4.2, 3.9 MB/s |
| 2 MB each way, AES-256-GCM | 1,292, 1,218 ms | 1.6, 1.6 MB/s |

Under emulation the two exchanges differ by less than ten logins' noise; AES-GCM is 2.4 to 2.7 times slower than
ChaCha20, as on x86-64. These are the emulator's speeds, not a board's: on one, neither was measured.

**The tests fail when the code is wrong, once one was added.** `scripts/mutants.py`, each mutant the package with
one check taken out, and for each the stage that must then fail. At first, of 25, **24 were caught and one
survived**: with the server's own order of ciphers deciding instead of the client's, every check passed, because no
client in `interop` offered both ciphers with AES-GCM first. A check was added that does (`a client that lists
AES-GCM first gets it`), and that mutant is caught now. *(Corrected twice: this paragraph was first a description
committed before the run finished, then "all 20 were caught", which was true of the 20 there were.)*

With the hybrid there are **34, and all 34 are caught**, run on the tree of this change: 16 by `hostile`, 7 by
`interop`, 11 by `tests`. Nine are the hybrid's: the exchange is the server's first name and not the client's; a
guess of a name that is not the server's first is taken as right; the secret goes into the hashes as a number; the
secret is X25519's alone; it is ML-KEM's alone; the two are hashed in the other order; a key ML-KEM refuses is
taken; the exchange hash leaves out the ciphertext; the share may be a byte long. Two of the 25 had gone stale
with this change (their text was no longer in the source) and were written again; the script says `STALE` and
fails when that happens, which is how it was seen. The mutants are the checks their author thought of; the
survivor of the first run is what that is worth.

The client's slice 2 ([`client.md`](client.md) section 11) adds nine, whose names begin `client:`, all caught: five by
the lying server, two by the client's interoperation, two by `tests`. Slice 3 adds thirteen (the login and the
session, and one of `examples/ssh`, whose name begins `example:`), all caught: ten by the lying server, two by the
client's interoperation, one by `tests`. Slice 4 adds twelve (re-keys the client starts, what it holds meanwhile, a
terminal and a shell), all caught: ten by the lying server, two by the client's interoperation. The server's 34 are
unchanged.

## 10. What this does not do

- **A client of one session.** [`client.md`](client.md) is its design; it logs in with one Ed25519 key and runs one
  command or a shell, with a terminal if asked, and re-keys (slices 3 and 4), and is built for the bare target and run
  there under qemu (slice 5). It has no terminal of its own in raw mode (cancho has no call for one). *(Corrected:
  this said slice 5 was not built; it was merged on 2026-12-07.)*
- **AES-GCM is slower than it could be.** It is the bitsliced software path everywhere, also on a machine whose CPU
  has AES instructions, because the path that would use them does not build for the bare target (section 3). It is
  about three times slower than ChaCha20-Poly1305 (section 9). *(Corrected: this said its speed was not measured.)*
- **The login is not post-quantum.** Only the key exchange is hybrid (section 3). Ed25519 signs the host and the
  user; ML-DSA is not in cancho, nor in OpenSSH's protocol yet.
- **No server-initiated re-key**, no passwords, no second channel, no SFTP, no forwarding, no banner, no extension
  negotiation (`ext-info`) (section 3).
- **Not reviewed.** Nobody but its author has read this code. *(Corrected: this also said it had not been run on a
  Raspberry Pi because cancho-os had no network. cancho-os has run it as its SSH server on one real Pi 4 since
  2026-11-26, and OpenSSH 10 logged in there by the hybrid on 2026-12-05 (cancho-os 0.0.106; its `docs/ssh.md`):
  one board, one session. A re-key on the board, and its time there, are not seen.)*
- **Not run on macOS.** Nothing here is specific to Linux (`examples/sshd` uses cancho's own sockets, poller and
  clock, and `/dev/urandom`), and cancho builds for Apple silicon, but the gate was run on Linux x86-64 only.
- **Not constant time by measurement.** The secret-dependent work is in `std.x25519`, `std.ed25519` and
  `std.chacha20`, whose own documents say what was measured; the code here that touches secrets (the tag comparison,
  the key derivation) is written without secret-dependent branches, and that was not measured.
- **Padding is zeros**, not random bytes (RFC 4253 section 6 says "should"): under an authenticated cipher the
  padding is encrypted and its content is not observable.
- **`examples/sshd` serves one connection at a time**, on the loopback address, and runs a shell of five commands.
  It is a test host. A server for people needs processes and terminals, which is another program.

## 11. SHA-256's rotation, one instruction

cancho's native backend writes a 32-bit rotation as one `ror` only when it can prove the word is below 2^32
(cancho `docs/native-backend.md` sections 33 and 34): a word read out of a slice is not, so `rotr32` here is two
shifts, an `or` and a mask. cancho's own library cuts the word to 32 bits first (`let w = mask32(x)`), which proves
the rotation, and the backend then reads past the cut, so it costs no instruction (cancho #966). `rotr32` here does
the same **[choice]**. Every word it is given is already in `[0, 0xffffffff]` (the running words and the schedule
are masked when written, and a block's words are four bytes; the state's layout is at the top of `src/sha256.cho`), so the cut changes no answer; it is an `and` with a constant and adds
no branch. The LLVM backend is not asked to gain anything.

What will say it is right: the `sha256` tests (FIPS 180-4 and the streaming cases) and the whole gate, unchanged;
the count of `ror` of a 32-bit register in the bare object built with `--backend native`, 0 before; and the
instructions a hash of 16 KiB executes natively on x86-64 (valgrind), before and after, with a compiler that has
#966. The pin in `cancho.toml` does not move: the change is text any compiler takes, and gains only with one that
has #966.

**Measured** (Linux x86-64, cancho at `8ba8295`, which has #966; the same compiler before and after, only `rotr32` changed;
scripts in the commit message). Instructions a digest of 16 KiB executes, under valgrind (callgrind's total for 11
digests less that for 1, over 10), the program's output the same:

| backend | before | after | |
|---|---|---|---|
| native | 5,905,172 | 4,276,817 | −27.6 % |
| LLVM | 1,934,833 | 1,540,080 | −20.4 % |

In the x86-64 programs, rotations of a 32-bit register go from 0 to 10 natively and from 0 to 9 by clang (`objdump -d`). The bare probe (`tests/probes/bare.cho`, the example's shell and the
package, `--target aarch64-none-elf --backend native --emit obj`): `ror` of a 32-bit register 22 → **32**, the ten of
SHA-256's round and schedule added to ChaCha20's 22, and 35,971 → 35,942 instructions. Not run on a board, and the time
on one is not measured.

The `sha256` tests pass with both backends. A cut of 31 bits or of 16 in place of 32 fails all five, natively.
**Dropping the cut is caught by no test**: it changes no answer, only the code, and the gate builds with the pinned
compiler, which has no `rotate` pass to count. It would show as the count above going back to 22.

