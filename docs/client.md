# An SSH client with no system under it

> **Status: designed; the five decisions of section 12 taken as proposed** (the owner, 2026-12-05). **Slices 1 to 5
> built** (section 11), **and slice 7**: an OpenSSH certificate, a host that signs, and `publickey-hostbound` (cancho-os's
> `ssh-certificates.md` slice b). Slices 1 to 5 are: the key exchange, the host's question, the login with one Ed25519 key, one `exec` or `shell`
> session with a terminal if asked, and re-keys either side starts, judged by Dropbear's, asyncssh's and paramiko's
> servers here, OpenSSH's in CI and a lying server, and built for `aarch64-none-elf` and run under qemu against the same
> real servers. Asked by the owner on 2026-12-05,
> after the hybrid key exchange was seen on the real Pi 4 and the question was whether cancho-ssh has a client: it
> has not ([`design.md`](design.md) section 10, "No client"). Claims are marked **[measured]** (run, with the command),
> **[read]** (from a source named beside it), **[choice]** (a decision of this design, which a person may overturn) or
> **[to see]** (believed, and to be checked by the first run that can).

---

## 1. What is asked, and what a client is for

A client of the same shape as the server: given bytes, giving bytes back, holding no socket, clock, file or heap,
building for `--target aarch64-none-elf` as well as for Linux and macOS. Three uses, in the order they matter:

1. **cancho-os reaching another machine.** Today the kernel only answers SSH. A program of the kernel that dials out
   (cancho-os `docs/network-out.md`: `ksys.dial`, `net:` grants) could log in to another machine and run a command
   there, with the session's keys agreed by the hybrid, as `fetch` does for TLS. What that program is, where its key
   lives and which hosts it knows are cancho-os's decisions (section 9); this package gives it the protocol.
2. **A client in cancho on Linux and macOS**, `examples/ssh`, for the same reason `examples/sshd` exists: so the
   package is run against real servers in the gate, every change.
3. **A second peer for the server, never its judge.** The client logging in to this package's own server says the
   two agree with each other, which is what a shared bug also does. The server keeps OpenSSH, asyncssh, Dropbear and
   paramiko as its judges; the client gets its own (section 8).

**Not asked:** a replacement for OpenSSH's `ssh` for people. No terminal of its own (section 9), no agent, no
forwarding, no files.

## 2. The shape: the server's, turned round

```
import ssh_client as ssh;

ssh.start(ints, bytes, user_seed, user_public, user, entropy, ssh.pq_offer());   // once a connection
ssh.command(ints, bytes, "uname -a");          // or ssh.shell(ints, bytes); before or after the login
// then, in a loop, exactly the server's loop (design.md section 2 and its two rules):
ssh.sent(ints, bytes, send(ssh.pending(ints, bytes)));
ssh.feed(ints, bytes, received);
// ssh.wants(ints):
//   want_input     read the network, feed
//   want_host_key  is this the server I meant to reach?   ssh.host_key(ints, bytes) (and ssh.host_certificate, slice d);
//                                                          ssh.host_decide(ints, bytes, accept)
//   want_data      the server wrote, or its banner        ssh.received(ints, bytes), ssh.stream(ints); ssh.consume(ints, bytes, n)
//   want_nothing   over: ssh.failure(ints), ssh.exit_status(ints)
// and ssh.write(ints, bytes, input) / ssh.send_eof(ints, bytes) speak for the session.
```

- **The same state** **[choice]**: two slices the host sizes, `ints_len()` and `bytes_len(packet)`, the same fixed part
  and the same two buffers. A kernel that keeps a connection in a region asks for packets of 8,192 or so, as for the
  server. The server's channel data is held to what the client says in its `CHANNEL_OPEN` (its largest packet,
  the buffer less the packet's overhead), so a small buffer refuses nothing an honest server sends there; a server
  message longer than the buffer (a banner, a `KEXINIT`) is `ssh-packet-too-large`, as on the server.
- **Questions, not callbacks**, for the reason the server has them: cancho-os writes no function type.
- **Randomness is the host's, once**: 32 bytes at `start`, drawn from by the server's generator (fast key erasure),
  for the cookie, the X25519 secret, ML-KEM's 64-byte seed. A constant is no security at all, as on the server.
- **What the user's key is, is the host's**: a 32-byte Ed25519 seed and its public key, given to `start`. The package
  signs with it once and keeps it until `forget`. Where a kernel keeps it is section 9.

| `wants` | the host | then |
|---|---|---|
| `want_input` | reads the network, calls `feed` | |
| `want_host_key` | compares `host_key(ints, bytes)`, 32 bytes, with what it knows of that machine, and judges `host_certificate(ints, bytes)` when the server sent one (slice d) | `host_decide(ints, bytes, accept)` |
| `want_data` | reads `received`, of `stream(ints)` 1 (output), 2 (errors) or 3 (the server's banner, section 5) | `consume(ints, bytes, n)` |
| `want_nothing` | over: flush `pending`, close | `forget(ints, bytes)` |

Level state, read when the host likes: `authenticated`, `session_open`, `command_granted`, `exit_status` (-1 until the
server sent one, then 0..255; 256 when the command ended by a signal, whose name is not kept), `peer_eof`, `group`
(which exchange was agreed: the hybrid, or `curve25519-sha256`, so a host can record it; the TLS client has the same,
`tls.group`).

## 3. What is shared, and what is the client's

The server's eight files are written for one role: `kex.on_kexinit` reads the client's lists as "what this server
reads", `on_ecdh_init` makes the server's half. Read against the client's needs **[read]** (`src/`, at `6357f22`):

| file | for the client |
|---|---|
| `wire.cho` | as it is: the types, the messages, the refusals (new codes added, section 7) |
| `cipher.cho` | as it is: both ciphers, the generator |
| `sha256.cho` | as it is |
| `slot.cho` | as it is, packets in and out, sequence numbers, the queues; four new places in `ints` and 128 bytes more of the fixed part (below) |
| `kex.cho` | `hash_string`, `hash_secret`, `derive`, `next_key` and `install` made public and used as they are; the rest is the server's |
| `auth.cho`, `channel.cho`, `server.cho` | the server's alone |

and four new files, the client's: `kex_client.cho` (KEXINIT read the other way round, the share, the reply, the
host key's question), `auth_client.cho` (the service request, one signed `publickey` request, a banner), `channel_client.cho`
(one session channel, opened by this side), `client.cho` (`start`, `feed`, the questions, what the host calls).

**Why not one `kex.cho` for both roles** **[choice]**: the rules differ in every list (which side's order decides is
the same rule read from the other side, the strict flag has another name, a guess is the server's to handle and the
client never makes one, the read and write ciphers swap), and the server's code is checked by 34 mutants and four
clients today. Making it role-aware would touch every line those checks hold; adding beside it touches five
`pub`s. If the two grow alike once both exist, a later change can merge them with both suites as the guard.

**The fixed part grows by 128 bytes for both roles** **[choice]**: `bytes` keeps 1,024 bytes of fixed state, of which
1,008 are used **[read]** (`slot.cho`: the command ends at 752 + 256). The client needs 32 bytes for the server's host
key, 32 for its X25519 secret and 64 for ML-KEM's seed between its share and the server's reply. One layout for
both roles, 1,152 bytes, costs the server 128 bytes a connection and keeps `bytes_len` one function. The places a
role does not use are zero. **Corrected (slice 1):** this said "512 for cancho-os's four sessions"; cancho-os parks a
session's `bytes` one byte a word and its `ints` too (`sshd.place_size`, cancho-os `src/sshd.cho`) **[read]**, so
each of its four places grows by 130 words, 520 words in all, 4,160 bytes of `k`, which `k` must have room for when
cancho-os moves its pin.

**As built (slice 1)** **[read]** (`src/slot.cho`): `bytes` 1,024 `b_peer_host_key`, 1,056 `b_x25519_secret`,
1,088 `b_mlkem_seed`, `fixed_len()` 1,152. The four places of `ints` are 126 `i_role` (`role_server()` 0,
`role_client()` 1), 127 `i_pq` (the setting), 128 `i_exit_status`, 129 `i_since_kex` (bytes either way since the
last exchange, for section 4's re-key), and the AES-GCM contexts move from 128 to 130: `ints_len()` is 388, not 386.

**The banner is placed nowhere (slice 3)** **[choice]**: this said section 5 would keep a banner's first 256 bytes
and asked where. Nowhere: a banner is given to the host as `stream_banner()` from the packet it came in, as channel
data is, and the packet is done with once the host has consumed it, so the host sees all of it and the layout keeps
none. **Corrected:** this also said the server's identification line (`b_vc`) is wanted "only until the first
exchange ends"; it is wanted for the whole connection, since every exchange hash, a re-key's too, begins with both
lines (RFC 4253 section 8) **[read]**. Slice 3 adds no place to `bytes`. In `ints` the stream of the bytes that wait
is kept in 31, the server's count of sessions, which the client does not use (`i_stream`), and seven flags are the
client's alone (`f_request_sent`, 8,192, to `f_exit_kept`, 524,288): `ints_len()` stays 388.

## 4. The protocol, from this side

| | offered | |
|---|---|---|
| key exchange | `mlkem768x25519-sha256` first, `curve25519-sha256` (with the setting, below) | the client's order decides (RFC 4253 section 7.1) |
| host key | `ssh-ed25519` only | a server with no Ed25519 host key is `ssh-no-common-algorithm` |
| cipher | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` | the client's order decides |
| user authentication | `publickey`, `ssh-ed25519`, one key | |
| channels | one `session`: `exec` or `shell`, `pty-req` if asked | |

- **The identification.** The client sends its line and its `KEXINIT` at once. A server may send other lines before
  its own (RFC 4253 section 4.2) **[read]**: they are passed over, up to 16 lines or 4,096 bytes, then
  `ssh-bad-identification` **[choice]**.
- **No guess** **[choice]**: `first_kex_packet_follows` is 0, and the share goes after the server's `KEXINIT`, which a
  server sends at once anyway. A wrong guess costs a second share; no guess costs nothing but the rule's code.
- **The reply** (`SSH_MSG_KEX_ECDH_REPLY`, and the hybrid's under the same number) is judged in this order: the host
  key blob is exactly `ssh-ed25519` and 32 bytes; the server's share is exactly 32 bytes, or 1,120 for the hybrid
  (`ssh-bad-key-share` otherwise); X25519's secret is not all zero (low order); ML-KEM decapsulates with the seed kept
  since the share (made again from it, as cancho's TLS client does: `std.mlkem.public_key` and `decapsulate` take the
  seed **[read]**, `std/mlkem.cho`); the exchange hash; the signature blob is exactly `ssh-ed25519` and 64 bytes, and
  `std.ed25519.verify` holds over the hash (`ssh-bad-host-signature`). **ML-KEM answers a ciphertext nobody made with
  a secret of its own**, by design, so a changed ciphertext is found at the signature, not before: that is the same
  as TLS, where it is found at the Finished.
- **Then the host is asked** (`want_host_key`), and only then is `NEWKEYS` sent. **[choice]** The signature is checked
  before the question, so a host never sees, and never records, a key that did not sign this exchange. A no is
  `ssh-host-key-refused`, with a DISCONNECT (reason 9, host key not verifiable).
- **The keys**: this side writes with A and C and reads with B and D (RFC 4253 section 7.2) **[read]**, the server's
  `next_key` with the letters the other way round. The session identifier is the first exchange's hash.
- **Strict key exchange**: `kex-strict-c-v00@openssh.com` in the list; enforced when the server's
  `kex-strict-s-v00@openssh.com` is in its list, with the server's rules (first packet `KEXINIT`, nothing else until
  `NEWKEYS`, sequence numbers back to 0).
- **Re-keying**: a server's `KEXINIT` is answered at any time after the first exchange. **The client starts one
  itself** after 1 GiB either way or 2^31 packets **[choice]**, as OpenSSH does for these ciphers **[to see]**: this
  package's own server never starts one and refuses to let a sequence number wrap, so a client that never re-keyed
  would end a long session there. Data waits while an exchange runs, as on the server.
- **What a real server sends that this does not use** **[to see]**: an OpenSSH server sends a global request
  `hostkeys-00@openssh.com` after the login and may ask `keepalive@openssh.com` with a reply wanted; channel requests
  `exit-status`, `exit-signal`, `eow@openssh.com`; `SSH_MSG_EXT_INFO` only to a client that offered `ext-info-c`,
  which this one does not. A global request with a reply wanted is answered `REQUEST_FAILURE`, a channel request with
  one `CHANNEL_FAILURE`, `IGNORE` and `DEBUG` are passed over, `EXT_INFO` too **[choice]**: refusing what a server
  is allowed to send is a login that fails for nothing.

**The setting** **[decided, section 12]**: `pq_off()`, `pq_offer()` (the default) and `pq_require()`, as cancho's TLS
client has (`tls.set_post_quantum`). `offer` lists the hybrid first and `curve25519-sha256` after it. `require` lists
the hybrid alone, and a server without it is `ssh-no-common-algorithm`, the refusal of any two lists with nothing in
common; a host that wants to tell its user why knows the setting it chose. Unlike TLS there is no share to save: SSH sends the share
after the names are agreed, so `offer` costs nothing against a server without the hybrid.

## 5. Authentication

- One `ssh-connection` service request, then one `publickey` request **with its signature**, at once, over the
  session identifier and the request as RFC 4252 section 7 says **[read]**. No query first: with one key there is
  nothing to learn from `PK_OK` that a failure does not say, and it saves a round trip **[choice]**.
- `USERAUTH_SUCCESS` opens the connection protocol. `USERAUTH_FAILURE`, partial or not, is `ssh-auth-refused`:
  there is no second key and no other method **[choice]**.
- A banner (`USERAUTH_BANNER`, 53) may come before either. RFC 4252 section 5.4 says a client should show it
  **[read]**; showing is the host's, so the package gives it to the host whole, as `want_data` of `stream_banner()`,
  from the packet it came in (section 3) **[choice; corrected in slice 3, it said the first 256 bytes kept]**. A host
  that shows it must treat it as text from the server: control bytes and all. `examples/ssh` writes it to standard
  error with each byte that is not printable text shown as `?`. A banner after `USERAUTH_SUCCESS` is
  `ssh-unexpected-message`.
- The user name is at most 64 bytes, as the server keeps.

## 6. The session

- **Opening.** Once logged in, the client opens one `session` channel with a window of the server's size and a
  largest packet of the buffer's room, then sends `pty-req` if the host asked for a terminal (its name, columns and
  rows), then `exec` with the command or `shell`, each wanting a reply. A refused open or request is
  `ssh-channel-refused` **[choice]**. The command is kept until the channel is open, at most 256 bytes, the server's
  `command_cap()`; a longer one is refused at `command`, with `ssh-command-too-long`, before anything is sent.
- **Data both ways under the two windows**, the server's code read from the other side: `received`, `stream`,
  `consume`, the window raised as the host consumes; `write` answers how many bytes it took. Data beyond the window
  the client gave is `ssh-channel-violation`, as on the server.
- **The end.** `send_eof` once the host has no more input. `exit-status` is kept; `exit-signal` is kept as 256. The
  server's `CHANNEL_CLOSE` is answered, then a DISCONNECT (by application), and the connection ends cleanly:
  `ended_cleanly(failure(ints))`, as on the server.
- **As built (slice 3)** **[read]** (`src/channel_client.cho`): `exec` goes, wanting a reply, as soon as the channel is
  confirmed and the host has given a command (`step`, after every packet and after `command` and `send_eof`), and EOF
  after it once the host asked for one; `write` takes nothing until `exec` went. Data before `exec` went, empty data,
  and extended data of a kind other than 1 are counted against the window and dropped. A status is a byte to a shell:
  `exit-status` keeps the low 8 bits of the four the message carries. A second `exit-status` or `exit-signal` is
  `ssh-channel-violation`; any other request from the server is not granted, and answered `CHANNEL_FAILURE` when it
  wants an answer. The window this side offers is the server's 1 MiB, raised by what was consumed once that is half
  of it, so **data past it is refused but no test reaches it**, as on the server: the host consumes a packet before
  the next is opened, so the window is raised before a server could run it out. `ssh-command-too-long` ends the
  connection at `command`; an empty command or a second one is `ssh-bad-start`.

## 7. Refusals

Every failure is a negative code with a stable tag, as on the server, and no input reaches a trap. New tags:
`ssh-bad-host-signature`, `ssh-host-key-refused`, `ssh-auth-refused`, `ssh-channel-refused`,
`ssh-command-too-long`. The rest are the server's (`ssh-bad-key-share`, `ssh-no-common-algorithm`, `ssh-strict-kex`,
`ssh-bad-mac`, `ssh-packet-too-large`, `ssh-channel-violation`, ...). `wire.refusal_tag` grows; no existing tag
changes.

## 8. How it will be shown right

The server's discipline, turned round: the judges are other implementations, and the client's own server is not one.

| stage | |
|---|---|
| `tests` | a `client_test.cho`: the exchange hash and the keys against a recorded exchange of OpenSSH's; 4,000 connections of generated bytes after a good identification, none trapping |
| `interop` | `examples/ssh` against OpenSSH's `sshd` (a key, a user and a port of the test's own; no root), Dropbear's server, asyncssh's server and paramiko's server: a command and its output, exit statuses, standard error kept apart, a stranger's host key refused, a key the server does not know refused, 6,000 lines across re-keys started by the client and by the server, each cipher, and the hybrid where the server has it (OpenSSH 10 in the `openssh-hybrid` job, asyncssh everywhere) |
| `hostile` | a lying server, `scripts/minisshd.py`, written from the RFCs with Python's `cryptography` and not from this code, as `minissh.py` is for the server; below |
| `run` | the bare object, linked with a board stub as `tests/probes/board.c` is, under `qemu-aarch64`, logging in to OpenSSH's `sshd` and to asyncssh's over the hybrid |
| mutants | `scripts/mutants.py` with the client's checks: each taken out, and the stage that must then fail named |

**The lying server's cases**, each a refusal with its tag and nothing trapping: a host key signature that does not
verify, one over another exchange's hash, one by another key, one with a byte changed; the host's no; a host key of
another algorithm and a host key blob one byte long; each share one byte short and long, each exchange's share
where the other was agreed, an X25519 half of low order, a ciphertext with one bit changed (found at the signature);
an algorithm the client did not offer, chosen; the server's list without `ssh-ed25519`; strict key exchange broken
each way; a packet with a bit changed and one replayed; sequence numbers not reset; a `KEXINIT` in the middle of the
login and one in the middle of data (answered); a banner longer than kept; `USERAUTH_SUCCESS` before a request,
and `CHANNEL_DATA` before the channel is open; data past the window; `exit-status` twice; a global request with a
reply wanted (answered); 17 lines before the identification.

**What is on this machine** **[measured]**: OpenSSH's client 9.6p1 and `ssh-keygen`, Dropbear 2022.83's server and
`dropbearkey`, asyncssh 2.24.2 and paramiko 5.1.0 (`which`, `ssh -V`, Python's imports). **OpenSSH's `sshd` is not**:
`which sshd` finds nothing, so its rows are CI's (the runner installs `openssh-server`) until a machine has it.
Installing it here was refused (slice 2), and the recorded exchanges are the other servers' (section 11).

## 9. What is cancho-os's, not this package's

Written here so that the kernel's design starts from the questions; only the first is decided here (section 12):

- **Where the user's key lives.** cancho-os's rule for a secret a program uses (its `CLAUDE.md`, TLS: "A secret
  reaches a program as its INPUT, never as a word of the line nor as a file") points at the key as input. A file
  like `HOSTKEY.BIN` that the shell never shows is the other way. *Decided: input (section 12, point 5).*
- **Which hosts the board knows**: a file of name and key, written at the console only, as `BOOT.TXT` is, is one
  answer; a key typed on the line is another. Either way `host_decide` is the kernel's, and an unknown host is no.
- **Who may run it**: a connection out is `may_connect` and `net:` grants already (`network-out.md`); a login to
  another machine is more than a connection, and may want a grant of its own.
- **The record**: a line per login, with the host, the key's fingerprint and `group`.
- **No terminal**: the kernel's shell has its own line editing; a remote shell's echo would be the remote's. The first
  slice is `exec`: a command, its output, its status.

## 10. Cost, before it is measured

A client login is the server's work less the encapsulation and plus a key generation and a decapsulation: an X25519
key and secret, ML-KEM's key from its seed at the share and one decapsulation at the reply (which makes the key from
the seed again itself), one Ed25519 verification and one signature. cancho's `docs/mlkem-results.md` section 5 gives
`public_key` and `decapsulate` as 73 and 148 µs on its machine with the LLVM backend, 259 and 576 with the native one
**[read]**, and the server's login is 0.8 ms ([`design.md`](design.md)
section 9) **[measured there]**. So about 1 ms a login on that machine is the expectation **[to see]**; the first
`interop` run measures it, and the Pi's time is measured on the Pi or not stated.

## 11. Slices

| | what | where | shown by |
|---|---|---|---|
| 1 | The layout's 128 bytes and four places; `kex`'s five functions made public; the new refusal codes. The server unchanged in behaviour | `src/slot.cho`, `kex.cho`, `wire.cho` | the whole gate as it is, mutants included: the server's 34 still caught |
| 2 | The exchange: identification, `KEXINIT`, the share and the reply, the host key's question, `NEWKEYS`, both ciphers, strict key exchange | `src/kex_client.cho`, `src/client.cho` | `tests` with a recorded OpenSSH exchange; the lying server's exchange cases. **Built**: below |
| 3 | The login and one `exec` session with exit status and standard error | `src/auth_client.cho`, `src/channel_client.cho`, `examples/ssh` | `interop` against the four servers; the lying server's other cases. **Built**: below |
| 4 | Re-keying both ways; `shell` and `pty-req`; the setting | `src/client.cho`, `src/channel_client.cho`, `examples/ssh` | 6,000 lines across re-keys each way; `require` against a server without the hybrid. **Built**: below |
| 5 | The bare build and its run under qemu; the mutants | `tests/probes/`, `scripts/` | stages `bare` and `run`; every client mutant caught. **Built**: below |
| 6 | cancho-os's program, from its own design (section 9) | cancho-os | its own suite, in QEMU, then the board |

**Slice 2, as built** **[measured]**, with the compiler of `cancho.toml`'s pin:

- `src/kex_client.cho` (429 lines), `src/client.cho` (456), and `src/auth_client.cho` (32), which already holds the
  service request: it is the first packet under the new keys each way, so slice 2 ends with it and the exchange is
  seen to work end to end, not only to agree. `examples/ssh` exists from this slice, doing the exchange alone: it
  asks the known hosts file (decision 4), prints the exchange agreed and disconnects. `scripts/servers.py` starts the
  four servers; `scripts/pyserver.py` is asyncssh's and paramiko's.
- **The recorded exchanges are not OpenSSH's.** Installing `openssh-server` on the machine that recorded them was
  refused, so `tests/recorded.cho` (written by `scripts/record.py`) holds four exchanges with Dropbear 2022.83
  (`curve25519-sha256`, no strict key exchange), asyncssh 2.24.2 (the hybrid; `curve25519-sha256` with AES-256-GCM)
  and paramiko 5.1.0 (the hybrid with AES-256-GCM, `--pq require`). `client_test.cho` replays each with the same
  entropy: the same bytes sent, byte for byte, the same key asked about, and the service accepted; then changes one
  byte at a time of the reply (each refused before the host is asked) and sends 4,000 connections of generated bytes
  (none traps). Nine tests, 4.3 s. OpenSSH's `sshd` is judged in CI instead: `scripts/client_interop.py` starts it
  as the runner's user, and `CLIENT_NEED_SSHD=1` makes its absence a failure there; the job on Ubuntu 26.04 has
  OpenSSH 10, with the hybrid.
- **paramiko 5.1.0 has the hybrid and AES-256-GCM but not ChaCha20-Poly1305** (`paramiko.Transport._preferred_ciphers`
  and `_preferred_kex`): with it the client agrees AES-256-GCM.
- **In CI** **[measured]**, the job on Ubuntu 26.04: OpenSSH 10's `sshd` agrees the hybrid with the client under
  `offer` and `require`, also with AES-256-GCM alone, and its key is refused when the file does not list it. That
  job's Dropbear is 2025.89, which **has** the hybrid: the first run expected Dropbear never to have it and failed
  where the client rightly agreed it. Which servers have the hybrid is now read from each server's own KEXINIT, by
  the test's socket, not from a table of versions.
- `scripts/client_interop.py`: 19 checks here, each server under each setting, AES-256-GCM alone where the server can
  be narrowed to it, a key the file does not list, the right key under another name, and a hashed file.
- `scripts/client_hostile.py` with `scripts/minisshd.py`, the lying server: 35 cases of section 8's list, the
  exchange's (the rest are slices 3 and 4'), and three honest servers as the control. **One expectation was wrong:**
  under ChaCha20-Poly1305 a packet replayed, or read after the server did not reset its sequence number, is refused
  `ssh-packet-too-large`, not `ssh-bad-mac`: its length is decrypted with the wrong key into a number almost never
  below the buffer's size, and refused before its tag is read, as on the server. Those two cases accept either tag;
  under AES-GCM, which does not use the sequence number, the replay is `ssh-bad-mac` and the number not reset changes
  nothing.
- A host key blob of another algorithm, or of the wrong length, is `ssh-decode`; the client's first KEXINIT, at 338
  bytes with the hybrid offered, did not fit the 320 bytes the server's has: found by the first run, before any test.
- Nine mutants of the client's checks, each caught (`scripts/mutants.py`, the names that begin `client:`).

**Slice 3, as built** **[measured]**, with the compiler of `cancho.toml`'s pin:

- `src/auth_client.cho` (117 lines: the signed request at once, failure, success, the banner), `src/channel_client.cho`
  (262: the channel, `exec`, data, the exit status, the end), `src/client.cho` at 634, and `examples/ssh` (500), which
  now runs a command: its output to standard output, its errors to standard error, its status as the exit status, and
  255 for anything of its own, as OpenSSH's `ssh`. `--input FILE` is the command's input (1 MiB at most), else none,
  as `ssh -n`; with no command it logs in and disconnects.
- **The judges log the client in and run commands.** `scripts/servers.py` gives each server the test's user key and a
  banner. OpenSSH's, asyncssh's and paramiko's read the key from a file of the test's. Dropbear (2022.83 here) reads
  it only from the home directory of the user it runs as and has no option to say another: it is run in a mount
  namespace of its own with a directory of the test's bound over that home, which takes root and a container that
  lets root make one, so no file outside the test's directory is written. Without that, its rows are the exchange
  alone and the skip is said; CI's container is given the capability and `CLIENT_NEED_LOGINS=1` makes a skip a
  failure there.
- `scripts/client_interop.py`: 46 checks here, 6 s with the build. Under each setting, each server logs in and runs
  `echo hello`; and with each as it comes: output and errors kept apart with status 3, the banner shown with its control byte as `?`,
  2.7 MB of output and 2.7 MB of errors (past the 1 MiB window this side offers), 700 KB of input through `cat` (past
  the server's window; Dropbear's is 24 KiB), no input and its end seen, a command ended by a signal, a command of
  256 bytes, a user key the server does not know (`ssh-auth-refused`), and the host key checks of slice 2.
- **Two faults found were the test servers', not the client's.** asyncssh's `redirect` of a subprocess's pipes failed
  one run in three ("read() called while another coroutine is already waiting"); paramiko closed a channel nobody held
  when the collector came round, before the command's output, one run in two. `pyserver.py` copies the pipes itself
  and keeps its channels; both then passed every run.
- `scripts/client_hostile.py`: 60 cases, 25 of them the login's and the session's: the login refused (and refused
  partly), `USERAUTH_SUCCESS` before the service is accepted, `PK_OK` to no query, a banner after the login, banners of
  3,000 bytes and of control bytes, data before the channel is open, the channel refused, confirmed for another
  channel or twice, `exec` refused, output for a channel that is not open, `exit-status` twice, a global and a channel
  request that want answers (answered `REQUEST_FAILURE` and `CHANNEL_FAILURE`), `IGNORE` and `DEBUG` in the session,
  extended data of another kind, a `KEXINIT` in the middle of the login and of the output under each cipher and each
  exchange (answered), a re-key by another host key (`ssh-host-key-refused`), an exit by a signal, and no exit status.
  The lying server checks the login's signature over the session identifier itself, with `cryptography`.
- **One expectation of the lying server was wrong, and the client right**: under strict key exchange the sequence
  numbers go back to 0 after every `NEWKEYS` for the rest of the connection, not only the first (OpenSSH's
  `PROTOCOL`, "This behaviour persists for the duration of the connection") **[read]**. `minisshd.py` reset them only
  at the first, so its re-keys under ChaCha20-Poly1305 failed at the client with `ssh-packet-too-large`; under AES-GCM,
  which does not use the number, they passed. Corrected there.
- **The example waited to read while it could still write, and a server that holds input found it.** Its loop wrote
  one piece of the input, then read the socket, blocking, and counted on the echo to wake it. paramiko's server writes
  the command's input through a buffer that goes to the pipe only when full, and the buffer is 128 KiB from Python 3.14
  (8 KiB before): with less than that sent, `cat` had nothing, so nothing came back, and the 700 KB case waited out its
  two minutes in CI's container, every run, while it passed here under 3.13. The loop is now `examples/sshd`'s: the
  socket non-blocking, everything the package and the socket take done first, and a poller waited on (readable, and
  writable when the socket refused bytes) only when nothing moved. `pyserver.py` names the 128 KiB buffer, so every
  Python holds the input that way; the old loop then hangs under 3.13 too **[measured]**.
- `tests/recorded.cho` was made again (`scripts/record.py`): four connections, each a login and `echo hello`, one with
  a banner, with the user key and entropy fixed; replayed byte for byte, with `hello` on the output, status 0 and a
  clean end. **The client says its largest packet in `CHANNEL_OPEN`**, from its buffer's size, so the recordings are
  made with buffers for 16 KiB packets (`--packet 16384`): a buffer for `packet_max()` is 71 KB, and a test's region
  gives no slice over 64 KiB (the replay trapped there). `client_test.cho` has 11 tests, 4.7 s: also the command's
  refusals, and 4,000 connections put by hand in the login or the session, fed generated messages of the
  authentication and connection protocols in the clear; none traps, and the test counts that the generated bytes
  reach data handed to the host (more than 30 times; the generator's seed is fixed) and a channel's violation (more
  than 50), so that it is seen to reach the session's code and not only its first test.
- Thirteen mutants of slice 3's checks, each caught, and the nine of slice 2 still caught (`scripts/mutants.py`, the
  names that begin `client:` and `example:`).

**Slice 4, as designed** **[choice]**, before code:

- **When the client starts a re-key.** Every packet either way adds its length on the wire to `i_since_kex`
  (client only: the server's place stays zero). At 1 GiB, or at the host's limit (`rekey_after(ints, bytes, n)`, at
  least 16 KiB, for a host that wants OpenSSH's `RekeyLimit`, and for the tests), and only in `phase_open`, the client
  sends its `KEXINIT`; NEWKEYS sets the count back to 0. **2^31 packets is never the one reached**: a packet on the
  wire is at least 32 bytes under either cipher (16 of it the tag), so 1 GiB is at most 2^25 packets; the packet
  count needs no place. Strict key exchange or not, a sequence number cannot wrap first.
- **What waits while its `KEXINIT` is out** (RFC 4253 section 7.1 **[read]**: after a side sends `KEXINIT`, until it
  sends `NEWKEYS`, it sends only messages 1 to 49, and not the service ones). The server may go on sending what it
  sent before it saw this side's `KEXINIT`, and the client still reads it all (data, `exit-status`, `EOF`), but the
  answers it owes wait: a `CHANNEL_FAILURE` and a `REQUEST_FAILURE` are counted, at most 64 of each (more is
  `ssh-output-full`: no room to keep the answers), a `CHANNEL_CLOSE` is answered after, and the window, `exec` and
  `EOF` wait as they already do while an exchange runs (`can_send`, `open_to_send`). After NEWKEYS, in this order:
  the answers owed, the window, `exec` or `shell`, `EOF`, then the `CLOSE` owed and the end. `UNIMPLEMENTED` and
  `DISCONNECT` are messages 3 and 1 and go at once.
- **`shell`** (`ssh.shell(ints, bytes)`): the session's request is `shell` and not `exec`; a command and a shell, or
  either twice, is `ssh-bad-start`. **`pty-req`** (`ssh.terminal(ints, bytes, name, columns, rows)`): the name is 1 to
  32 bytes of printable ASCII, the size 1 to 65,535 each way, else `ssh-bad-start`; it goes before `exec` or
  `shell`, wanting a reply, with no pixel size and no terminal modes (the one byte `TTY_OP_END`). Its answer comes
  first, since a server answers a channel's requests in order (RFC 4254 section 5.4) **[read]**: a refusal is
  `ssh-channel-refused`, as section 6 says. No `window-change`: nothing in this package's hosts changes size.
- **Where it is kept**, in what the client does not use of the fixed part **[read]** (`slot.cho`): the terminal's name
  in the server's `b_auth_key` (720, 32 bytes, NUL after the name when shorter), and four counters in the 16 bytes
  after the command (1,008): the `CHANNEL_FAILURE`s owed, the `REQUEST_FAILURE`s owed, how many exchanges have ended
  (`exchanges(ints, bytes)`, for a host to show and for the tests to see a re-key happened), and the host's limit
  (0: 1 GiB). Columns and rows in the server's `i_columns` and `i_rows`. Five flags more. The layout does not grow:
  `ints_len()` 388, `fixed_len()` 1,152.
- **`examples/ssh`**: `--shell` (the session's input from `--input`, as for a command), `--terminal NAME` with
  `--size COLUMNSxROWS` (80x24 when not said), `--rekey BYTES`, and the number of exchanges on standard error when
  it is more than one.
- **Shown by**: `client_interop.py`, for each server: 6,000 lines through `cat` with `--rekey 16384` (each way: the
  lines go and come back), a re-key seen in the count; a shell given `echo` and `exit 3`; `tty` and `$TERM` and the
  size under `--terminal`. `client_hostile.py`: a server that sends a channel request, a global request, data and
  `CLOSE` between this side's `KEXINIT` and its own, and checks that nothing but messages 1 to 49 came in that time;
  `pty-req` and `shell` refused; the answers in the wrong order (**corrected** below: an answer too many). A mutant
  for each rule above.

**Slice 4, as built** **[measured]**, with the compiler of `cancho.toml`'s pin:

- `src/client.cho` at 738 lines (`shell`, `terminal`, `rekey_after`, `exchanges`, and `rekey_due`, called after every
  packet and every `write`), `src/channel_client.cho` at 412 (`held`, the answers owed and `pay`, `pty-req`, `shell`,
  the CLOSE owed), `src/slot.cho` at 840 (the places above, `count_for_rekey`), `src/channel.cho`'s `open_to_send` one
  condition longer, and `examples/ssh` at 641. The layout is as designed: `ints_len()` 388, `fixed_len()` 1,152.
- **`require` against a server without the hybrid** was already shown, by slice 2's rows (Dropbear here; the lying
  server's "no hybrid, and the client requires it"), and is not shown again.
- `scripts/client_interop.py`: 66 checks here, 10 s with the build. With each of the three servers here: 6,000 lines
  through `cat` under `--rekey 16384` (11 to 15 exchanges, the lines back byte for byte), 2.7 MB of output alone
  under 64 KiB and 700 KB of input alone under 32 KiB (each way counts on its own), a shell given `echo` and `exit 3`,
  and `test -t 0`, `$TERM` and `stty size` under `--terminal xterm-256color --size 100x30` (a terminal, the name,
  `30 100`, with the terminal's `\r\n`), and `cat` under a terminal given `typed\npartial`, which must end. **Two
  things CI's container showed** **[measured]**: its `tty` (Ubuntu 26.04's) writes no newline after the name, so the
  check asks `test -t 0`; and Dropbear 2025.89 closes a terminal when the channel's `EOF` comes (its pty's channel is
  no longer two-way, `bidir_fd` 0 where 2022.83 had 1, so the `EOF` closes the master, not half of it): the client's
  `EOF`, sent at once when there is no input, came before the command had made the terminal its own, and the command
  failed ("ioctl(TIOCSCTTY): Input/output error", "/dev/pts/0: No such file or directory"). **Corrected:** that was
  first taken for the container's pseudo-terminals, and a `/dev/pts` of the namespace's own did not change it. Under
  a terminal `examples/ssh` now ends its input as a person at one does, with Ctrl-D sent as data (twice when the
  input does not end a line), and sends no channel `EOF`; the lying server takes a Ctrl-D at a line's start as the
  end and an `EOF` under a terminal as a fault. And re-keys the server starts, under its own limit of 16 KiB: asyncssh 13 exchanges;
  **paramiko starts one and no more** under its `REKEY_BYTES`, so that check asks for one; Dropbear's limit is fixed
  when it is built; OpenSSH's `RekeyLimit` in CI.
- **A re-key is not at the limit, but after it and what was on its way** **[measured]**: the server goes on sending
  until it reads this side's KEXINIT, up to the window this side offered (1 MiB). 2.7 MB of output under a limit of
  128 KiB was 9 exchanges, not 20; the check asks for three under 64 KiB. The limit says when the client asks, which is
  what OpenSSH's `RekeyLimit` says too.
- `scripts/client_hostile.py`: 71 cases, 11 of them slice 4's. The lying server answers a re-key the client starts
  (`Liar.client_rekey`) and, in the time between the client's KEXINIT and its own, takes nothing but the exchange's
  messages, so a client that sends anything else then is caught. Before its own KEXINIT it sends a channel request and
  a global request that want answers and channel data, and the answers come after NEWKEYS, `CHANNEL_FAILURE` then
  `REQUEST_FAILURE`; or it sends `EOF` and `CLOSE`, and the client's CLOSE comes after NEWKEYS. Under each cipher and
  each exchange. A terminal (its name, size, no pixels, the modes the one byte `TTY_OP_END`), a shell, a shell under a
  terminal, `pty-req` refused, `shell` refused (`ssh-channel-refused`), and an answer more than was asked for
  (`ssh-unexpected-message`). **Corrected:** the design said "the answers in the wrong order"; an answer names no
  request, so a server that answers out of order cannot be told from one that answered in order, and the case is an
  answer too many.
- `tests/client_test.cho`: 12 tests. The new one: `shell`, `terminal` and `rekey_after` refuse a shell with a command,
  either twice, a terminal's name empty, of 33 bytes, with a space or a control byte, a size of 0 or 65,536, a
  terminal twice, and a limit under 16 KiB or over 1 GiB, each with `ssh-bad-start`, before anything is sent.
  **The test of generated messages was wrong, and slice 4 showed it**: it put connections in the session by hand
  without clearing the flag that says this side's KEXINIT is out, which NEWKEYS clears. That flag meant nothing once
  the exchange was idle; now it means "held", `exec` never went, and no generated data reached the host (0 of the 30
  it asks for). It clears the flag as NEWKEYS does, and holds a third of the open sessions on purpose (at least 300),
  so the generated messages reach the held code too; none traps.
- Twelve mutants of slice 4's rules, each caught, and the twenty-two of slices 2 and 3 still caught (one of them,
  "exec is sent before the channel is confirmed", written again: its line has `held` in it now).

About 1,200 lines of cancho for slices 1 to 4, by the server's measure (its `kex.cho`, `auth.cho`, `channel.cho` and
`server.cho` are 1,543 lines **[measured]**, `wc -l src/*.cho` at `6357f22`), and less, since the client has fewer
rules to enforce than to obey. No file near 2,000.

**Slice 5, as designed** **[choice]**, before code:

- **A second probe, `tests/probes/bare_client.cho`**, the client in a host shaped like a kernel's, as `bare.cho` is
  the server in one: no heap, the connection's state in a region, and the machine reached through foreign functions
  that stand for its drivers. Six of them: `board_receive`, `board_send`, `board_random` and `board_key` as the
  server's probe has them (the key file is the user's seed, its public key, the one host key it knows, and the user's name padded with zeros:
  128 bytes),
  and two a client needs that a server does not, `board_command` (the line it is to run, as a kernel's shell would
  hand it over, at most `command_cap()`) and `board_write(stream, data)` (the console: 1 the command's output, 2 its
  errors and what the probe says). The probe offers the hybrid, accepts only the host key it was given, re-keys every
  `rekey_least()` bytes (16 KiB) so that the exchange runs again and again in the AArch64 code, sends no input, and
  answers the command's exit status, 255 for anything else, after saying on stream 2 the group agreed and the number
  of exchanges. It is the host loop of section 11 without a poller: `board_receive` blocks, and is called only when
  nothing moved, which is the first of the two rules.
- **`tests/probes/board_client.c`** makes the six of a TCP connection out (`BOARD_PORT`), the kernel's random numbers,
  the key file (`BOARD_KEYS`), the line (`BOARD_COMMAND`) and the process's standard output and error. It stands for
  hardware, as `board.c` does, and is not part of the package.
- **Stage `check`** type-checks the second probe; **stage `bare`** builds it for `aarch64-none-elf`, and its module
  must call, and not define, exactly those six; **stage `run`** (`scripts/bare_run.py`) links it with
  `board_client.c`, runs it under `qemu-aarch64`, and logs in with it: to asyncssh's server over the hybrid (so the
  AArch64 code of `std.mlkem` runs as a client too, its decapsulation being the client's half), to Dropbear's where it
  can log in, and to OpenSSH's where `sshd` is installed (CI). Per server: a command and its output, kept apart from
  its errors, its exit status, and `seq 1 20000` (about 100 KB) back whole across at least two exchanges; and a host
  key that is not the one it knows is refused (`ssh-host-key-refused`, 255, nothing run).
- **The mutants**: every client mutant is run again with the gate's whole list of the client's checks; the ones the
  bare run alone would catch are none by design, since it runs the same code the example does, and that is said as
  measured, not assumed. **Corrected** (measured, below): twelve, not none. "The same code" is so, but a check that
  runs it with real servers catches what a real server shows, and the design had counted only what the other stages
  would miss.

**Slice 5, as built** **[measured]**, with the compiler of `cancho.toml`'s pin:

- `tests/probes/bare_client.cho` (193 lines) and `tests/probes/board_client.c` (92). Built for `aarch64-none-elf`, its
  module calls and does not define exactly the six drivers (stage `bare`, now one function of `gate.sh` for both
  probes), and its buffers are for packets of 16 KiB, so that `bytes` fits a region's chunk.
- Stage `run`: 9 checks here, 3 a server, with Dropbear 2022.83, asyncssh 2.24.2 and paramiko 5.1.0, the last two over
  the hybrid; 12 in CI's container, with OpenSSH 10 over the hybrid and Dropbear 2025.89 too. 108,894 bytes of `seq`
  under a limit of 16 KiB were two exchanges with each server: the server sends all of it, within the window, before it
  reads the client's KEXINIT (slice 4, "after it and what was on its way").
- **What CI's container showed** **[measured]**: OpenSSH's `sshd`, as root under `LogLevel DEBUG1`, writes a debug
  line on the session's errors before the command's, as `client_interop.py` had found for its terminal check; the
  check asks that the errors end with the command's.
- **The mutants that stage `run` alone catches**: of the client's 33 that change the package (the 34th changes the
  example, which the probe does not run), 12, each measured by running `scripts/bare_run.py` alone on the tree with
  the change: the host's no not obeyed, the read sequence number not reset, writing with the server's letters, the
  host key not kept, the login's signature not over the session identifier, exec sent before the confirmation, errors
  given as output, no re-key started, the host's limit not used, what is read not counted, answers sent while the
  KEXINIT is out, and a CLOSE owed not answered. The 21 others need a server that lies, input, a terminal or a window
  past 1 MiB, which a real server and this probe do not give; the gate's `hostile` and `interop` catch all 33.

**Slice 7, as designed** **[choice]**, before code. It is cancho-os's `docs/ssh-certificates.md` slice b (decided by
the owner on 2026-12-07): a client that does not hold the key it logs in with, a key that is a certificate, and a
login bound to the server it is made for. With a seed and no certificate, the client is as it was, byte for byte.

- **`start_with(ints, bytes, user_seed, user_public, certificate, user, entropy, pq)`**. `start` is `start_with` with no
  certificate. `user_seed` is 32 bytes or none:
  - **With none**, the client signs nothing itself: at the login it asks the host (`want_signature`, below).
  - **`certificate`**, when not empty, is an OpenSSH `ssh-ed25519-cert-v01@openssh.com` blob, at most
    `certificate_cap()` (1,024 bytes; one with a few principals and a `source-address` is about 600). The client
    checks only what it must to send it: its type, and that the key it certifies is `user_public`. Anything else
    is `ssh-bad-start` before anything is sent. The CA's signature, the dates and the principals are the server's
    to judge, and the host's to choose.
- **`ext-info-c`** (RFC 8308) is offered in the first KEXINIT when the client has no seed or has a certificate,
  and only then. Such a client reads one `EXT_INFO` after the server's first NEWKEYS or before `USERAUTH_SUCCESS`;
  anywhere else it is `ssh-unexpected-message`. A client that did not offer it passes one over, as before. If the message names `publickey-hostbound@openssh.com` with
  version `0`, the login is **`publickey-hostbound-v00@openssh.com`** ([read] OpenSSH's `PROTOCOL`, section
  2.5). That request is `publickey` with the server's host key blob added after the user's key. The signature
  covers it too, so it is good for no other server. Every other extension is not read.
- **The login with a certificate**: the request's algorithm and key are the certificate's name and blob. The signature
  is `ssh-ed25519`, by the key the certificate certifies (OpenSSH's `PROTOCOL.certkeys`).
- **`want_signature()`**, without a seed, comes once, at SERVICE_ACCEPT, in place of the request. The host reads:
  - `to_sign(ints, bytes, out)`: the exact bytes RFC 4252 section 7 signs (the session identifier as a string, then
    the request up to its signature), at most `sign_cap()` (1,396; 2,372 since slice d, whose bound host key may be a
    certificate). It answers their length.
  - `session_id(ints, bytes)`, `host_key(ints, bytes)` and `exchange_signature(ints, bytes)`: the server's Ed25519
    signature over the session identifier, kept from the first exchange. These are `session-bind@openssh.com`'s
    three values: a host checks that the server it means signed this session before it signs for it
    (cancho-os's rule 2).

  The host answers with `sign_given(ints, bytes, signature)`, which takes 64 bytes and sends the request, or with
  `sign_refused(ints, bytes)`. A refusal ends the connection with a new code, **`ssh-signer-refused`** (-24), and
  DISCONNECT reason 14 (no more authentication methods).
- **The layout**: the fixed part grows from 1,152 to 2,244 bytes, for both roles (decision 2 of section 12):
  - the server's exchange signature: 64 bytes;
  - the certificate's length: 4;
  - the certificate: 1,024.

  Three flags are added: no seed, a certificate, and bound to the host. A host that sizes `bytes` with `bytes_len`
  needs no change. cancho-os's parked sessions grow with it when it next moves `SSH_REF`.

How it will be judged, written before the code:

- **`tests/client_test.cho`**:
  - `start_with` refuses a certificate over the cap, of another type, or for another key;
  - `sign_given` refuses a signature of the wrong length; called with no `want_signature`, it and the others do
    nothing;
  - `sign_refused` ends the connection with `ssh-signer-refused`;
  - with a seed and no certificate, the first KEXINIT is the same bytes as `start`'s.
- **`scripts/minisshd.py`**, the server written from the RFCs, gains certificates and `EXT_INFO`. It checks each of
  these with its own code:
  - the CA's signature over the certificate;
  - that the user is a principal;
  - the user key's signature over the hostbound request, host key included.

  Its new lies: a hostbound server whose request goes unbound; `EXT_INFO` twice; `EXT_INFO` at a wrong place.
- **`scripts/client_interop.py`**: `examples/ssh` with `--certificate FILE` (a certificate made by `ssh-keygen -s`) and
  `--signer`. `--signer` is the example signing for itself only through `want_signature`, after it verified
  `exchange_signature` over `session_id` by `host_key`, as cancho-os's kernel will. The servers:
  - **OpenSSH's `sshd`**, with `TrustedUserCAKeys`, where it is installed (CI). It logs in. Its log names
    `publickey-hostbound-v00@openssh.com` and the certificate's key ID **[to see]**. It refuses a certificate whose
    principal is another user, one whose window has passed, and one whose `source-address` is not 127.0.0.1.
  - **asyncssh's**, with a `cert-authority` line. It logs in with a certificate. It has no hostbound, so the request
    is plain `publickey`.
  - Dropbear's and paramiko's have no certificates; they are not asked.
- **Mutants**: the host key left out of the signed bytes; the certificate's name sent with the plain key; `ext-info-c`
  offered with a seed and no certificate; hostbound used when the server did not name it. Each must be caught.

**Slice 7, as built** **[measured]**, with the compiler of `cancho.toml`'s pin, on Linux x86-64:

- **Code**: 739 lines added and 52 changed across 16 files. The package is 5,335 lines, and no file is near 2,000 (`slot.cho`
  891, `client.cho` 849). `auth_client.cho` builds the request in one place, `request_body`, for the four
  shapes: plain or certificate, and bound or not. The client's own signature and the host's are over the same bytes,
  `signed_bytes`.
- **`tests/client_test.cho`**: 16 tests, four new:
  - `start_with`'s refusals;
  - `ext-info-c` in the list only with no seed or a certificate;
  - the signer's three calls inert without `want_signature`;
  - 3,000 generated EXT_INFO messages, none trapping, at least 100 read and 50 bound.

  The recorded exchanges still replay byte for byte: with a seed and no certificate, nothing changed on the wire.
  `wire_test`'s count of tagged refusals moves to -24.
- **`scripts/client_hostile.py`**: nine cases more, all passing. `minisshd.py` checks with its own code a
  certificate made by `ssh-keygen -s` (the CA's signature, the type, the principal) and the bound request's host key.
  Its log names the certificate's key ID and serial. The cases:
  - a certificate signed by the client, and signed by the host;
  - a plain key signed by the host;
  - bound, with and without a certificate, and signed either way;
  - a seed and no certificate, where nothing is offered and nothing is bound;
  - `EXT_INFO` twice;
  - `EXT_INFO` after the login.

  A case first written as "a plain key where the server wants a certificate" was dropped. It showed only that the
  lying server hangs up, which the client cannot tell from any other end, so it judged the server and not the client.
- **`scripts/client_interop.py`**, asyncssh 2.24.2 here: a certificate logs in with the client signing and with the host
  signing, unbound since it has no hostbound. One for another principal is refused, and so is one whose window has
  passed. OpenSSH's checks (bound, its log, and three refusals) need `sshd`, which is not installed here: they are
  CI's, and **[to see]** until its run.
- **Mutants**: seven new, each caught:
  - the bound login naming the user's key where the server's goes;
  - the certificate sent under the plain key's name;
  - `ext-info-c` offered with a seed and no certificate;
  - bound when the server did not name it (caught by asyncssh, which refuses the method);
  - a client with no seed signing all the same;
  - the server's signature over the session not kept (the host refuses to sign);
  - EXT_INFO taken any number of times.

  One mutant of slice 3, "the login's signature is not over the session identifier", followed its line into
  `signed_bytes`, and is caught there.
- **The gate**: every stage passes here, OpenSSH's parts skipped as before.

**Slice d: host certificates** (cancho-os's slice d, designed in its
[`ssh-certificates.md`](https://github.com/alpibrusl/cancho-os/blob/main/docs/ssh-certificates.md) section 7.4, the
client's half of it; decided there on 2026-12-11):

- **Asked for, or not.** `start_hosts(..., hostcerts)` is `start_with` with one more word. With `hostcerts` the host key
  algorithms are `ssh-ed25519-cert-v01@openssh.com,ssh-ed25519`, this side's order deciding; without, every byte is
  `start_with`'s, and `start`, `start_with` and the recordings of `tests/recorded.cho` do not change.
- **Read, not judged.** When a certificate was agreed, the reply's host key blob must be one `ssh_cert.read` takes (it
  never traps on any bytes), at most `host_certificate_cap()` (1,024) bytes. The key it certifies must sign the exchange,
  under the plain name `ssh-ed25519`, and the exchange hash takes the whole blob (K_S). A blob of the other kind than the
  one agreed is `ssh-decode`. Whether the certificate is good (its CA, kind, principals, window, critical options) is
  the host's, at `want_host_key`: `host_certificate(ints, bytes)` is the blob, `host_key` still the 32 bytes that
  signed, and `ssh_cert.check(blob, f, ca, ssh_cert.host(), name, now)` is what a host calls.
- **A re-key** must present the same key and, for a certificate, the same blob, or it is `ssh-host-key-refused`.
  OpenSSH compares only the key; a server that renews its certificate mid-session is refused here. **[choice]**
- **Bound to a certificate.** `publickey-hostbound-v00@openssh.com` binds the server's whole certificate blob, as
  OpenSSH binds `kex->initial_hostkey` **[read: `sshconnect2.c`; seen: OpenSSH 9.6's `sshd` takes it and logs the
  bound method, in the gate's CI run of the PR]**.
- **The layout**: the fixed part grows from 2,244 to 3,272 bytes for both roles: the certificate's length (4) and
  the certificate (1,024). Two flags: certificates asked for, and one agreed. `sign_cap()` grows by 976 bytes.
- **`examples/ssh`** asks for a certificate when a `@cert-authority` line's patterns match the server's name, takes one
  `ssh_cert.check` passes for one of those CAs (for `<address>`, at the clock's time), refuses outright a key, a
  certified key or a CA a matching `@revoked` line names, and otherwise judges the certificate's key as a plain key, as
  OpenSSH does. Its patterns are OpenSSH's `match_hostname`: `*`, `?`, letters without case, and `!` taking a name away.

**Slice d, as built** **[measured]**, with the compiler of `cancho.toml`'s pin, on Linux x86-64:

- **`scripts/client_hostile.py`**: eleven cases more, all passing. `minisshd.py` sends a certificate `ssh-keygen -s -h`
  made of its key, and checks with its own code that a bound login names that blob. Honest: the hybrid,
  curve25519-sha256, bound and signed by the host, across a re-key this side starts. Refused: a re-key by another
  certificate of the same key (`ssh-host-key-refused`); a blob that does not parse, one longer than 1,024 bytes, a plain
  key where a certificate was agreed and a certificate where a plain key was (`ssh-decode`); the exchange signed by
  another key (`ssh-bad-host-signature`); a CA the known hosts file revokes.
- **`scripts/client_interop.py`**, asyncssh 2.24.2 here (`server_host_certs`), and OpenSSH's `sshd` with
  `HostCertificate` in CI: accepted by its CA, and under a pattern that names the port; refused, with no login asked,
  for another name (`cert.principal`), a window passed (`cert.expired`) or not begun (`cert.not-yet`), another CA
  (`cert.other-ca`), a user certificate (`cert.wrong-kind`), a CA a `!` pattern takes away, a revoked CA, a revoked
  certified key; a certificate refused but whose key is listed goes on, judged by its key. With `--pq off` and
  `require` (where the server has the hybrid), across re-keys, and bound with the host signing. Nineteen checks pass
  against asyncssh here; against OpenSSH 9.6's `sshd` in CI the same but `--pq require`, which it cannot agree to,
  and one more, that its log names the bound method.
- **Mutants**: seven new (`scripts/mutants.py "slice d"`).

## 12. Decisions, taken

The owner, 2026-12-05: "follow your recommendations for the 5 points". Each as it was proposed:

1. **The setting** is `pq_off()`, `pq_offer()` and `pq_require()`, with `offer` the default: the same three words as
   cancho's TLS client (section 4).
2. **One layout for both roles**: the fixed part is 1,152 bytes for the server too, 128 bytes more a connection
   (section 3). Slice 1 shows the server unchanged in behaviour with it.
3. **The client re-keys on its own**, after 1 GiB either way or 2^31 packets, and answers a server's `KEXINIT` at any
   time (section 4).
4. **`examples/ssh` reads OpenSSH's `known_hosts`**, lines with `ssh-ed25519` keys only (and, since slice d, the
   `@cert-authority` and `@revoked` markers and OpenSSH's patterns). A hashed name
   (`|1|...`, HMAC-SHA1) is refused with a message saying so, and a host that is not in the file is refused, never
   added on first sight: the example has no `--accept-new`.
5. **cancho-os's program is built, as slice 6, after slices 1 to 5**, from a design of its own in cancho-os that
   starts from section 9. Its user key reaches it as the program's **input**, the rule cancho-os already has for a
   secret a program uses (as `fetch --header-in` and `agent --key-in` take theirs), never as a word of the line or a
   file. Which hosts it knows, its grant and its record line are that design's.

## 13. What this does not design

Passwords and keyboard-interactive; more than one key or a key agent; RSA and ECDSA (host or user); a host
certificate presented by `ssh_server` (the client reads one since slice d); forwarding of ports, agents or X11; subsystems (SFTP), `scp`; compression; a second channel;
`server-sig-algs` (only needed for RSA; `ext-info` is read since slice 7, for `publickey-hostbound` alone); a terminal in raw mode on Linux or macOS (cancho's standard
library has no call to set one **[measured]**: no `termios` or raw-mode function in `std/`); the login's signatures
made post-quantum (Ed25519 still, as on the server, [`design.md`](design.md) section 10).
