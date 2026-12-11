# OpenSSH certificates, read, checked and made

> **Status: built 2026-12-07; slice a of cancho-os's `docs/ssh-certificates.md`.** `src/cert.cho`
> (`ssh_cert`) reads, checks and makes Ed25519 certificates in OpenSSH's format (`ssh-ed25519-cert-v01@openssh.com`).
> Pure, like the rest of the package: given bytes it says what they are, with no clock, no heap beyond a region of
> 64 bytes, and no trap on any bytes. cancho-os uses it to make a run's certificate (its slice c2) and to check a host's
> (its slice d). Claims are marked **[measured]** (run, with the command), **[read]** or **[choice]**.

## 1. The format **[measured]**

What `ssh-keygen -s` (OpenSSH 9.6p1) writes, read back field by field, in order:

| field | bytes |
|---|---|
| type | string `ssh-ed25519-cert-v01@openssh.com` |
| nonce | string, 32 bytes from `ssh-keygen` |
| key | string, the certified public key, 32 bytes |
| serial | uint64 |
| kind | uint32: 1 a user's, 2 a host's |
| key ID | string |
| principals | string holding strings, one a name |
| valid after, valid before | uint64 seconds each; `always` is 0 and `forever` is all ones |
| critical options | string holding pairs: a name, then a string holding the value (a string itself when there is one) |
| extensions | the same; their values are empty |
| reserved | string, empty |
| signature key | string: the CA's public key blob, 51 bytes |
| signature | string: `ssh-ed25519` and 64 bytes, 83 in all, over every byte before it |

Nothing follows. Options and extensions are written in lexical order of their names (`permit-X11-forwarding` before
`permit-agent-forwarding`: bytes, not letters). A certificate with two principals, two critical options and one
extension is 413 bytes.

## 2. The module

- **`read(blob, f)`** fills `f` (`facts()` integers) with where each field is, or answers why not. It checks the
  shape only: the type, a key of 32 bytes, a kind of 1 or 2, every list well made, a CA key and a signature that are
  Ed25519, nothing after. 64-bit numbers are kept as two halves of 32 bits (`serial_hi`, `serial_lo`, ...), so that
  no arithmetic on what a file says can overflow **[choice]**.
- **`check(blob, f, ca, kind, principal, now)`** is the whole judgement of one certificate for one use: `read`, then
  the kind asked for, the CA the one trusted, its signature good, `principal` one of its names (an empty list names
  nobody here, where OpenSSH takes it as anybody **[choice]**: a certificate the board makes always names its user),
  `now` inside its window (from `valid after`, before `valid before`, as OpenSSH's `sshkey_cert_check_authority`
  **[read]**), and every critical option one this package knows (`force-command`, `source-address`). Each answer
  that is not 0 has a tag (`tag`).
- **`option(blob, f, critical, name, at)`**: where an option's value is, if the certificate has it.
- **`make(out, nonce, key, numbers, key_id, principals, critical, extensions, ca_seed, ca_public)`** writes a
  certificate and signs it, answering its length. The lists come already encoded, built with `put_name` and
  `put_option`; `make` refuses a list that is not well made, options out of lexical order or named twice, numbers
  that are not 32-bit halves, and an `out` too small. Ed25519 signing is deterministic, so the same fields give the
  same bytes: that is what the tests stand on.

## 3. How it is judged (written before the code)

- **Both ways against `ssh-keygen`.** Four certificates `ssh-keygen -s` made (a user's with principals, critical
  options and an extension; one with no principals, valid always; a host's with the largest serial; one with the
  default extensions) are in `tests/cert_test.cho` with the CA's seed. `read` must find in each what `ssh-keygen -L`
  printed, `check` must take each for its use, and `make`, given each one's nonce and fields, must write **the same
  bytes**: what `ssh-keygen -L` reads, since it is what `ssh-keygen` wrote.
- **No trap on any bytes.** Every byte of each certificate changed in turn, every length cut, and a few thousand
  generated blobs: `read` and `check` answer, never trap, and `check` takes none of the changed ones.
- **Refusals.** Each of `check`'s answers is reached by a certificate made to reach it (another CA, a principal not
  listed, a minute before and the second at the end of the window, an unknown critical option, a host's certificate
  where a user's is asked), and each of `make`'s.

## 4. Measured **[measured]**

`cancho test tests/cert_test.cho tests/support.cho src/*.cho --std` (cancho `c1e45d6f`): nine tests pass in about
three seconds, among them:
- `make` writes the four certificates `ssh-keygen` wrote, every byte;
- each of 3,582 changes of the three certificates that name someone is refused (every byte flipped one way and another, and every cut);
- 3,000 generated blobs, none taken and none trapping.

`scripts/mutants.py cert:` breaks the module in seven ways, and the tests catch each:
- the reserved field written as 1;
- the window taken in its last second;
- any critical option known;
- a principal not listed;
- bytes after the signature;
- options out of order made;
- another CA's certificate taken.

## 5. Host certificates **[measured]**

Since the client's slice d ([`client.md`](client.md) section 11) a server may send a host certificate as its key. The
client takes it only if `read` does, and leaves `check` with `host()` to its host. `examples/ssh` calls it once for each
CA a `@cert-authority` line trusts for the server's name. `scripts/client_interop.py` judges it against certificates
`ssh-keygen -s -h` made, served by asyncssh and, in CI, by OpenSSH's `sshd`. Each of `check`'s refusals is reached
there by a certificate made to reach it: another name, a window passed or not begun, another CA, and a user's
certificate where a host's is asked.
