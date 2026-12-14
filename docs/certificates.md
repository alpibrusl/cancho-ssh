# OpenSSH certificates, read, checked and made

> **Status: built 2026-12-07; slice a of cancho-os's `docs/ssh-certificates.md`. Section 5, the server taking a user's certificate, designed 2026-12-12.** `src/cert.cho`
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

## 5. The server takes a user's certificate (written before the code, 2026-12-12)

Asked for by cancho-os's film C (its `docs/film-c.md`, slice 4): one cancho-os logs in to another with a certificate
its own issuer signed, so the other must take one. Until now only the client presented a certificate; the server
took `ssh-ed25519` keys alone.

What the package does, and what it leaves to the host, as for a key (`docs/design.md` section 4: the package checks
that the client holds the key, the host says whether that key may log in):

- **The request.** A `publickey` request whose algorithm is `ssh-ed25519-cert-v01@openssh.com` and whose blob `read`
  takes as a certificate is kept as a key's is: the user, and the **certified key** in `b_auth_key`, which is the key
  the signature is checked under. The signature blob is `ssh-ed25519`, 83 bytes, as OpenSSH signs with an Ed25519
  certificate **[read]** (`sshkey_sign` signs with the plain key's algorithm). A blob `read` refuses is a failure,
  counted, and the host is not asked. The flag `f_certificate` (the client's, which a server never set) says that the
  request waiting, and after success the login, is by a certificate.
- **The host judges the certificate.** `auth_certificate(ints, bytes)` gives its bytes while the request waits
  (`want_auth`), and nothing for a key. The package has no clock and no list of CAs, so it does not call `check`; the
  host does, with its CA, `user()`, the user `user(ints, bytes)` names and its time, then answers `auth_decide` as for
  a key. **[choice]** Nothing but the host decides, so a host that knows no certificates takes none: `key_listed`
  of a certified key is the host's mistake to make, and both examples and cancho-os ask `auth_certificate` first.
- **`PK_OK`** names the algorithm and the blob as the client sent them (RFC 4252 7: "the same as in the request").
- **After success** `auth_ca(ints, bytes)` gives the CA's 32 bytes, kept in `b_auth_ca`, 1024, in the 128 bytes that
  are the client's and zero on a server; nothing for a login by key. A host names the login by it: cancho-os records
  the issuer, not a key it never saw before.
- **Critical options** are the host's: `check` knows `force-command` and `source-address`, and a host that does not
  do what one says must refuse the certificate. Both hosts here refuse any certificate that has one **[choice]**.

**`examples/sshd`** reads `cert-authority ssh-ed25519 <key> [comment]` lines in `authorized_keys`, OpenSSH's form
**[read]**, sshd(8) AUTHORIZED_KEYS FILE FORMAT: a certificate that CA signed, a user's, naming the user asked for, in
its window by `clock_unix_ms`, with no critical option, may log in. The CA's key is not a key that may log in by itself.

How it is judged (written before the code):

- **OpenSSH's client** (`scripts/interop.py`), with a key and a certificate `ssh-keygen -s` signed, `-o
  CertificateFile=`: logs in as a user the certificate names, and `whoami` says that user. Refused, with nothing run:
  a user it does not name; a certificate from a CA the file does not list; one whose window has ended, and one not yet
  begun; a host's certificate; one with `force-command`. The CA's own key, offered as a key, is refused. The plain key
  logins of before still pass.
- **`tests/server_test.cho`**: a request with a certificate, the query then the signed one, gives `want_auth`,
  `auth_certificate` the same bytes, `PK_OK` the algorithm and blob back, and after success `auth_ca` the CA; a
  certificate cut short or with one byte changed in its type is refused without asking the host; a key login's
  `auth_certificate` and `auth_ca` are empty.

## 6. Host certificates **[measured]**

Since the client's slice d ([`client.md`](client.md) section 11) a server may send a host certificate as its key. The
client takes it only if `read` does, and leaves `check` with `host()` to its host. `examples/ssh` calls it once for each
CA a `@cert-authority` line trusts for the server's name. `scripts/client_interop.py` judges it against certificates
`ssh-keygen -s -h` made, served by asyncssh and, in CI, by OpenSSH's `sshd`. Each of `check`'s refusals is reached
there by a certificate made to reach it: another name, a window passed or not begun, another CA, and a user's
certificate where a host's is asked.
