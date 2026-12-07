# cancho-ssh: what Forge is told of this product

Status: draft. Started by `forge product init` (cancho-forge `docs/product-folder.md` section 6). Nothing here is
confirmed by the board, and Forge acts on no product whose status is draft.

## What it is for

- A server and a client for SSH, written in cancho, that own no socket, clock, file or heap: they are given bytes and give bytes back (from `README.md`, #5)
- A login shell for cancho-os on the network, without a Linux kernel under it (from `README.md`, #9)
- Other servers judge the client's key exchange, so the client's wire behaviour is checked against software that was not written here (from #6, #7)

## Whom it serves first

- cancho-os, which needs a shell on the network and builds this code for a machine with nothing under it (from `README.md`, #9)
- Developers who want a small SSH server in cancho to read and run on Linux or macOS (from `README.md`)
- The client on the bare target, which logs in to other servers and runs commands there (from #7, #8, #9)

## What it will not do

- No password logins: only `publickey`, with `ssh-ed25519` keys (from `README.md`)
- No port forwarding and no SFTP (from `README.md`)
- It does not own a socket, clock, file or heap: the host gives it the bytes and the host decides who may log in and what a session runs (from `README.md`)

## Intents, in order (draft)

1. Narrow the example server's network authority from unbounded to the listening port it is given (from `authority`, `README.md`)
2. Get the code reviewed by someone other than its author before it guards anything, as the README asks [README only, for the board] (from `README.md`)
3. Run the bare-target build on a Raspberry Pi, not only under qemu (from #9, `README.md`)
4. Carry the client on the bare target from its current slices to a usable interactive login to other servers (from #8, #9)
5. Run the gate on macOS, where it has not yet been run (from `README.md`)

## Facts

Derived by the program from the repository's own files; each says where it came from.

- README.md: last changed at `5b676d8` (2026-11-26); 1 commits after it touch code, outside `docs/` and `*.md`, merges not counted
  (from the operator's `git log`, cancho-forge `spike/product-init/run.sh`).
- The effects of each program (`cancho authority`) were handed to the question; a line naming `authority` comes from
  that report, which the pull request that started this folder quotes.
- Compiler pin: `e9cbde8658ec1ccfad098c4b8afcf9f1c5c04c65` (from `cancho.toml`).
- What CI runs, from `.github/workflows/gate.yml`:
    - `` sudo apt-get update ``
    - `` sudo apt-get install -y clang lld llvm openssh-client dropbear-bin qemu-user gcc-aarch64-linux-gnu libc6-dev-arm64-cross ``
    - `` python3 -m pip install --break-system-packages cryptography asyncssh paramiko ``
    - `` echo "rev=$(sed -n 's/^cancho = "\(.*\)"/\1/p' cancho.toml)" >> "$GITHUB_OUTPUT" ``
    - `` git clone https://github.com/alpibrusl/cancho /tmp/cancho ``
    - `` git -C /tmp/cancho checkout "${{ steps.pin.outputs.rev }}" ``
    - `` sh /tmp/cancho/scripts/build-standalone.sh --seed --out /tmp/cancho-out --rev "${{ steps.pin.outputs.rev }}" ``
    - `` sh scripts/gate.sh --cancho /tmp/cancho-out/cancho ``
- Siblings ([`siblings.tsv`](siblings.tsv)), each line and the file that gave it (a sibling's file is named within
  that sibling's repository):
    - cancho needs from cancho.toml
    - cancho-os feeds from cancho-os: build.sh
    - cancho-forge beside from rule 4 (Forge works beside every product)
