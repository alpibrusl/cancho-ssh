# cancho-ssh: what Forge is told of this product

Status: draft. Started by `forge product init` (cancho-forge `docs/product-folder.md` section 6). Nothing here is
confirmed by the board, and Forge acts on no product whose status is draft.

## What it is for

- An SSH server that owns no socket, clock, file or heap: it is given bytes and gives bytes back, so the same files serve a login on Linux and macOS and build for a bare machine (`--target aarch64-none-elf`). (from `README.md`)
- It puts a shell on the network for cancho-os, which needs it for that; `docs/cancho-os.md` names what cancho-os must provide. (from `README.md`)
- It speaks one algorithm of each kind plus a second cipher, with strict key exchange and re-keying when the client asks. (from `README.md`)

## Whom it serves first

- cancho-os, whose kernel carries its shell on the network through this library. (from `README.md`)
- Anyone who runs `examples/sshd` on Linux or macOS as a demonstration shell. (from `README.md`)

## What it will not do

- No passwords: user authentication is `publickey` with `ssh-ed25519` keys only. (from `README.md`)
- No port forwarding and no SFTP. (from `README.md`)
- No decision about who may log in or what a session runs: those belong to the host, not the library. (from `README.md`)
- It should not guard anything yet, because it has not been reviewed and has not been run on every target. (from `README.md`)

## Intents, in order (draft)

1. Have the code reviewed by someone other than its author, since the README says nobody but the author has read it. (from `README.md`)
2. Run it on a Raspberry Pi, which the README says has not been done. (from `README.md`)
3. Run it on macOS, where the README says the gate has not been run. (from `README.md`)
4. Run the bare-target object under cancho-os against what `docs/cancho-os.md` lists, since the README names that as the next step for the kernel. (from `README.md`)

## Facts

Derived by the program from the repository's own files; each says where it came from.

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
