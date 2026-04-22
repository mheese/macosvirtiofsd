# macosvirtiofsd

A virtiofs daemon for macOS that enables high-performance file sharing between a macOS host and a Linux guest VM running under QEMU.

## Motivation

QEMU on macOS lacks virtiofs support because the standard [virtiofsd](https://gitlab.com/virtio-fs/virtiofsd) daemon is deeply Linux-specific (namespaces, seccomp, /proc, file handles, capabilities). The only alternative is 9p, which is extremely slow. macosvirtiofsd fills this gap by implementing a vhost-user virtiofs backend that runs natively on macOS.

See [virtiofsd macOS support discussion](https://gitlab.com/virtio-fs/virtiofsd/-/work_items/169) for background on the upstream status. Ideally this is only a temporary tool.

## Prerequisites

- **Rust** (stable toolchain)
- **QEMU** with vhost-user support compiled in (tested with QEMU 10.2). The Homebrew version of QEMU does **not** have vhost-user support enabled. You need to build QEMU from source with:
  ```bash
  ./configure --enable-vhost-user
  make
  ```
- **macOS** :-) (tested on Apple Silicon / aarch64)

## Installation

Install directly from the repository:

```bash
cargo install --git https://github.com/mheese/macosvirtiofsd.git
```

This builds an optimized release binary and installs it to `~/.cargo/bin/macosvirtiofsd`.

### Building from source

```bash
git clone https://github.com/mheese/macosvirtiofsd.git
cd macosvirtiofsd
cargo build --release
```

The binary is at `target/release/macosvirtiofsd`.

## Usage

### Running the daemon

```bash
RUST_LOG="info" macosvirtiofsd \
    --socket-path /tmp/virtiofsd.sock \
    --shared-dir /Users/youruser/shared
```

By default, file permissions in the guest are managed via extended attributes (`user.virtiofs.stat`). The guest sees virtual UID/GID ownership and permissions, while the host maintains restrictive file permissions (0600/0700). Guest xattrs in restricted namespaces are transparently remapped to `user.virtiofs.xattr.*` on the host. This ensures the daemon can run without elevated privileges.

### Trusted guest UID/GID mapping

For development workflows where you share source code or git repositories between host and guest, you can map a single guest UID:GID pair to the host process's identity. This enables direct filesystem operations (real `chmod`, real permissions) instead of xattr overrides for that identity:

```bash
RUST_LOG="info" macosvirtiofsd \
    --socket-path /tmp/virtiofsd.sock \
    --shared-dir /Users/youruser/src \
    --trusted-guest-uidgid-map 1000:1000
```

The host-side UID/GID is auto-detected from the running process (your macOS user). When the mapped guest identity performs filesystem operations:

- `chmod +x script.sh` in the guest makes the file executable on the host
- `git status` sees consistent permissions on both sides
- Files created in the guest are owned by your macOS user with real permissions
- No extended attribute overrides are used

Operations from other guest identities (e.g., root) fall back to the xattr-based mechanism automatically. Chowning a file away from the trusted identity transitions it to xattr mode (preserving its permissions); chowning it back removes the xattr and restores direct mode.

### All options

```
Options:
    --socket-path <PATH>                    Path to the vhost-user Unix domain socket
    --shared-dir <PATH>                     Host directory to share with the guest
    --tag <TAG>                             Filesystem tag for guest mounting [default: virtiofs]
    --cache <POLICY>                        Cache policy: auto, always, or never [default: auto]
    --trusted-guest-uidgid-map <UID:GID>    Map a trusted guest UID:GID pair to the host
                                            process's UID/GID for direct permissions
```

The `--cache` option controls how the guest kernel caches file data:
- **auto** (default): uses close-to-open consistency. Cached data is invalidated when a file is reopened, but remains cached between open and close. This works well when guest tools open files, process them, and close them (e.g., compilers, `cat`, `git`). However, if a guest application holds files open for a long time (e.g., an editor or IDE connected via SSH), it may not see changes made on the host until the file is closed and reopened in the guest.
- **always**: the guest caches aggressively and never invalidates. Only safe if nothing else modifies the shared directory while the guest is running.
- **never**: all I/O is forwarded directly to the host with no caching. The guest always sees the latest host content, but at a significant performance cost. Use this if you frequently edit files on the host while guest applications hold them open (e.g., using VS Code via SSH to the guest while also working on the host side).

## QEMU Configuration

### Required QEMU flags

virtiofs over vhost-user requires shared file-backed memory. Add these flags to your QEMU command line:

```bash
# Shared memory backend (required for vhost-user)
-object memory-backend-shm,id=mem0,share=on,size=8G

# Reference the memory backend from the machine definition
-machine ...,memory-backend=mem0

# virtiofs socket and device
-chardev socket,id=virtiofs0,path=/tmp/virtiofsd.sock
-device vhost-user-fs-pci,queue-size=128,num-request-queues=1,chardev=virtiofs0,tag=virtiofs
```

Using `num-request-queues=1` is currently recommended as the implementation is not multi-threaded yet, and otherwise one can easily trigger a lot of requests that will fill up the queue and will also cause an interrupt storm in the guest.

**Note:** `memory-backend-ram` does not work with vhost-user on macOS because it cannot produce file descriptors suitable for cross-process shared memory. You must use `memory-backend-shm` (since QEMU version 9.2) or `memory-backend-file` with `share=on`.

### Full QEMU example (aarch64)

```bash
qemu-system-aarch64 \
    -machine type=virt,highmem=on,memory-backend=mem0 \
    -accel hvf \
    -cpu host \
    -smp 4 \
    -object memory-backend-shm,id=mem0,size=8G,share=on \
    -chardev socket,id=virtiofs0,path=/tmp/virtiofsd.sock \
    -device vhost-user-fs-pci,queue-size=128,num-request-queues=1,chardev=virtiofs0,tag=virtiofs \
    ... # other devices, disks, network, etc.
```

### Mounting in the guest

```bash
mount -t virtiofs virtiofs /mnt
```

The tag in the mount command must match the `tag=` parameter in the QEMU device definition and the `--tag` argument to macosvirtiofsd (default: `virtiofs`).

## How permissions work

### Default behavior (no `--trusted-guest-uidgid-map`)

Files created by the guest are given restrictive permissions on the host (0600 for files, 0700 for directories). The guest-requested UID, GID, and mode are stored in the `user.virtiofs.stat` extended attribute. When the guest reads file attributes, the xattr values are overlaid onto the real stat data, so the guest sees the expected ownership and permissions while the host filesystem remains locked down to the macosvirtiofsd user.

All guest xattr operations are transparently remapped: guest xattr names are stored on the host with a `user.virtiofs.xattr.` prefix (e.g., `security.capability` becomes `user.virtiofs.xattr.security.capability`). This ensures that Linux-specific xattr namespaces (`security.*`, `trusted.*`, `system.*`) work correctly on macOS, where those namespaces are otherwise restricted.

This means:
- `chmod` in the guest only updates the xattr, not the host file mode
- `chown` in the guest only updates the xattr, not the host file owner
- The daemon never needs elevated privileges

### With `--trusted-guest-uidgid-map`

For the mapped guest identity, filesystem operations are performed directly on the host:

- **File/directory creation**: Uses the actual requested mode. No xattr written. Files are owned by the macosvirtiofsd user on the host with real permissions.
- **chmod**: Calls real `chmod()` on the host filesystem.
- **getattr**: Files owned by the host user (with no xattr) are reported with the mapped guest UID/GID. The real mode is returned as-is.
- **chown to the mapped identity**: Removes any existing xattr override, transitioning the file to direct mode.
- **chown away from the mapped identity**: Preserves the current mode in an xattr, then reverts the host mode to restrictive. The guest continues to see the original permissions.

For non-matching identities (e.g., guest root), the xattr mechanism is used as a fallback. The two modes coexist transparently - files can transition between direct and xattr mode via chown.

Pre-existing files in the shared directory that have no xattr and are owned by the host user are automatically reported with the mapped guest UID/GID.

## Credits

This project builds on the work of several open-source projects:

- **[libkrun](https://github.com/containers/libkrun)** by Sergio Lopez and contributors - The macOS passthrough filesystem implementation was extracted and adapted from libkrun's virtiofs code (`src/devices/src/virtio/fs/macos/`). The macOS `EventFd` and `Epoll` compatibility shims were also ported from libkrun's utils.

- **[krunkit](https://github.com/nicklafarge/krunkit)** - Demonstrated virtiofs working on macOS via libkrun, proving the approach was viable.

- **[virtiofsd](https://gitlab.com/virtio-fs/virtiofsd)** - The canonical Linux virtiofs daemon. The vhost-user backend architecture and descriptor utilities follow virtiofsd's patterns. See the [macOS support feature request](https://gitlab.com/virtio-fs/virtiofsd/-/work_items/169) for upstream discussion.

- **[rust-vmm](https://github.com/rust-vmm)** - The `vhost`, `vhost-user-backend`, `vm-memory`, and `virtio-queue` crates provide the foundation. The `vmm-sys-util` crate is patched with macOS compatibility shims (included in `patches/`) which are derived from libkrun.

## Disclaimer

Yes, this project has been cobbled together with Claude Code in two relatively short sessions (so far at least). I could not wait any longer for upstream to finally add support for macOS, however, I'm also working full time on something else. Hence this was the quickest way for me to unblock myself. If you are one of the authors of the above mentioned projects, and you are offended by that, please raise an issue with me.

## License

Apache-2.0 AND BSD-3-Clause. This project incorporates code from two upstream projects with different licenses: code derived from [libkrun](https://github.com/containers/libkrun) is Apache-2.0, and code derived from Chromium OS / crosvm is BSD-3-Clause. See the per-file SPDX headers for the license of each file, and `LICENSE-APACHE` / `LICENSE-BSD-3-Clause` for the full license texts. New code contributed to this project is dual-licensed `Apache-2.0 OR BSD-3-Clause`.
