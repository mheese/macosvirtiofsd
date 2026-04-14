# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

macosvirtiofsd is a standalone virtiofs daemon for macOS that enables high-performance file sharing between a macOS host and a Linux guest VM via QEMU's vhost-user protocol. It fills the gap left by the standard Linux-only virtiofsd.

## Build & Test Commands

**Important:** This project targets macOS. If developing in a non-macOS environment, ask the user to run build/test commands on their macOS machine.

```bash
cargo build --release          # Build release binary
cargo build                    # Build debug binary
cargo test                     # Run all tests
cargo test multikey            # Run multikey module tests specifically
cargo fmt -- --check           # Check formatting
cargo clippy                   # Lint
```

Binary outputs to `target/release/macosvirtiofsd` or `target/debug/macosvirtiofsd`.

## Architecture

The daemon bridges QEMU's vhost-user interface to macOS filesystem syscalls:

```
QEMU guest ↔ vhost-user socket ↔ VhostUserFsBackend ↔ Server ↔ PassthroughFs ↔ macOS filesystem
```

### Key layers (in call order):

1. **`main.rs`** — CLI parsing (clap derive), resolves trusted UID/GID mapping, calls `run_daemon()`
2. **`vhost_user_fs.rs`** — Implements `VhostUserBackend` trait. Manages two virtio queues (HIPRIO_QUEUE=0, REQ_QUEUE=1). `process_queue()` creates Reader/Writer from descriptor chains and dispatches to FUSE server
3. **`descriptor_utils.rs`** — Reader/Writer types that map virtio descriptor chains to buffer interfaces with zero-copy file I/O support
4. **`fuse/server.rs`** — FUSE message dispatcher. Parses `InHeader`, routes to 30+ operation handlers, writes responses
5. **`fuse/passthrough.rs`** — Core filesystem implementation (`PassthroughFs`). Performs actual macOS syscalls. Manages inode table via `MultikeyBTreeMap`, handles permission model (xattr-based or trusted mapping)
6. **`fuse/filesystem.rs`** — `FileSystem` trait definition and associated types (`Entry`, `DirEntry`, `ZeroCopyReader/Writer`)

### Supporting modules:

- **`fuse/fuse.rs`** — FUSE protocol constants, request/response structs, bitflags
- **`fuse/bindings.rs`** — Platform-specific type aliases and syscall wrappers (stat64, pread64, etc.) with macOS/Linux conditional compilation
- **`fuse/linux_errno.rs`** — Translates macOS errno values to Linux equivalents (guest expects Linux errors)
- **`fuse/multikey.rs`** — `MultikeyBTreeMap<K1, K2, V>` for dual-key inode lookup (by inode number or by (ino, dev) pair)
- **`file_traits.rs`** — `FileReadWriteVolatile` / `FileReadWriteAtVolatile` traits for volatile memory I/O on files

### Permission model (two modes):

- **Default:** Host files get restrictive perms (0600/0700). Guest-requested permissions stored in xattr `user.virtiofs.stat` with format `uid:gid:mode_octal`. Guest xattrs in restricted namespaces (security.*, trusted.*, system.*) are remapped to `user.virtiofs.xattr.<original_name>` on the host. No elevated privileges needed.
- **Trusted mapping** (`--trusted-guest-uidgid-map`): A specific guest UID:GID maps to the host process UID/GID. That identity gets real chmod/chown; others fall back to xattr mode.

## Dependencies

The project patches `vmm-sys-util` for macOS compatibility (epoll/eventfd emulation). The patched crate lives in `patches/vmm-sys-util/` and is referenced via `[patch.crates-io]` in Cargo.toml.

Key crate families: `vhost`/`vhost-user-backend` (vhost-user protocol), `virtio-queue`/`virtio-bindings`/`vm-memory` (virtio primitives), `nix`/`libc` (syscalls), `clap` (CLI).

## Code Conventions

- Rust 2021 edition
- Formatting: `.rustfmt.toml` — Unix newlines, 2021 edition
- License: Apache-2.0 OR BSD-3-Clause (copyright headers on all source files)
- Logging via `log` crate + `env_logger` (controlled by `RUST_LOG` env var)
- `unsafe` blocks include safety comments explaining invariants
