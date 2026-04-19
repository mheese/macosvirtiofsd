// Copyright 2024 macosvirtiofsd contributors.
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

// Suppress warnings for extracted code from libkrun that has unused items.
#![allow(dead_code)]
#![allow(non_snake_case)]

//! macosvirtiofsd - A virtiofs daemon for macOS + QEMU
//!
//! Provides a vhost-user backend that exposes a host directory to a guest VM
//! via the virtio-fs protocol, using QEMU's vhost-user interface.

use clap::Parser;
use log::{info, warn};

mod descriptor_utils;
mod file_traits;
mod fuse;
mod vhost_user_fs;

/// A virtiofs daemon for macOS, providing vhost-user backend for QEMU.
#[derive(Parser, Debug)]
#[command(name = "macosvirtiofsd")]
#[command(about = "Virtio-FS vhost-user device daemon for macOS")]
struct Args {
    /// Path to the vhost-user Unix domain socket.
    #[arg(long)]
    socket_path: String,

    /// Host directory to share with the guest.
    #[arg(long)]
    shared_dir: String,

    /// Filesystem tag (used by guest to mount).
    #[arg(long, default_value = "virtiofs")]
    tag: String,

    /// Cache policy: auto, always, or never.
    #[arg(long, default_value = "auto")]
    cache: String,

    /// Map a trusted guest UID:GID pair to the host process's UID/GID.
    ///
    /// Format: GUEST_UID:GUEST_GID (e.g. 1000:1000)
    ///
    /// When set, filesystem operations from the matching guest identity use direct
    /// host permissions (real chmod, no xattr overrides). Ideal for sharing source
    /// code directories where both host and guest need consistent file permissions.
    #[arg(long, value_name = "GUEST_UID:GUEST_GID")]
    trusted_guest_uidgid_map: Option<String>,
}

/// Parse "UID:GID" string into (uid, gid) tuple.
fn parse_uidgid(s: &str) -> Result<(u32, u32), String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return Err(format!("expected UID:GID format, got '{}'", s));
    }
    let uid = parts[0]
        .parse::<u32>()
        .map_err(|e| format!("invalid UID '{}': {}", parts[0], e))?;
    let gid = parts[1]
        .parse::<u32>()
        .map_err(|e| format!("invalid GID '{}': {}", parts[1], e))?;
    Ok((uid, gid))
}

/// Raise RLIMIT_NOFILE soft limit to the hard limit. macOS ships a very low
/// default soft limit (typically 256); under heavy filesystem use we hold an
/// fd per guest-open handle plus a persistent fd per unlinked-but-still-referenced
/// inode, which exhausts 256 quickly and manifests as EMFILE on unlink.
fn raise_nofile_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: lim is a valid, writable rlimit struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        warn!(
            "getrlimit(RLIMIT_NOFILE) failed: {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    if lim.rlim_cur >= lim.rlim_max {
        info!("RLIMIT_NOFILE soft limit already at max: {}", lim.rlim_cur);
        return;
    }
    let old = lim.rlim_cur;
    lim.rlim_cur = lim.rlim_max;
    // SAFETY: lim is a valid rlimit struct with rlim_cur <= rlim_max.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
        warn!(
            "setrlimit(RLIMIT_NOFILE, {}) failed: {}",
            lim.rlim_max,
            std::io::Error::last_os_error()
        );
        return;
    }
    info!(
        "RLIMIT_NOFILE soft limit raised: {} -> {}",
        old, lim.rlim_cur
    );
}

fn main() {
    env_logger::init();
    let args = Args::parse();

    raise_nofile_limit();

    let trusted_uidgid_map = match &args.trusted_guest_uidgid_map {
        Some(s) => {
            let (guest_uid, guest_gid) = parse_uidgid(s).unwrap_or_else(|e| {
                eprintln!("Error parsing --trusted-guest-uidgid-map: {}", e);
                std::process::exit(1);
            });
            let host_uid = unsafe { libc::getuid() };
            let host_gid = unsafe { libc::getgid() };
            info!(
                "Trusted UID/GID mapping: guest {}:{} -> host {}:{}",
                guest_uid, guest_gid, host_uid, host_gid
            );
            Some((guest_uid, guest_gid, host_uid, host_gid))
        }
        None => None,
    };

    info!(
        "macosvirtiofsd starting: socket={}, shared_dir={}, tag={}, cache={}",
        args.socket_path, args.shared_dir, args.tag, args.cache
    );

    if let Err(e) = vhost_user_fs::run_daemon(
        &args.socket_path,
        &args.shared_dir,
        &args.tag,
        &args.cache,
        trusted_uidgid_map,
    ) {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
