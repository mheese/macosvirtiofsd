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
use log::info;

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
}

fn main() {
    env_logger::init();
    let args = Args::parse();

    info!(
        "macosvirtiofsd starting: socket={}, shared_dir={}, tag={}, cache={}",
        args.socket_path, args.shared_dir, args.tag, args.cache
    );

    if let Err(e) =
        vhost_user_fs::run_daemon(&args.socket_path, &args.shared_dir, &args.tag, &args.cache)
    {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
