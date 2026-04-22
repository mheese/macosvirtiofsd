// Copyright The libkrun Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Ported verbatim from libkrun (src/devices/src/virtio/fs/macos/fs_utils.rs).

use std::io;

use super::linux_errno::linux_error;

pub fn ebadf() -> io::Error {
    linux_error(io::Error::from_raw_os_error(libc::EBADF))
}

pub fn einval() -> io::Error {
    linux_error(io::Error::from_raw_os_error(libc::EINVAL))
}
