// Copyright 2024 macosvirtiofsd contributors.
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

//! FUSE protocol implementation and macOS passthrough filesystem.
//!
//! Extracted and adapted from libkrun's virtiofs implementation.

#[allow(non_camel_case_types)]
pub mod bindings;
pub mod filesystem;
pub mod fs_utils;
#[allow(clippy::module_inception)]
pub mod fuse;
pub mod linux_errno;
pub mod multikey;
pub mod passthrough;
pub mod server;
