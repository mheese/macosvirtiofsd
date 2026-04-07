// Copyright 2024 macosvirtiofsd contributors.
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

//! Vhost-user backend for virtio-fs, wiring the FUSE server to virtio queues
//! using the vhost-user protocol over a Unix domain socket.
//!
//! Uses the `vhost-user-backend` crate's framework (`VhostUserBackend` trait
//! and `VhostUserDaemon`) to handle the vhost-user protocol and event loop.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use log::{debug, error, info, warn};
use virtio_queue::QueueOwnedT;

use vhost::vhost_user::message::VhostUserProtocolFeatures;
use vhost::vhost_user::Backend;
use vhost_user_backend::{VhostUserBackend, VhostUserDaemon, VringMutex, VringState, VringT};
use virtio_bindings::bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::bindings::virtio_ring::{
    VIRTIO_RING_F_EVENT_IDX, VIRTIO_RING_F_INDIRECT_DESC,
};
use vm_memory::ByteValued;
use vm_memory::{GuestAddressSpace, GuestMemoryAtomic, GuestMemoryLoadGuard, GuestMemoryMmap};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::event::{
    new_event_consumer_and_notifier, EventConsumer, EventFlag, EventNotifier,
};

use crate::descriptor_utils::{Reader, Writer};
use crate::fuse::passthrough::{self, PassthroughFs};
use crate::fuse::server::Server;

type VhostUserFsMemory = GuestMemoryAtomic<GuestMemoryMmap>;

/// Number of queues: 1 hiprio + 1 request.
const NUM_QUEUES: usize = 2;

/// Default virtqueue size.
const QUEUE_SIZE: usize = 1024;

/// The guest queued an available buffer for the high priority queue.
const HIPRIO_QUEUE_EVENT: u16 = 0;
/// The guest queued an available buffer for the request queue.
const REQ_QUEUE_EVENT: u16 = 1;

/// The maximum length of the tag.
pub const MAX_TAG_LEN: usize = 36;

/// Number of request queues (excluding hiprio).
const REQUEST_QUEUES: u32 = 1;

/// Virtio-fs device config space layout.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct VirtioFsConfig {
    tag: [u8; MAX_TAG_LEN],
    num_request_queues: u32,
}

// SAFETY: VirtioFsConfig is a plain data struct with no padding concerns.
unsafe impl ByteValued for VirtioFsConfig {}

impl Default for VirtioFsConfig {
    fn default() -> Self {
        VirtioFsConfig {
            tag: [0u8; MAX_TAG_LEN],
            num_request_queues: 0,
        }
    }
}

/// The vhost-user filesystem backend implementing `VhostUserBackend`.
pub struct VhostUserFsBackend {
    tag: String,
    server: Arc<Server<PassthroughFs>>,
    event_idx: AtomicBool,
    mem: RwLock<Option<VhostUserFsMemory>>,
    exit_consumer: Mutex<Option<EventConsumer>>,
    exit_notifier: Mutex<Option<EventNotifier>>,
}

impl VhostUserFsBackend {
    pub fn new(tag: String, passthrough_cfg: passthrough::Config) -> io::Result<Self> {
        let fs = PassthroughFs::new(passthrough_cfg)?;
        let server = Arc::new(Server::new(fs));

        let (exit_consumer, exit_notifier) =
            new_event_consumer_and_notifier(EventFlag::NONBLOCK | EventFlag::CLOEXEC)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        Ok(VhostUserFsBackend {
            tag,
            server,
            event_idx: AtomicBool::new(false),
            mem: RwLock::new(None),
            exit_consumer: Mutex::new(Some(exit_consumer)),
            exit_notifier: Mutex::new(Some(exit_notifier)),
        })
    }

    fn process_queue(&self, vring_state: &mut VringState<VhostUserFsMemory>) -> io::Result<bool> {
        let mut used_any = false;
        let mem_guard = self.mem.read().unwrap();
        let mem = match mem_guard.as_ref() {
            Some(m) => m.memory(),
            None => {
                warn!("process_queue called with no memory configured");
                return Ok(false);
            }
        };

        let avail_chains: Vec<
            virtio_queue::DescriptorChain<GuestMemoryLoadGuard<GuestMemoryMmap>>,
        > = vring_state
            .get_queue_mut()
            .iter(mem.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "failed to iterate queue"))?
            .collect();

        for chain in avail_chains {
            used_any = true;
            let head_index = chain.head_index();

            let reader = Reader::new(&mem, chain.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("reader: {}", e)))?;
            let writer = Writer::new(&mem, chain)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("writer: {}", e)))?;

            let len = self.server.handle_message(reader, writer).map_err(|e| {
                io::Error::new(io::ErrorKind::Other, format!("handle_message: {}", e))
            })?;

            let used_len: u32 = len.try_into().unwrap_or(0);

            if vring_state.add_used(head_index, used_len).is_err() {
                warn!("Couldn't return used descriptors to the ring");
            }

            let event_idx = self.event_idx.load(Ordering::Relaxed);
            if event_idx {
                match vring_state.needs_notification() {
                    Err(_) => {
                        warn!("Couldn't check if queue needs to be notified");
                        vring_state.signal_used_queue().unwrap();
                    }
                    Ok(needs_notification) => {
                        if needs_notification {
                            vring_state.signal_used_queue().unwrap();
                        }
                    }
                }
            } else {
                vring_state.signal_used_queue().unwrap();
            }
        }

        Ok(used_any)
    }
}

impl VhostUserBackend for VhostUserFsBackend {
    type Bitmap = ();
    type Vring = VringMutex;

    fn num_queues(&self) -> usize {
        NUM_QUEUES
    }

    fn max_queue_size(&self) -> usize {
        QUEUE_SIZE
    }

    fn features(&self) -> u64 {
        1u64 << VIRTIO_F_VERSION_1
            | 1u64 << VIRTIO_RING_F_INDIRECT_DESC
            | 1u64 << VIRTIO_RING_F_EVENT_IDX
            | vhost::vhost_user::message::VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::MQ | VhostUserProtocolFeatures::REPLY_ACK
    }

    fn get_config(&self, offset: u32, size: u32) -> Vec<u8> {
        let mut tag_bytes = [0u8; MAX_TAG_LEN];
        let tag_src = self.tag.as_bytes();
        let copy_len = std::cmp::min(tag_src.len(), MAX_TAG_LEN);
        tag_bytes[..copy_len].copy_from_slice(&tag_src[..copy_len]);

        let config = VirtioFsConfig {
            tag: tag_bytes,
            num_request_queues: REQUEST_QUEUES,
        };

        let config_slice = config.as_slice();
        let config_len = config_slice.len() as u32;

        if offset >= config_len {
            return Vec::new();
        }

        let end = std::cmp::min(offset + size, config_len) as usize;
        config_slice[offset as usize..end].to_vec()
    }

    fn set_event_idx(&self, enabled: bool) {
        self.event_idx.store(enabled, Ordering::Relaxed);
    }

    fn update_memory(&self, mem: VhostUserFsMemory) -> io::Result<()> {
        *self.mem.write().unwrap() = Some(mem);
        Ok(())
    }

    fn set_backend_req_fd(&self, _backend: Backend) {
        // We don't use the backend-to-frontend channel currently.
    }

    fn exit_event(&self, _thread_index: usize) -> Option<(EventConsumer, EventNotifier)> {
        let consumer = self.exit_consumer.lock().unwrap().take();
        let notifier = self.exit_notifier.lock().unwrap().take();
        match (consumer, notifier) {
            (Some(c), Some(n)) => Some((c, n)),
            _ => None,
        }
    }

    fn handle_event(
        &self,
        device_event: u16,
        evset: EventSet,
        vrings: &[VringMutex],
        _thread_id: usize,
    ) -> io::Result<()> {
        if evset != EventSet::IN {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "unexpected event type",
            ));
        }

        let idx = match device_event {
            HIPRIO_QUEUE_EVENT => {
                debug!("HIPRIO_QUEUE_EVENT");
                0
            }
            REQ_QUEUE_EVENT => {
                debug!("REQ_QUEUE_EVENT");
                1
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("unknown device event: {}", device_event),
                ))
            }
        };

        let event_idx = self.event_idx.load(Ordering::Relaxed);
        if event_idx {
            loop {
                vrings[idx].disable_notification().unwrap();
                if let Err(e) = self.process_queue(&mut vrings[idx].get_mut()) {
                    error!("processing vring {}: {}", idx, e);
                }
                if !vrings[idx].enable_notification().unwrap() {
                    break;
                }
            }
        } else {
            self.process_queue(&mut vrings[idx].get_mut())?;
        }

        Ok(())
    }
}

/// Start the vhost-user daemon: listen on a socket, accept a connection,
/// handle the vhost-user protocol, then run the event loop.
pub fn run_daemon(
    socket_path: &str,
    shared_dir: &str,
    tag: &str,
    cache: &str,
    trusted_uidgid_map: Option<(u32, u32, u32, u32)>,
) -> io::Result<()> {
    let cache_policy = match cache {
        "auto" => passthrough::CachePolicy::Auto,
        "always" => passthrough::CachePolicy::Always,
        "never" => passthrough::CachePolicy::Never,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid cache policy: {}", cache),
            ))
        }
    };

    let passthrough_cfg = passthrough::Config {
        root_dir: shared_dir.to_string(),
        cache_policy,
        trusted_uidgid_map,
        ..passthrough::Config::default()
    };

    let backend = Arc::new(VhostUserFsBackend::new(tag.to_string(), passthrough_cfg)?);
    let mem = GuestMemoryAtomic::new(GuestMemoryMmap::new());

    let mut daemon =
        VhostUserDaemon::new(String::from("macosvirtiofsd"), backend, mem).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed to create daemon: {}", e),
            )
        })?;

    info!("Serving on {}", socket_path);

    daemon
        .serve(socket_path)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("daemon error: {}", e)))?;

    info!("Daemon exited cleanly");
    Ok(())
}
