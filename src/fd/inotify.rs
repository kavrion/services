//! Notification objects: filesystem event queues as a readable descriptor.
//!
//! An instance is one open file description shared by every duplicate of its
//! descriptor. It owns a `wd -> watch` table and a bounded event queue. Reads
//! hand queued records to the active ABI encoder, which serializes the wire
//! format and dequeues as many complete records as fit; an empty queue returns
//! `EAGAIN` for non-blocking descriptors and otherwise blocks through
//! `Pending::InotifyRead`.
//!
//! Watches are keyed by the stable inode identity `(filesystem_key, ino)`
//! resolved by [`crate::vfs`], not by path strings. A directory watch reports
//! events for direct children by matching the parent directory identity, so a
//! renamed directory keeps receiving child events; an object watch reports
//! events for the inode itself without a name. The exclude-unlink flag
//! suppresses child events for entries that were already removed from the
//! directory.
//!
//! Lock order: [`FD_TABLES`] is taken to collect the live instances, then each
//! per-file object lock; both are released before the watch/queue locks are
//! taken. Wake-ups run last because they take `PROCESSES -> PENDING`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::notify_mask::{
    CREATE_ONLY, DELETE_SELF, EVENT_SET, EXCLUDE_UNLINK, IGNORED, IS_DIR, MERGE, NO_FOLLOW,
    NotifyMask, ONE_SHOT, ONLY_DIR, OVERFLOW, UNMOUNT,
};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::S_IFDIR;
use kernel_fs::vfs::S_IFMT as MODE_TYPE_MASK;

use crate::vfs::InodeKey;

use super::table::{FdObject, fd_insert, fd_object};

mod notify;
pub use notify::{
    notify_attrib, notify_close_write_inode, notify_create, notify_delete, notify_modify,
    notify_modify_inode, notify_move,
};

/// Size of the neutral fixed record prefix used by the fallback size helper.
pub const NOTIFY_EVENT_HEADER: usize = 16;
/// Compatibility alias for callers that only need the fixed prefix size.
pub const INOTIFY_EVENT_HEADER: usize = NOTIFY_EVENT_HEADER;
/// Maximum number of queued events per descriptor.
pub const INOTIFY_QUEUE_CAPACITY: usize = 256;
/// Event and control bits stored in a watch mask.
const WATCH_EVENT_MASK: NotifyMask = EVENT_SET | UNMOUNT | OVERFLOW | IGNORED;

/// Neutral event record passed to the ABI serializer hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotifyEvent<'a> {
    pub wd: i32,
    pub mask: NotifyMask,
    pub cookie: u32,
    pub name: Option<&'a str>,
}

/// Computes the encoded wire size of one neutral event record.
pub type NotifyEventSize = fn(&NotifyEvent<'_>) -> usize;
/// Encodes one neutral event record into `buffer` and returns its byte length.
pub type NotifyEventEncode = fn(&NotifyEvent<'_>, &mut [u8]) -> usize;

static NOTIFY_EVENT_SIZE: AtomicUsize = AtomicUsize::new(0);
static NOTIFY_EVENT_ENCODE: AtomicUsize = AtomicUsize::new(0);

/// Install the ABI event codec used to serialize queued records.
///
/// Boot composition installs the codec once; replacing it updates subsequent
/// reads and queued-size queries.
pub fn set_notify_codec(size: NotifyEventSize, encode: NotifyEventEncode) {
    NOTIFY_EVENT_ENCODE.store(encode as usize, Ordering::Release);
    NOTIFY_EVENT_SIZE.store(size as usize, Ordering::Release);
}

fn notify_event_size_hook() -> Option<NotifyEventSize> {
    let raw = NOTIFY_EVENT_SIZE.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    // SAFETY: only `set_notify_codec` writes this atomic and it always stores
    // a function pointer with the `NotifyEventSize` signature.
    Some(unsafe { core::mem::transmute::<usize, NotifyEventSize>(raw) })
}

fn notify_event_encode_hook() -> Option<NotifyEventEncode> {
    let raw = NOTIFY_EVENT_ENCODE.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    // SAFETY: only `set_notify_codec` writes this atomic and it always stores
    // a function pointer with the `NotifyEventEncode` signature.
    Some(unsafe { core::mem::transmute::<usize, NotifyEventEncode>(raw) })
}

/// Smallest record size reported by the installed codec, if any.
pub fn minimum_record_size() -> Option<usize> {
    let size = notify_event_size_hook()?;
    Some(size(&NotifyEvent {
        wd: -1,
        mask: 0,
        cookie: 0,
        name: None,
    }))
}

/// One registered watch.
#[derive(Clone, Debug)]
struct NotifyWatch {
    wd: i32,
    key: InodeKey,
    mount_id: u64,
    mask: NotifyMask,
    is_dir: bool,
    excl_unlink: bool,
    oneshot: bool,
}

/// One queued event, serialized on read.
#[derive(Clone, Debug)]
struct QueuedEvent {
    wd: i32,
    mask: NotifyMask,
    cookie: u32,
    name: Option<String>,
}

impl QueuedEvent {
    fn to_event(&self) -> NotifyEvent<'_> {
        NotifyEvent {
            wd: self.wd,
            mask: self.mask,
            cookie: self.cookie,
            name: self.name.as_deref(),
        }
    }
}

/// Bounded event queue with a single overflow marker.
struct EventQueue {
    events: VecDeque<QueuedEvent>,
    overflow: bool,
}

impl EventQueue {
    const fn new() -> Self {
        Self {
            events: VecDeque::new(),
            overflow: false,
        }
    }

    fn push(&mut self, event: QueuedEvent) {
        if self.events.len() >= INOTIFY_QUEUE_CAPACITY {
            if !self.overflow {
                self.events.pop_front();
                self.events.push_back(QueuedEvent {
                    wd: -1,
                    mask: OVERFLOW,
                    cookie: 0,
                    name: None,
                });
                self.overflow = true;
            }
            return;
        }
        self.events.push_back(event);
    }

    fn drained(&mut self) {
        if self.events.is_empty() {
            self.overflow = false;
        }
    }
}

/// Shared notification state.
pub struct NotifyInstance {
    watches: SpinLock<BTreeMap<i32, NotifyWatch>>,
    queue: SpinLock<EventQueue>,
    next_wd: AtomicU32,
    nonblock: AtomicBool,
}

/// Public service name for a notification instance.
pub type Inotify = NotifyInstance;

impl NotifyInstance {
    fn new(nonblock: bool) -> Self {
        LIVE_NOTIFY_OBJECTS.fetch_add(1, Ordering::SeqCst);
        Self {
            watches: SpinLock::new(BTreeMap::new()),
            queue: SpinLock::new(EventQueue::new()),
            next_wd: AtomicU32::new(1),
            nonblock: AtomicBool::new(nonblock),
        }
    }

    /// Whether an empty queue makes reads fail with `EAGAIN`.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open file description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Event bits currently watched for `wd` (host tests).
    #[cfg(test)]
    pub fn watch_mask(&self, wd: i32) -> Option<NotifyMask> {
        self.watches.lock().get(&wd).map(|watch| watch.mask)
    }

    /// `(readable, writable)` readiness used by `poll` and `epoll`.
    pub fn poll(&self) -> (bool, bool) {
        (!self.queue.lock().events.is_empty(), false)
    }

    /// Total encoded bytes currently queued for `read(2)`.
    ///
    /// `ioctl(FIONREAD)` on the descriptor reports this value; Qt's
    /// `QFileSystemWatcher` and `inotifywait` call it before reading events.
    pub fn queued_bytes(&self) -> usize {
        let size_hook = notify_event_size_hook();
        self.queue
            .lock()
            .events
            .iter()
            .map(|event| match size_hook {
                Some(size) => size(&event.to_event()),
                None => fallback_event_len(&event.to_event()),
            })
            .sum()
    }

    fn allocate_wd(&self, watches: &BTreeMap<i32, NotifyWatch>) -> i32 {
        loop {
            let raw = self.next_wd.fetch_add(1, Ordering::Relaxed);
            if raw == 0 || raw > i32::MAX as u32 {
                self.next_wd.store(2, Ordering::Relaxed);
                continue;
            }
            let wd = raw as i32;
            if !watches.contains_key(&wd) {
                return wd;
            }
        }
    }

    /// Register or update a watch for `key`.
    ///
    /// `mask` must select at least one event. An existing watch is merged with
    /// the merge flag, replaced otherwise and reported as `EEXIST` under the
    /// create-only flag; in every case the original `wd` is returned.
    fn add_watch(
        &self,
        key: InodeKey,
        mount_id: u64,
        is_dir: bool,
        mask: NotifyMask,
    ) -> KernelResult<i32> {
        if mask & MERGE != 0 && mask & CREATE_ONLY != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let event_mask = mask & WATCH_EVENT_MASK;
        if event_mask & EVENT_SET == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if mask & ONLY_DIR != 0 && !is_dir {
            return Err(KernelError::NotADirectory);
        }
        let mut watches = self.watches.lock();
        if let Some(watch) = watches.values_mut().find(|watch| watch.key == key) {
            if mask & CREATE_ONLY != 0 {
                return Err(KernelError::AlreadyExists);
            }
            if mask & MERGE != 0 {
                watch.mask |= event_mask;
            } else {
                watch.mask = event_mask;
            }
            watch.is_dir = is_dir;
            watch.mount_id = mount_id;
            watch.oneshot = mask & ONE_SHOT != 0;
            watch.excl_unlink = mask & EXCLUDE_UNLINK != 0;
            return Ok(watch.wd);
        }
        let wd = self.allocate_wd(&watches);
        watches.insert(
            wd,
            NotifyWatch {
                wd,
                key,
                mount_id,
                mask: event_mask,
                is_dir,
                excl_unlink: mask & EXCLUDE_UNLINK != 0,
                oneshot: mask & ONE_SHOT != 0,
            },
        );
        ACTIVE_NOTIFY_WATCHES.fetch_add(1, Ordering::SeqCst);
        Ok(wd)
    }

    /// Remove `wd` and queue its ignored notification.
    fn rm_watch(&self, wd: i32) -> KernelResult<()> {
        let removed = self
            .watches
            .lock()
            .remove(&wd)
            .ok_or(KernelError::InvalidArgument)?;
        ACTIVE_NOTIFY_WATCHES.fetch_sub(1, Ordering::SeqCst);
        let events = alloc::vec![QueuedEvent {
            wd: removed.wd,
            mask: IGNORED,
            cookie: 0,
            name: None,
        }];
        self.push_events(events);
        Ok(())
    }

    fn push_events(&self, events: Vec<QueuedEvent>) -> bool {
        if events.is_empty() {
            return false;
        }
        let mut queue = self.queue.lock();
        for event in events {
            queue.push(event);
        }
        true
    }

    /// Deliver a child event to directory watches keyed by `parent`.
    fn deliver_child(
        &self,
        parent: InodeKey,
        name: &str,
        mask: NotifyMask,
        cookie: u32,
        is_dir: bool,
        unlinked: bool,
    ) -> bool {
        let mut pending = Vec::new();
        let mut removed = Vec::new();
        {
            let mut watches = self.watches.lock();
            for watch in watches.values() {
                if !watch.is_dir || watch.key != parent || (unlinked && watch.excl_unlink) {
                    continue;
                }
                let mut event_mask = mask & watch.mask & EVENT_SET;
                if event_mask == 0 {
                    continue;
                }
                if is_dir {
                    event_mask |= IS_DIR;
                }
                pending.push(QueuedEvent {
                    wd: watch.wd,
                    mask: event_mask,
                    cookie,
                    name: Some(String::from(name)),
                });
                if watch.oneshot {
                    removed.push(watch.wd);
                }
            }
            let mut removed_count = 0usize;
            for wd in &removed {
                if watches.remove(wd).is_some() {
                    removed_count += 1;
                }
            }
            if removed_count != 0 {
                ACTIVE_NOTIFY_WATCHES.fetch_sub(removed_count, Ordering::SeqCst);
            }
        }
        for wd in removed {
            pending.push(QueuedEvent {
                wd,
                mask: IGNORED,
                cookie: 0,
                name: None,
            });
        }
        self.push_events(pending)
    }

    /// Deliver an event about the watched inode itself (no name).
    fn deliver_object(&self, key: InodeKey, mask: NotifyMask, cookie: u32, is_dir: bool) -> bool {
        let mut pending = Vec::new();
        let mut removed = Vec::new();
        {
            let mut watches = self.watches.lock();
            for watch in watches.values() {
                if watch.key != key {
                    continue;
                }
                let mut event_mask = mask & watch.mask & EVENT_SET;
                if event_mask == 0 {
                    continue;
                }
                if is_dir {
                    event_mask |= IS_DIR;
                }
                pending.push(QueuedEvent {
                    wd: watch.wd,
                    mask: event_mask,
                    cookie,
                    name: None,
                });
                if watch.oneshot {
                    removed.push(watch.wd);
                }
            }
            let mut removed_count = 0usize;
            for wd in &removed {
                if watches.remove(wd).is_some() {
                    removed_count += 1;
                }
            }
            if removed_count != 0 {
                ACTIVE_NOTIFY_WATCHES.fetch_sub(removed_count, Ordering::SeqCst);
            }
        }
        for wd in removed {
            pending.push(QueuedEvent {
                wd,
                mask: IGNORED,
                cookie: 0,
                name: None,
            });
        }
        self.push_events(pending)
    }

    /// Destroy every watch on `key` after the object was unlinked/removed.
    ///
    /// The watch receives a self-delete event when requested and always its
    /// final ignored notification.
    fn remove_for_key(&self, key: InodeKey, is_dir: bool) -> bool {
        let mut pending = Vec::new();
        {
            let mut watches = self.watches.lock();
            let wds: Vec<i32> = watches
                .values()
                .filter(|watch| watch.key == key)
                .map(|watch| watch.wd)
                .collect();
            let mut removed_count = 0usize;
            for wd in wds {
                let Some(watch) = watches.remove(&wd) else {
                    continue;
                };
                removed_count += 1;
                let mut mask = DELETE_SELF & watch.mask;
                if mask != 0 {
                    if is_dir {
                        mask |= IS_DIR;
                    }
                    pending.push(QueuedEvent {
                        wd,
                        mask,
                        cookie: 0,
                        name: None,
                    });
                }
                pending.push(QueuedEvent {
                    wd,
                    mask: IGNORED,
                    cookie: 0,
                    name: None,
                });
            }
            if removed_count != 0 {
                ACTIVE_NOTIFY_WATCHES.fetch_sub(removed_count, Ordering::SeqCst);
            }
        }
        self.push_events(pending)
    }

    /// Remove watches on a filesystem that was unmounted.
    fn handle_unmount(&self, mount_ids: &[u64]) -> bool {
        let mut pending = Vec::new();
        {
            let mut watches = self.watches.lock();
            let wds: Vec<i32> = watches
                .values()
                .filter(|watch| mount_ids.contains(&watch.mount_id))
                .map(|watch| watch.wd)
                .collect();
            let mut removed_count = 0usize;
            for wd in wds {
                let Some(watch) = watches.remove(&wd) else {
                    continue;
                };
                removed_count += 1;
                let mut mask = UNMOUNT;
                if watch.is_dir {
                    mask |= IS_DIR;
                }
                pending.push(QueuedEvent {
                    wd,
                    mask,
                    cookie: 0,
                    name: None,
                });
                pending.push(QueuedEvent {
                    wd,
                    mask: IGNORED,
                    cookie: 0,
                    name: None,
                });
            }
            if removed_count != 0 {
                ACTIVE_NOTIFY_WATCHES.fetch_sub(removed_count, Ordering::SeqCst);
            }
        }
        self.push_events(pending)
    }

    /// Serialize as many complete records as fit in `buffer`.
    ///
    /// Without a registered ABI codec the read fails with `NotSupported`. A
    /// buffer that cannot hold the first record is `EINVAL`; an empty queue is
    /// `WouldBlock`. The fixed prefix is validated before the queue so a short
    /// buffer keeps the historical result even when no event is pending.
    pub fn read(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        let Some(size_hook) = notify_event_size_hook() else {
            return Err(KernelError::NotSupported);
        };
        let Some(encode_hook) = notify_event_encode_hook() else {
            return Err(KernelError::NotSupported);
        };
        let minimum = size_hook(&NotifyEvent {
            wd: -1,
            mask: 0,
            cookie: 0,
            name: None,
        });
        if buffer.len() < minimum {
            return Err(KernelError::InvalidArgument);
        }
        let mut queue = self.queue.lock();
        let Some(first) = queue.events.front() else {
            queue.drained();
            return Err(KernelError::WouldBlock);
        };
        if buffer.len() < size_hook(&first.to_event()) {
            return Err(KernelError::InvalidArgument);
        }
        let mut written = 0;
        while let Some(event) = queue.events.front() {
            let required = size_hook(&event.to_event());
            if buffer.len() - written < required {
                break;
            }
            let Some(event) = queue.events.pop_front() else {
                break;
            };
            let event_ref = event.to_event();
            let encoded = encode_hook(&event_ref, &mut buffer[written..written + required]);
            written += encoded.min(required);
        }
        queue.drained();
        Ok(written)
    }
}

impl Drop for NotifyInstance {
    fn drop(&mut self) {
        let remaining = self.watches.lock().len();
        if remaining != 0 {
            ACTIVE_NOTIFY_WATCHES.fetch_sub(remaining, Ordering::SeqCst);
        }
        LIVE_NOTIFY_OBJECTS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl core::fmt::Debug for NotifyInstance {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NotifyInstance").finish_non_exhaustive()
    }
}

fn name_wire_len(name: Option<&str>) -> usize {
    match name {
        Some(name) => (name.len() + 1 + 3) & !3,
        None => 0,
    }
}

fn fallback_event_len(event: &NotifyEvent<'_>) -> usize {
    NOTIFY_EVENT_HEADER + name_wire_len(event.name)
}

#[cfg(test)]
fn test_notify_size(event: &NotifyEvent<'_>) -> usize {
    fallback_event_len(event)
}

#[cfg(test)]
fn test_notify_encode(event: &NotifyEvent<'_>, buffer: &mut [u8]) -> usize {
    let length = test_notify_size(event);
    buffer[..length].fill(0);
    buffer[0..4].copy_from_slice(&event.wd.to_le_bytes());
    buffer[4..8].copy_from_slice(&event.mask.to_le_bytes());
    buffer[8..12].copy_from_slice(&event.cookie.to_le_bytes());
    let name_length = name_wire_len(event.name);
    buffer[12..16].copy_from_slice(&(name_length as u32).to_le_bytes());
    if let Some(name) = event.name {
        buffer[16..16 + name.len()].copy_from_slice(name.as_bytes());
    }
    length
}

#[cfg(test)]
pub(crate) fn install_test_codec() {
    set_notify_codec(test_notify_size, test_notify_encode);
}

/// Live notification objects (`Arc<NotifyInstance>` instances) and watches.
///
/// The object count is maintained by `new`/`Drop`, so descriptor duplication,
/// fork, exec, close-on-exec and bulk close all update it through the `Arc`
/// lifecycle. The watch count gates the filesystem notification fast path:
/// without watches no instance can queue an event.
static LIVE_NOTIFY_OBJECTS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_NOTIFY_WATCHES: AtomicUsize = AtomicUsize::new(0);

/// True when at least one watch exists on any live instance.
pub fn has_active_watches() -> bool {
    ACTIVE_NOTIFY_WATCHES.load(Ordering::Acquire) != 0
}

#[cfg(test)]
pub fn live_counts() -> (usize, usize) {
    (
        LIVE_NOTIFY_OBJECTS.load(Ordering::Acquire),
        ACTIVE_NOTIFY_WATCHES.load(Ordering::Acquire),
    )
}

/// Install a new notification descriptor in `slot`.
pub fn fd_inotify_init(slot: usize, nonblock: bool, cloexec: bool) -> KernelResult<u64> {
    fd_insert(
        slot,
        FdObject::Inotify(Arc::new(NotifyInstance::new(nonblock))),
        cloexec,
    )
}

/// Clone the notification instance behind `fd`, if it is one.
pub fn fd_inotify_object(slot: usize, fd: u64) -> Option<Arc<NotifyInstance>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Inotify(inotify) => Some(Arc::clone(inotify)),
        _ => None,
    }
}

/// Resolve `fd` to a notification instance with the service error mapping.
///
/// A closed descriptor keeps `EBADF`; an open descriptor of another type is
/// `EINVAL`, matching the watch-management calls.
pub fn fd_inotify_state(slot: usize, fd: u64) -> KernelResult<Arc<NotifyInstance>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Inotify(inotify) => Ok(Arc::clone(inotify)),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Add or update a watch on `path`.
///
/// The path is resolved with the `*at` rules (cwd, `AT_FDCWD` and chroot) by
/// the syscall layer. The watch identity comes from the VFS metadata lookup,
/// following a final symlink unless the no-follow flag is set. The only-dir
/// flag requires a directory and the merge/create-only flags control merging
/// with existing watches for the same inode.
pub fn fd_inotify_add_watch(
    slot: usize,
    fd: u64,
    path: &str,
    mask: NotifyMask,
) -> KernelResult<i32> {
    if mask & EVENT_SET == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let inotify = fd_inotify_state(slot, fd)?;
    let absolute = kernel_fs::path::resolve_at("/", path)?;
    let follow = mask & NO_FOLLOW == 0;
    let identity = crate::vfs::identity_at(&absolute, follow)?;
    let is_dir = identity.mode & MODE_TYPE_MASK == S_IFDIR;
    inotify.add_watch(identity.key, identity.mount_id, is_dir, mask)
}

/// Remove `wd` and queue its ignored notification.
pub fn fd_inotify_rm_watch(slot: usize, fd: u64, wd: i32) -> KernelResult<()> {
    let inotify = fd_inotify_state(slot, fd)?;
    inotify.rm_watch(wd)?;
    crate::process::wake_inotify_waiters();
    Ok(())
}
