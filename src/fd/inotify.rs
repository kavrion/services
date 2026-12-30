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
//! Live watches are also indexed in a bounded global registry keyed by inode
//! identity, so notifications only touch instances that actually watch the
//! affected inode or parent directory instead of scanning every descriptor
//! table. The registry holds only `Weak` references and entries are removed as
//! watches are removed or instances are dropped.
//!
//! Lock order: notification delivery snapshots matching instances from
//! [`NOTIFY_REGISTRY`] and releases that lock before taking per-instance
//! watch/queue locks. Watch registration and removal take the per-instance
//! watch map first and [`NOTIFY_REGISTRY`] second, so the two locks are never
//! held in opposite order. Wake-ups run last because they take
//! `PROCESSES -> PENDING`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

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

/// Maximum number of queued events per descriptor.
pub const INOTIFY_QUEUE_CAPACITY: usize = 256;
/// Maximum number of live watches per notification instance.
pub const INOTIFY_MAX_WATCHES: usize = 1024;
/// Maximum number of live watches across all notification instances.
pub const INOTIFY_GLOBAL_MAX_WATCHES: usize = 8192;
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

static NOTIFY_EVENT_SIZE: SpinLock<Option<NotifyEventSize>> = SpinLock::new(None);
static NOTIFY_EVENT_ENCODE: SpinLock<Option<NotifyEventEncode>> = SpinLock::new(None);

/// Install the ABI event codec used to serialize queued records.
///
/// Boot composition installs the codec once; replacing it updates subsequent
/// reads and queued-size queries.
pub fn set_notify_codec(size: NotifyEventSize, encode: NotifyEventEncode) {
    *NOTIFY_EVENT_ENCODE.lock() = Some(encode);
    *NOTIFY_EVENT_SIZE.lock() = Some(size);
}

#[cfg(test)]
pub(crate) fn clear_notify_codec() {
    *NOTIFY_EVENT_ENCODE.lock() = None;
    *NOTIFY_EVENT_SIZE.lock() = None;
}

fn notify_event_size_hook() -> Option<NotifyEventSize> {
    *NOTIFY_EVENT_SIZE.lock()
}

fn notify_event_encode_hook() -> Option<NotifyEventEncode> {
    *NOTIFY_EVENT_ENCODE.lock()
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
    mount_id: u64,
    mask: NotifyMask,
    is_dir: bool,
    excl_unlink: bool,
    oneshot: bool,
}

/// One instance reference stored in the global inode-key registry.
#[derive(Clone)]
struct RegisteredWatch {
    id: u64,
    instance: Weak<NotifyInstance>,
}

struct NotifyRegistry {
    keys: BTreeMap<InodeKey, Vec<RegisteredWatch>>,
}

impl NotifyRegistry {
    const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }
}

static NOTIFY_REGISTRY: SpinLock<NotifyRegistry> = SpinLock::new(NotifyRegistry::new());
static NEXT_NOTIFY_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_DIR_WATCHES: AtomicUsize = AtomicUsize::new(0);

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
    id: u64,
    watches: SpinLock<BTreeMap<InodeKey, NotifyWatch>>,
    queue: SpinLock<EventQueue>,
    next_wd: AtomicU32,
    nonblock: AtomicBool,
}

/// Public service name for a notification instance.
pub type Inotify = NotifyInstance;

impl NotifyInstance {
    fn new(nonblock: bool) -> Self {
        LIVE_NOTIFY_OBJECTS.fetch_add(1, Ordering::SeqCst);
        let id = NEXT_NOTIFY_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            id,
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
        self.watches
            .lock()
            .values()
            .find(|watch| watch.wd == wd)
            .map(|watch| watch.mask)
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
        let Some(size_hook) = notify_event_size_hook() else {
            return 0;
        };
        self.queue
            .lock()
            .events
            .iter()
            .map(|event| size_hook(&event.to_event()))
            .sum()
    }

    fn allocate_wd(&self, watches: &BTreeMap<InodeKey, NotifyWatch>) -> i32 {
        loop {
            let raw = self.next_wd.fetch_add(1, Ordering::Relaxed);
            if raw == 0 || raw > i32::MAX as u32 {
                self.next_wd.store(2, Ordering::Relaxed);
                continue;
            }
            let wd = raw as i32;
            if !watches.values().any(|watch| watch.wd == wd) {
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
        self: &Arc<Self>,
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
        if let Some(watch) = watches.get_mut(&key) {
            if mask & CREATE_ONLY != 0 {
                return Err(KernelError::AlreadyExists);
            }
            if mask & MERGE != 0 {
                watch.mask |= event_mask;
            } else {
                watch.mask = event_mask;
            }
            if watch.is_dir != is_dir {
                if is_dir {
                    ACTIVE_DIR_WATCHES.fetch_add(1, Ordering::SeqCst);
                } else {
                    ACTIVE_DIR_WATCHES.fetch_sub(1, Ordering::SeqCst);
                }
            }
            watch.is_dir = is_dir;
            watch.mount_id = mount_id;
            watch.oneshot = mask & ONE_SHOT != 0;
            watch.excl_unlink = mask & EXCLUDE_UNLINK != 0;
            return Ok(watch.wd);
        }
        if watches.len() >= INOTIFY_MAX_WATCHES {
            return Err(KernelError::NoSpaceLeft);
        }
        reserve_global_watch()?;
        if is_dir {
            ACTIVE_DIR_WATCHES.fetch_add(1, Ordering::SeqCst);
        }
        let wd = self.allocate_wd(&watches);
        watches.insert(
            key,
            NotifyWatch {
                wd,
                mount_id,
                mask: event_mask,
                is_dir,
                excl_unlink: mask & EXCLUDE_UNLINK != 0,
                oneshot: mask & ONE_SHOT != 0,
            },
        );
        if let Err(error) = register_key(self.id, key, Arc::downgrade(self)) {
            watches.remove(&key);
            ACTIVE_NOTIFY_WATCHES.fetch_sub(1, Ordering::SeqCst);
            if is_dir {
                ACTIVE_DIR_WATCHES.fetch_sub(1, Ordering::SeqCst);
            }
            return Err(error);
        }
        Ok(wd)
    }

    /// Add a watch on the inode referenced by `target_fd`.
    ///
    /// Linux `inotify_add_watch_fd` passes `/proc/self/fd/N`; resolving that
    /// magic pathname through the VFS would try to follow the synthetic procfs
    /// link. The descriptor already pins the exact inode, so build its identity
    /// directly and apply the same read-permission check.
    pub fn fd_inotify_add_watch_fd(
        slot: usize,
        inotify_fd: u64,
        target_fd: u64,
        mask: NotifyMask,
    ) -> KernelResult<i32> {
        if mask & EVENT_SET == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let inotify = fd_inotify_state(slot, inotify_fd)?;
        let inode = crate::fd::fd_inode(slot, target_fd)?;
        let creds = crate::vfs::permissions::current_fs_credentials();
        crate::vfs::permissions::check_access_with(inode.as_ref(), 4, &creds)?;
        let path = crate::fd::fd_recorded_path(slot, target_fd).ok().flatten();
        let identity = crate::vfs::identity_for_inode(inode.as_ref(), path.as_deref());
        let is_dir = inode.file_type().is_dir();
        inotify.add_watch(identity.key, identity.mount_id, is_dir, mask)
    }

    /// Remove `wd` and queue its ignored notification.
    fn rm_watch(&self, wd: i32) -> KernelResult<()> {
        let removed = {
            let mut watches = self.watches.lock();
            let key = watches
                .iter()
                .find(|(_, watch)| watch.wd == wd)
                .map(|(key, _)| *key);
            let Some(key) = key else {
                return Err(KernelError::InvalidArgument);
            };
            let Some(removed) = watches.remove(&key) else {
                return Err(KernelError::InvalidArgument);
            };
            unregister_key(self.id, key);
            note_watch_removed(removed.is_dir);
            removed
        };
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
        {
            let mut watches = self.watches.lock();
            let Some(watch) = watches.get_mut(&parent) else {
                return false;
            };
            if !watch.is_dir || (unlinked && watch.excl_unlink) {
                return false;
            }
            let mut event_mask = mask & watch.mask & EVENT_SET;
            if event_mask == 0 {
                return false;
            }
            if is_dir {
                event_mask |= IS_DIR;
            }
            let wd = watch.wd;
            let oneshot = watch.oneshot;
            pending.push(QueuedEvent {
                wd,
                mask: event_mask,
                cookie,
                name: Some(String::from(name)),
            });
            if oneshot && let Some(removed) = watches.remove(&parent) {
                unregister_key(self.id, parent);
                note_watch_removed(removed.is_dir);
                pending.push(QueuedEvent {
                    wd,
                    mask: IGNORED,
                    cookie: 0,
                    name: None,
                });
            }
        }
        self.push_events(pending)
    }

    /// Deliver an event about the watched inode itself (no name).
    fn deliver_object(&self, key: InodeKey, mask: NotifyMask, cookie: u32, is_dir: bool) -> bool {
        let mut pending = Vec::new();
        {
            let mut watches = self.watches.lock();
            let Some(watch) = watches.get_mut(&key) else {
                return false;
            };
            let mut event_mask = mask & watch.mask & EVENT_SET;
            if event_mask == 0 {
                return false;
            }
            if is_dir {
                event_mask |= IS_DIR;
            }
            let wd = watch.wd;
            let oneshot = watch.oneshot;
            pending.push(QueuedEvent {
                wd,
                mask: event_mask,
                cookie,
                name: None,
            });
            if oneshot && let Some(removed) = watches.remove(&key) {
                unregister_key(self.id, key);
                note_watch_removed(removed.is_dir);
                pending.push(QueuedEvent {
                    wd,
                    mask: IGNORED,
                    cookie: 0,
                    name: None,
                });
            }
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
            if let Some(watch) = watches.remove(&key) {
                unregister_key(self.id, key);
                note_watch_removed(watch.is_dir);
                let wd = watch.wd;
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
        }
        self.push_events(pending)
    }

    /// Remove watches on a filesystem that was unmounted.
    fn handle_unmount(&self, mount_ids: &[u64]) -> bool {
        let mut pending = Vec::new();
        {
            let mut watches = self.watches.lock();
            let keys: Vec<InodeKey> = watches
                .iter()
                .filter(|(_, watch)| mount_ids.contains(&watch.mount_id))
                .map(|(key, _)| *key)
                .collect();
            for key in keys {
                let Some(watch) = watches.remove(&key) else {
                    continue;
                };
                unregister_key(self.id, key);
                note_watch_removed(watch.is_dir);
                let wd = watch.wd;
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
        }
        self.push_events(pending)
    }

    /// Serialize as many complete records as fit in `buffer`.
    ///
    /// Without a registered ABI codec the read fails with `NotSupported`. A
    /// buffer that cannot hold the first record is `EINVAL`; an empty queue is
    /// `WouldBlock`. The minimum record size is validated before the queue so a
    /// short buffer keeps the historical result even when no event is pending.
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
        let (remaining, dir_count) = {
            let mut watches = self.watches.lock();
            let remaining = watches.len();
            let dir_count = watches.values().filter(|watch| watch.is_dir).count();
            watches.clear();
            (remaining, dir_count)
        };
        if remaining != 0 {
            ACTIVE_NOTIFY_WATCHES.fetch_sub(remaining, Ordering::SeqCst);
        }
        if dir_count != 0 {
            ACTIVE_DIR_WATCHES.fetch_sub(dir_count, Ordering::SeqCst);
        }
        unregister_instance(self.id);
        LIVE_NOTIFY_OBJECTS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl core::fmt::Debug for NotifyInstance {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NotifyInstance").finish_non_exhaustive()
    }
}

/// Live notification objects (`Arc<NotifyInstance>` instances) and watches.
///
/// The object count is maintained by `new`/`Drop`, so descriptor duplication,
/// fork, exec, close-on-exec and bulk close all update it through the `Arc`
/// lifecycle. The watch count gates the filesystem notification fast path:
/// without watches no instance can queue an event.
static LIVE_NOTIFY_OBJECTS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_NOTIFY_WATCHES: AtomicUsize = AtomicUsize::new(0);

fn note_watch_removed(is_dir: bool) {
    ACTIVE_NOTIFY_WATCHES.fetch_sub(1, Ordering::SeqCst);
    if is_dir {
        ACTIVE_DIR_WATCHES.fetch_sub(1, Ordering::SeqCst);
    }
}

fn register_key(id: u64, key: InodeKey, instance: Weak<NotifyInstance>) -> KernelResult<()> {
    let mut registry = NOTIFY_REGISTRY.lock();
    let entries = registry.keys.entry(key).or_default();
    if entries.iter().any(|entry| entry.id == id) {
        return Ok(());
    }
    entries.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
    entries.push(RegisteredWatch { id, instance });
    Ok(())
}

fn unregister_key(id: u64, key: InodeKey) {
    let mut registry = NOTIFY_REGISTRY.lock();
    let mut remove_key = false;
    if let Some(entries) = registry.keys.get_mut(&key) {
        if let Some(index) = entries.iter().position(|entry| entry.id == id) {
            entries.swap_remove(index);
        }
        remove_key = entries.is_empty();
    }
    if remove_key {
        registry.keys.remove(&key);
    }
}

fn unregister_instance(id: u64) {
    let mut registry = NOTIFY_REGISTRY.lock();
    registry.keys.retain(|_, entries| {
        entries.retain(|entry| entry.id != id);
        !entries.is_empty()
    });
}

/// Small inline snapshot of matching watcher instances.
///
/// Most keys are watched by a single instance, so matching delivery avoids a
/// heap allocation entirely for up to four instances.
pub(super) struct WatcherSnapshot {
    inline: [Option<Arc<NotifyInstance>>; 4],
    overflow: Vec<Arc<NotifyInstance>>,
}

impl WatcherSnapshot {
    const fn new() -> Self {
        Self {
            inline: [const { None }; 4],
            overflow: Vec::new(),
        }
    }

    fn push(&mut self, instance: Arc<NotifyInstance>) {
        if let Some(slot) = self.inline.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(instance);
        } else {
            self.overflow.push(instance);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.inline.iter().all(Option::is_none) && self.overflow.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Arc<NotifyInstance>> {
        self.inline
            .iter()
            .filter_map(Option::as_ref)
            .chain(self.overflow.iter())
    }
}

/// Upgrade the live instances that currently watch `key`.
///
/// The common no-match path returns an empty snapshot without allocating.
pub(super) fn watchers_for_key(key: InodeKey) -> WatcherSnapshot {
    let mut watchers = WatcherSnapshot::new();
    if !has_active_watches() {
        return watchers;
    }
    let mut registry = NOTIFY_REGISTRY.lock();
    let mut remove_key = false;
    if let Some(entries) = registry.keys.get_mut(&key) {
        entries.retain(|entry| {
            if let Some(instance) = entry.instance.upgrade() {
                watchers.push(instance);
                true
            } else {
                false
            }
        });
        remove_key = entries.is_empty();
    }
    if remove_key {
        registry.keys.remove(&key);
    }
    watchers
}

/// Snapshot every live instance with at least one watch (used for unmount).
fn registered_instances() -> Vec<Arc<NotifyInstance>> {
    let mut instances = Vec::new();
    if !has_active_watches() {
        return instances;
    }
    let mut registry = NOTIFY_REGISTRY.lock();
    registry.keys.retain(|_, entries| {
        entries.retain(|entry| {
            if let Some(instance) = entry.instance.upgrade() {
                if !instances
                    .iter()
                    .any(|known: &Arc<NotifyInstance>| known.id == instance.id)
                {
                    instances.push(instance);
                }
                true
            } else {
                false
            }
        });
        !entries.is_empty()
    });
    instances
}

/// True when at least one watched inode is a directory.
pub(super) fn has_dir_watches() -> bool {
    ACTIVE_DIR_WATCHES.load(Ordering::Acquire) != 0
}

fn reserve_global_watch() -> KernelResult<()> {
    let mut current = ACTIVE_NOTIFY_WATCHES.load(Ordering::SeqCst);
    loop {
        if current >= INOTIFY_GLOBAL_MAX_WATCHES {
            return Err(KernelError::NoSpaceLeft);
        }
        match ACTIVE_NOTIFY_WATCHES.compare_exchange_weak(
            current,
            current + 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return Ok(()),
            Err(actual) => current = actual,
        }
    }
}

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

#[cfg(test)]
pub(crate) fn registry_key_count() -> usize {
    NOTIFY_REGISTRY.lock().keys.len()
}

#[cfg(test)]
pub(crate) fn active_dir_watch_count() -> usize {
    ACTIVE_DIR_WATCHES.load(Ordering::Acquire)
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
    let identity = crate::vfs::permissions::resolve_inotify_watch(&absolute, follow)?;
    let is_dir = identity.mode & MODE_TYPE_MASK == S_IFDIR;
    inotify.add_watch(identity.key, identity.mount_id, is_dir, mask)
}

/// Add a watch on the inode referenced by `target_fd`.
///
/// Linux `inotify_add_watch_fd` passes `/proc/self/fd/N`; resolving that
/// magic pathname through the VFS would try to follow the synthetic procfs
/// link. The descriptor already pins the exact inode, so build its identity
/// directly and apply the same read-permission check.
pub fn fd_inotify_add_watch_fd(
    slot: usize,
    inotify_fd: u64,
    target_fd: u64,
    mask: NotifyMask,
) -> KernelResult<i32> {
    if mask & EVENT_SET == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let inotify = fd_inotify_state(slot, inotify_fd)?;
    let inode = crate::fd::fd_inode(slot, target_fd)?;
    let creds = crate::vfs::permissions::current_fs_credentials();
    crate::vfs::permissions::check_access_with(inode.as_ref(), 4, &creds)?;
    let path = crate::fd::fd_recorded_path(slot, target_fd).ok().flatten();
    let identity = crate::vfs::identity_for_inode(inode.as_ref(), path.as_deref());
    let is_dir = inode.file_type().is_dir();
    inotify.add_watch(identity.key, identity.mount_id, is_dir, mask)
}

/// Remove `wd` and queue its ignored notification.
pub fn fd_inotify_rm_watch(slot: usize, fd: u64, wd: i32) -> KernelResult<()> {
    let inotify = fd_inotify_state(slot, fd)?;
    inotify.rm_watch(wd)?;
    crate::process::wake_inotify_waiters();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_notify_size(_event: &NotifyEvent<'_>) -> usize {
        16
    }

    fn test_notify_encode(event: &NotifyEvent<'_>, buffer: &mut [u8]) -> usize {
        buffer[..4].copy_from_slice(&event.wd.to_le_bytes());
        16
    }

    #[test]
    fn notify_codec_hooks_set_clear_and_fallback() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let previous_size = *NOTIFY_EVENT_SIZE.lock();
        let previous_encode = *NOTIFY_EVENT_ENCODE.lock();
        clear_notify_codec();

        assert!(notify_event_size_hook().is_none());
        assert!(notify_event_encode_hook().is_none());
        assert_eq!(minimum_record_size(), None);
        let instance = NotifyInstance::new(false);
        assert_eq!(instance.queued_bytes(), 0);
        assert_eq!(
            instance.read(&mut [0u8; 16]),
            Err(KernelError::NotSupported)
        );

        set_notify_codec(test_notify_size, test_notify_encode);
        assert_eq!(minimum_record_size(), Some(16));
        let encode = notify_event_encode_hook().unwrap();
        let mut buffer = [0u8; 16];
        let event = NotifyEvent {
            wd: 42,
            mask: 0,
            cookie: 0,
            name: None,
        };
        assert_eq!(encode(&event, &mut buffer), 16);
        assert_eq!(i32::from_le_bytes(buffer[..4].try_into().unwrap()), 42);
        assert_eq!(instance.read(&mut [0u8; 16]), Err(KernelError::WouldBlock));

        clear_notify_codec();
        assert!(notify_event_size_hook().is_none());
        assert!(notify_event_encode_hook().is_none());
        assert_eq!(minimum_record_size(), None);
        assert_eq!(
            instance.read(&mut [0u8; 16]),
            Err(KernelError::NotSupported)
        );

        *NOTIFY_EVENT_SIZE.lock() = previous_size;
        *NOTIFY_EVENT_ENCODE.lock() = previous_encode;
    }
}
