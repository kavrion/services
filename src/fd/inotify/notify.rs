//! Filesystem-change event emission and the no-watcher fast paths.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::super::notify_mask::{
    ATTRIB, CLOSE_WRITE, CREATE, DELETE, MODIFY, MOVE_SELF, MOVED_FROM, MOVED_TO, NotifyMask,
};
use kernel_fs::vfs::S_IFDIR;
use kernel_fs::vfs::S_IFMT as MODE_TYPE_MASK;

use kernel_core::KernelError;

use crate::vfs::InodeIdentity;

use super::super::table::{FD_TABLES, FdObject};
use super::{NotifyInstance, has_active_watches};

/// Relation between a stored descriptor path and the inode it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkState {
    /// The path still resolves to the same inode.
    Linked,
    /// The path no longer exists but its parent directory does.
    Unlinked,
    /// The path was reused by another inode or the parent disappeared.
    Detached,
}

fn next_cookie() -> u32 {
    let cookie = COOKIE.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if cookie == 0 { 1 } else { cookie }
}

static COOKIE: AtomicU32 = AtomicU32::new(0);

/// Fast path for notification producers: return `true` after discarding any
/// deferred cgroup paths when no watch can consume them.
fn no_active_watches() -> bool {
    if has_active_watches() {
        return false;
    }
    let _ = crate::vfs::take_pending_notify_paths();
    true
}

fn live_objects() -> Vec<Arc<NotifyInstance>> {
    let tables = FD_TABLES.lock();
    let mut objects: Vec<Arc<NotifyInstance>> = Vec::new();
    for table in tables.iter().flatten() {
        for slot in table.slots.iter().flatten() {
            let entry = slot.object.lock();
            if let FdObject::Inotify(object) = &*entry
                && !objects.iter().any(|known| Arc::ptr_eq(known, object))
            {
                objects.push(Arc::clone(object));
            }
        }
    }
    objects
}

fn absolute_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    kernel_fs::path::resolve_at("/", path).ok()
}

fn normalized_path(path: &str) -> String {
    match absolute_path(path) {
        Some(absolute) => absolute,
        None => String::from(path),
    }
}

/// Emit a deferred `cgroup.events` change queued while a descriptor lock was
/// held, then clear the queue. The caller must not hold descriptor or VFS
/// locks.
fn flush_pending_paths() {
    if !has_active_watches() {
        let _ = crate::vfs::take_pending_notify_paths();
        return;
    }
    loop {
        let pending = crate::vfs::take_pending_notify_paths();
        if pending.is_empty() {
            return;
        }
        for path in pending {
            if let Ok(identity) = crate::vfs::identity_at(&path, true) {
                send_inode_event(&path, identity, MODIFY);
            }
        }
    }
}

/// Emit `mask` for the inode `identity` at `path`, matching object watches by
/// inode identity and directory watches by the parent directory identity.
fn send_inode_event(path: &str, identity: InodeIdentity, mask: NotifyMask) {
    if mask == 0 || !has_active_watches() {
        return;
    }
    let absolute = normalized_path(path);
    let is_dir = identity.mode & MODE_TYPE_MASK == S_IFDIR;
    let parent = crate::vfs::parent_identity(&absolute).ok();
    let state = match &parent {
        Some((_, _)) => match crate::vfs::identity_at(&absolute, true) {
            Ok(current) if current.key == identity.key => LinkState::Linked,
            Ok(_) => LinkState::Detached,
            Err(KernelError::NotFound) => LinkState::Unlinked,
            Err(_) => LinkState::Detached,
        },
        None => LinkState::Detached,
    };
    let mut queued = false;
    for object in live_objects() {
        queued |= object.deliver_object(identity.key, mask, 0, is_dir);
        if let Some((parent, name)) = &parent
            && state != LinkState::Detached
        {
            queued |= object.deliver_child(
                parent.key,
                name,
                mask,
                0,
                is_dir,
                state == LinkState::Unlinked,
            );
        }
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit a creation event for a new child, plus the directory flag for
/// directories.
///
/// Resolved after the object exists; only directory watches on the parent
/// receive the event, with the child basename in `name`.
pub fn notify_create(path: &str, is_dir: bool) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    let Some(absolute) = absolute_path(path) else {
        return;
    };
    let Ok((parent, name)) = crate::vfs::parent_identity(&absolute) else {
        return;
    };
    let child_is_dir = is_dir
        || crate::vfs::identity_at(&absolute, false)
            .map(|identity| identity.mode & MODE_TYPE_MASK == S_IFDIR)
            .unwrap_or(false);
    let mut queued = false;
    for object in live_objects() {
        queued |= object.deliver_child(parent.key, &name, CREATE, 0, child_is_dir, false);
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit a deletion event for a removed child and self-delete/ignored events for
/// watches on the removed object.
///
/// Both identities are captured before the namespace mutation because the path
/// no longer resolves once the entry is gone.
pub fn notify_delete(parent: Option<InodeIdentity>, target: Option<InodeIdentity>, name: &str) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    if name.is_empty() {
        return;
    }
    let is_dir = target.is_some_and(|identity| identity.mode & MODE_TYPE_MASK == S_IFDIR);
    let mut queued = false;
    for object in live_objects() {
        if let Some(parent) = parent {
            queued |= object.deliver_child(parent.key, name, DELETE, 0, is_dir, false);
        }
        if let Some(target) = target {
            if is_dir || target.nlink <= 1 {
                queued |= object.remove_for_key(target.key, is_dir);
            } else {
                queued |= object.deliver_object(target.key, ATTRIB, 0, is_dir);
            }
        }
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit a matched move-from/move-to pair with one cookie.
///
/// Parent watches receive the named child events; a watch on the moved inode
/// receives a self-move event and keeps following the inode. An overwritten
/// destination inode receives self-delete/ignored events when it differs from
/// the moved inode.
#[allow(clippy::too_many_arguments)]
pub fn notify_move(
    old_parent: Option<InodeIdentity>,
    new_parent: Option<InodeIdentity>,
    old_target: Option<InodeIdentity>,
    old_name: &str,
    new_name: &str,
    replaced: Option<InodeIdentity>,
) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    if let (Some(old), Some(new)) = (old_target, replaced)
        && old.key == new.key
    {
        return;
    }
    let is_dir = old_target.is_some_and(|identity| identity.mode & MODE_TYPE_MASK == S_IFDIR);
    let cookie = next_cookie();
    let mut queued = false;
    for object in live_objects() {
        if let Some(parent) = old_parent
            && !old_name.is_empty()
        {
            queued |= object.deliver_child(parent.key, old_name, MOVED_FROM, cookie, is_dir, false);
        }
        if let Some(parent) = new_parent
            && !new_name.is_empty()
        {
            queued |= object.deliver_child(parent.key, new_name, MOVED_TO, cookie, is_dir, false);
        }
        if let Some(target) = old_target {
            queued |= object.deliver_object(target.key, MOVE_SELF, cookie, is_dir);
        }
        if let Some(replaced) = replaced {
            let replaced_dir = replaced.mode & MODE_TYPE_MASK == S_IFDIR;
            queued |= object.remove_for_key(replaced.key, replaced_dir);
        }
    }
    if queued {
        crate::process::wake_inotify_waiters();
    }
}

/// Emit a modify event for a data change at `path`.
pub fn notify_modify(path: &str) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    let absolute = normalized_path(path);
    if let Ok(identity) = crate::vfs::identity_at(&absolute, true) {
        send_inode_event(&absolute, identity, MODIFY);
    }
}

/// Emit a modify event using an inode identity captured from an open
/// descriptor.
pub fn notify_modify_inode(path: &str, identity: InodeIdentity) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    send_inode_event(path, identity, MODIFY);
}

/// Emit an attribute event for a metadata change at `path`.
pub fn notify_attrib(path: &str) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    let absolute = normalized_path(path);
    if let Ok(identity) = crate::vfs::identity_at(&absolute, true) {
        send_inode_event(&absolute, identity, ATTRIB);
    }
}

/// Emit a close-write event when the last description of a writable open file
/// closes, using the identity captured from the descriptor.
pub fn notify_close_write_inode(path: &str, identity: InodeIdentity) {
    if no_active_watches() {
        return;
    }
    flush_pending_paths();
    send_inode_event(path, identity, CLOSE_WRITE);
}

impl super::NotifyInstance {
    /// Queue unmount/ignored events for every watch on `mount_ids`.
    pub fn notify_unmount(mount_ids: &[u64]) {
        if mount_ids.is_empty() || !has_active_watches() {
            return;
        }
        let mut queued = false;
        for object in live_objects() {
            queued |= object.handle_unmount(mount_ids);
        }
        if queued {
            crate::process::wake_inotify_waiters();
        }
    }
}
