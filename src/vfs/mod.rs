//! Kernel VFS state: tmpfs root, mount registry and per-process namespaces.
//!
//! The mount registry lives in [`kernel_fs::Vfs`] behind the initial namespace
//! state. Open files are per-process descriptors managed by [`crate::fd`]; the
//! wrappers are re-exported here so callers keep using `crate::vfs::open` and
//! friends. Lock order is strict:
//!
//! 1. The VFS/namespace lock is taken only to resolve, create or open a path.
//! 2. The VFS guard is dropped before the descriptor table is taken.
//! 3. File operations take the descriptor table and the per-object lock; the
//!    per-inode locks inside `kernel-fs` are always acquired beneath them.
//!
//! [`init`] mounts a small demo tree used by the shell and initializes the
//! console descriptors of process slot 0 so the first user image can run
//! before `process::init` re-installs PID 1's table.
//!
//! The implementation is split by responsibility:
//! - [`state`] holds the global initial namespace, generations and boot setup;
//! - [`namespace`] maps process slots to private mount namespaces;
//! - [`mount`] implements `mount(2)`, `umount2(2)` and the mount drivers;
//! - [`path`] resolves paths, devtmpfs virtual links and inode identities;
//! - [`mutate`] implements local namespace and metadata mutations;
//! - [`permissions`] maps process credentials to `kernel-fs` DAC checks;
//! - [`security`] stores managed privilege xattrs and namespace-magic entries.

mod backing;
mod mount;
mod mutate;
mod namespace;
mod path;
pub mod permissions;
mod security;
mod state;

#[cfg(test)]
mod tests;

pub use crate::fd::{
    FD_MAX, FdObject, FdSlot, access, close, dup, dup_min, dup2, dup3, eventfd, fd_access,
    fd_close, fd_close_all, fd_close_cloexec, fd_copy, fd_dup, fd_dup2, fd_dup3, fd_flock_target,
    fd_flock_unlock, fd_get_cloexec, fd_init, fd_inode, fd_is_console, fd_is_tty, fd_lseek,
    fd_next_dir_entry, fd_open, fd_pipe, fd_pipe_read, fd_pipe_write, fd_read, fd_set_cloexec,
    fd_set_status_flags, fd_stat, fd_status_flags, fd_write, get_cloexec, is_console, is_open,
    is_tty, lseek, next_dir_entry, open, pipe, pipe_read_end, pipe_write_end, read, set_cloexec,
    set_status_flags, stat_fd, status_flags, write,
};

pub use mutate::{
    access_path, access_path_mode, chmod, chmod_nofollow, chown, chown_nofollow,
    clear_socket_node_mode_hook, create_socket_node, link, mkdir, mknod, rename, rmdir,
    set_socket_node_mode_hook, set_times, set_times_nofollow, socket_node_mode, symlink,
    truncate_path, unlink,
};
pub use path::readlink_inode;
pub use path::{inode_at, lstat_path, readlink, stat_path};
pub use state::{Metadata, init, is_detached_mount_path, mount_generation};

pub use mount::{
    MountRequest, UmountRequest, clear_unmount_hook, clear_virtual_mount_hook, mount, mount_9p,
    mount_ext4, mount_ext4_disk, mount_filesystem, mount_persistent_overlay, mount_table,
    mount_table_try, mount_with_data, mount_with_request, set_unmount_hook, set_virtual_mount_hook,
    umount, umount_with_request,
};

pub use mount::{
    attach_detached_tree, covering_mount_id_current, has_nosymfollow_mount, mount_flags_for_path,
    mount_nosuid_for_path, mount_nosymfollow_for_path, open_tree_current, set_mount_attrs,
};
pub use namespace::{
    current_reference, forget as namespace_forget, inherit as namespace_inherit,
    reference_for_slot, setns_current, unshare_current,
};
#[cfg(any(test, feature = "test-support"))]
pub use namespace::{namespace_id_for_slot, reset_namespaces};

#[cfg(test)]
pub use mount::block_device_from_source;
pub use mount::mount_flags_from_attr;
pub use mount::mount_id_of_path;
pub use mount::{
    attach_detached_mount, move_detached_mount, move_mount_path, remove_detached_mount,
    set_mount_flags,
};
pub use mutate::open_file;
pub use mutate::{access_fd_mode, access_path_mode_nofollow};
pub use path::{
    InodeIdentity, InodeKey, apply_devfs_rdev, identity_at, identity_for_inode, metadata_for,
    parent_identity, resolve_root_path, root_relative_global, target_for_mutation,
    target_for_mutation_nofollow,
};
pub use permissions::{
    assign_new_owner as assign_new_inode_owner, check_chmod as check_chmod_inode,
    check_chown as check_chown_inode,
};
pub use security::{
    MagicPathHook, MagicPathResolution, NamespaceTarget, clear_magic_path_hook,
    extend_managed_xattr_list, namespace_magic_link, namespace_magic_meta, namespace_magic_ref,
    read_managed_xattr, remove_managed_xattr, require_setfcap, set_magic_path_hook,
    store_managed_xattr, stored_managed_xattr,
};
#[cfg(any(test, feature = "test-support"))]
pub use state::TEST_LOCK;
#[cfg(any(test, feature = "test-support"))]
pub use state::VFS;
#[cfg(any(test, feature = "test-support"))]
pub use state::mount_readlink_fixture;
pub use state::{
    clear_root_layout_hook, queue_pending_notify_path, set_root_layout_hook,
    take_pending_notify_paths,
};

#[cfg(test)]
use alloc::sync::Arc;
#[cfg(test)]
#[cfg(test)]
use kavrion_abi::flags::OpenFlags;
#[cfg(test)]
use kavrion_abi::types::Mode;
#[cfg(test)]
use kavrion_abi::types::Timespec;
#[cfg(test)]
use kernel_core::{KernelError, KernelResult};
#[cfg(test)]
use kernel_fs::block::BlockDevice;
#[cfg(test)]
use kernel_fs::mount::MountFlags;
#[cfg(test)]
use kernel_fs::vfs::{S_IFCHR, S_IFDIR, S_IFMT, S_IFREG};
