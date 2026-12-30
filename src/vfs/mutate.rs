//! Namespace, entry and metadata mutations plus `open_file`.

use alloc::string::String;

use kernel_core::sync::SpinLock;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kavrion_abi::types::Timespec;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::path;
use kernel_fs::vfs::{
    FileType, InodeFile, InodeMeta, S_IFDIR, S_IFMT, S_IFREG, S_IFSOCK, walk_mount_as,
    walk_mount_nofollow_as,
};

use crate::vfs::namespace::{mount_snapshot_current, with_vfs};
use crate::vfs::path::{
    DEV_LINKS, dev_virtual_path, identity_at, mutable_parent_with, parent_identity,
    target_for_mutation, target_for_mutation_nofollow,
};
use crate::vfs::permissions::{self, AccessIdentity, current_fs_credentials};

/// Remove the file at `path`.
pub fn unlink(path: &str) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    let notify = crate::fd::has_active_watches();
    if let Some((_, Some(_))) = dev_virtual_path(&absolute) {
        let (parent, target) = if notify {
            (
                parent_identity(&absolute)
                    .ok()
                    .map(|(identity, _)| identity),
                identity_at(&absolute, false).ok(),
            )
        } else {
            (None, None)
        };
        let name = match path::split_parent(&absolute) {
            Ok((_, name)) => String::from(name),
            Err(error) => return Err(error),
        };
        if DEV_LINKS.lock().remove(&absolute).is_none() {
            return Err(KernelError::NotFound);
        }
        crate::fd::notify_delete(parent, target, &name);
        return Ok(());
    }
    let (parent, target) = if notify {
        (
            parent_identity(&absolute)
                .ok()
                .map(|(identity, _)| identity),
            identity_at(&absolute, false).ok(),
        )
    } else {
        (None, None)
    };
    let (parent_inode, name) = mutable_parent_with(&absolute, &current_fs_credentials())?;
    let victim = parent_inode.lookup(&name)?;
    permissions::check_delete(parent_inode.as_ref(), victim.as_ref())?;
    parent_inode.unlink(&name)?;
    if victim.file_type() == FileType::Socket {
        crate::net::forget_unix_path(&absolute);
    }
    crate::fd::notify_delete(parent, target, &name);
    Ok(())
}

/// Neutral default mode of a pathname socket node.
pub const DEFAULT_SOCKET_NODE_MODE: Mode = Mode::new(S_IFSOCK | 0o777);

/// Hook supplying the socket-node inode mode policy.
pub type SocketNodeModeHook = fn() -> Mode;

static SOCKET_NODE_MODE_HOOK: SpinLock<Option<SocketNodeModeHook>> = SpinLock::new(None);

/// Install the socket-node mode policy.
pub fn set_socket_node_mode_hook(hook: SocketNodeModeHook) {
    *SOCKET_NODE_MODE_HOOK.lock() = Some(hook);
}

/// Remove the socket-node mode policy and restore [`DEFAULT_SOCKET_NODE_MODE`].
pub fn clear_socket_node_mode_hook() {
    *SOCKET_NODE_MODE_HOOK.lock() = None;
}

/// Current mode used for newly created pathname socket nodes.
pub fn socket_node_mode() -> Mode {
    match *SOCKET_NODE_MODE_HOOK.lock() {
        Some(hook) => hook(),
        None => DEFAULT_SOCKET_NODE_MODE,
    }
}

/// Create a socket inode for a pathname socket bind with an explicit `mode`.
///
/// `path` is the canonical global VFS path already resolved against the
/// caller's root and cwd by the syscall layer. `mode` carries the socket type
/// and permission bits chosen by the caller/ABI policy. The node is owned by
/// the caller's filesystem IDs and reports `AddressInUse` when an entry
/// already exists or `NotFound`/`NotADirectory` for an invalid parent. The
/// parent write/search checks run through the regular node creation path.
pub fn create_socket_node(path: &str, mode: Mode) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    match mknod_inner(path, mode, 0, false) {
        Ok(()) => Ok(()),
        Err(KernelError::AlreadyExists) => Err(KernelError::AddressInUse),
        Err(error) => Err(error),
    }
}

/// Create the directory at `path`.
pub fn mkdir(path: &str, mode: Mode) -> KernelResult<()> {
    let absolute = path::resolve_at("/", path)?;
    if absolute == "/" || crate::vfs::stat_path(&absolute).is_ok() {
        return Err(KernelError::AlreadyExists);
    }
    let creds = current_fs_credentials();
    let (mount, _) = mount_snapshot_current(&absolute)?;
    if mount.flags().contains(MountFlags::RDONLY) {
        return Err(KernelError::ReadOnlyFilesystem);
    }
    let inode = with_vfs(|vfs| vfs.mkdir_as(&absolute, mode, &creds))?;
    permissions::assign_new_owner(inode.as_ref())?;
    drop(inode);
    crate::fd::notify_create(&absolute, true);
    Ok(())
}

/// Create a special node or regular file at `path` with `mknod(2)`.
pub fn mknod(path: &str, mode: Mode, dev: u64) -> KernelResult<()> {
    mknod_inner(path, mode, dev, true)
}

/// Shared `mknod` implementation; `AF_UNIX` bind defers the inotify
/// notification until `listen(2)` so watchers such as SDDM only react once
/// the socket can actually accept connections.
fn mknod_inner(path: &str, mode: Mode, dev: u64, notify: bool) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    let (parent, name) = mutable_parent_with(&absolute, &current_fs_credentials())?;
    permissions::check_mknod_mode(mode.get())?;
    permissions::check_create(parent.as_ref())?;
    let inode = parent.mknod(&name, mode, dev)?;
    permissions::assign_new_owner(inode.as_ref())?;
    if notify {
        crate::fd::notify_create(&absolute, mode.get() & S_IFMT == S_IFDIR);
    }
    Ok(())
}

/// Remove the empty directory at `path`.
pub fn rmdir(path: &str) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    let (parent_ident, target) = if crate::fd::has_active_watches() {
        (
            parent_identity(&absolute)
                .ok()
                .map(|(identity, _)| identity),
            identity_at(&absolute, false).ok(),
        )
    } else {
        (None, None)
    };
    let (parent, name) = mutable_parent_with(&absolute, &current_fs_credentials())?;
    let victim = parent.lookup(&name)?;
    permissions::check_delete(parent.as_ref(), victim.as_ref())?;
    parent.rmdir(&name)?;
    crate::fd::notify_delete(parent_ident, target, &name);
    Ok(())
}

/// Create a symbolic link at `link_path` pointing to `target`.
pub fn symlink(target: &str, link_path: &str) -> KernelResult<()> {
    if target.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", link_path)?;
    if let Some((_, Some(_))) = dev_virtual_path(&absolute) {
        let mut links = DEV_LINKS.lock();
        if links.contains_key(&absolute) {
            return Err(KernelError::AlreadyExists);
        }
        links.insert(absolute.clone(), String::from(target));
        drop(links);
        crate::fd::notify_create(&absolute, false);
        return Ok(());
    }
    let (parent, name) = mutable_parent_with(&absolute, &current_fs_credentials())?;
    permissions::check_create(parent.as_ref())?;
    let inode = parent.symlink(&name, target)?;
    permissions::assign_new_owner(inode.as_ref())?;
    crate::fd::notify_create(&absolute, false);
    Ok(())
}

/// Create a hard link `new_path` to the inode at `old_path`.
pub fn link(old_path: &str, new_path: &str) -> KernelResult<()> {
    let old_absolute = path::resolve_at("/", old_path)?;
    let target = target_for_mutation(&old_absolute)?;
    permissions::check_hard_link(target.as_ref(), Some(&old_absolute))?;
    let new_absolute = path::resolve_at("/", new_path)?;
    let (parent, name) = mutable_parent_with(&new_absolute, &current_fs_credentials())?;
    permissions::check_create(parent.as_ref())?;
    if let (Some(target_fs), Some(parent_fs)) = (target.filesystem_id(), parent.filesystem_id())
        && target_fs != parent_fs
    {
        return Err(KernelError::CrossDeviceLink);
    }
    parent.hard_link(&name, &target)?;
    crate::fd::notify_create(&new_absolute, false);
    Ok(())
}

fn split_child_name(path: &str) -> KernelResult<String> {
    let (_, name) = path::split_parent(path)?;
    Ok(String::from(name))
}

/// Rename `old_path` to `new_path`.
pub fn rename(old_path: &str, new_path: &str) -> KernelResult<()> {
    let old_absolute = path::resolve_at("/", old_path)?;
    let new_absolute = path::resolve_at("/", new_path)?;
    if old_absolute == new_absolute {
        return Ok(());
    }
    let old_virtual = dev_virtual_path(&old_absolute);
    let new_virtual = dev_virtual_path(&new_absolute);
    if matches!(old_virtual, Some((_, Some(_)))) || matches!(new_virtual, Some((_, Some(_)))) {
        let Some((_, Some(_))) = new_virtual else {
            return Err(KernelError::InvalidArgument);
        };
        let (old_parent, new_parent, target, replaced) = if crate::fd::has_active_watches() {
            (
                parent_identity(&old_absolute)
                    .ok()
                    .map(|(identity, _)| identity),
                parent_identity(&new_absolute)
                    .ok()
                    .map(|(identity, _)| identity),
                identity_at(&old_absolute, false).ok(),
                identity_at(&new_absolute, false).ok(),
            )
        } else {
            (None, None, None, None)
        };
        let old_name = split_child_name(&old_absolute)?;
        let new_name = split_child_name(&new_absolute)?;
        let mut links = DEV_LINKS.lock();
        let Some(link_target) = links.remove(&old_absolute) else {
            return Err(KernelError::NotFound);
        };
        links.insert(new_absolute.clone(), link_target);
        drop(links);
        crate::fd::notify_move(
            old_parent, new_parent, target, &old_name, &new_name, replaced,
        );
        return Ok(());
    }
    let notify = crate::fd::has_active_watches();
    let old_target = if notify {
        Some(identity_at(&old_absolute, false)?)
    } else {
        None
    };
    let replaced = if notify {
        identity_at(&new_absolute, false).ok()
    } else {
        None
    };
    let old_parent_ident = if notify {
        parent_identity(&old_absolute)
            .ok()
            .map(|(identity, _)| identity)
    } else {
        None
    };
    let new_parent_ident = if notify {
        parent_identity(&new_absolute)
            .ok()
            .map(|(identity, _)| identity)
    } else {
        None
    };
    let old_name = split_child_name(&old_absolute)?;
    let new_name = split_child_name(&new_absolute)?;
    let creds = current_fs_credentials();
    let (old_parent_inode, old_driver_name) = mutable_parent_with(&old_absolute, &creds)?;
    let (new_parent_inode, new_driver_name) = mutable_parent_with(&new_absolute, &creds)?;
    let old_victim = old_parent_inode.lookup(&old_driver_name)?;
    let replaced_victim = new_parent_inode.lookup(&new_driver_name).ok();
    permissions::check_rename_entry(
        old_parent_inode.as_ref(),
        old_victim.as_ref(),
        new_parent_inode.as_ref(),
        replaced_victim.as_deref(),
    )?;
    old_parent_inode.rename(&old_driver_name, &new_parent_inode, &new_driver_name)?;
    if old_victim.file_type() == FileType::Socket {
        crate::net::rename_unix_path(&old_absolute, &new_absolute);
    }
    crate::fd::notify_move(
        old_parent_ident,
        new_parent_ident,
        old_target,
        &old_name,
        &new_name,
        replaced,
    );
    Ok(())
}

/// Change the permission bits of `path`; the file type bits are preserved.
pub fn chmod(path: &str, mode: Mode) -> KernelResult<()> {
    let inode = target_for_mutation(path)?;
    permissions::check_chmod(inode.as_ref())?;
    inode.set_mode(mode)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Change permission bits without following a final symlink.
pub fn chmod_nofollow(path: &str, mode: Mode) -> KernelResult<()> {
    let inode = target_for_mutation_nofollow(path)?;
    permissions::check_chmod(inode.as_ref())?;
    inode.set_mode(mode)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Change the owner of `path`.
pub fn chown(path: &str, uid: u32, gid: u32) -> KernelResult<()> {
    let inode = target_for_mutation(path)?;
    let new_uid = (uid != inode.uid()).then_some(uid);
    let new_gid = (gid != inode.gid()).then_some(gid);
    permissions::check_chown(inode.as_ref(), new_uid, new_gid)?;
    inode.set_owner(uid, gid)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Change ownership without following a final symlink.
pub fn chown_nofollow(path: &str, uid: u32, gid: u32) -> KernelResult<()> {
    let inode = target_for_mutation_nofollow(path)?;
    let new_uid = (uid != inode.uid()).then_some(uid);
    let new_gid = (gid != inode.gid()).then_some(gid);
    permissions::check_chown(inode.as_ref(), new_uid, new_gid)?;
    inode.set_owner(uid, gid)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Update the access and modification times of `path`.
pub fn set_times(path: &str, atime: Option<Timespec>, mtime: Option<Timespec>) -> KernelResult<()> {
    let change = if atime.is_none() && mtime.is_none() {
        permissions::TimeChange::Omit
    } else {
        permissions::TimeChange::Explicit
    };
    set_times_with_policy(path, atime, mtime, change)
}

/// Update timestamps without following a final symlink.
pub fn set_times_nofollow(
    path: &str,
    atime: Option<Timespec>,
    mtime: Option<Timespec>,
) -> KernelResult<()> {
    let change = if atime.is_none() && mtime.is_none() {
        permissions::TimeChange::Omit
    } else {
        permissions::TimeChange::Explicit
    };
    set_times_nofollow_with_policy(path, atime, mtime, change)
}

pub(crate) fn set_times_with_policy(
    path: &str,
    atime: Option<Timespec>,
    mtime: Option<Timespec>,
    change: permissions::TimeChange,
) -> KernelResult<()> {
    let inode = target_for_mutation(path)?;
    permissions::check_utimes(inode.as_ref(), change)?;
    inode.set_times(atime, mtime)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

pub(crate) fn set_times_nofollow_with_policy(
    path: &str,
    atime: Option<Timespec>,
    mtime: Option<Timespec>,
    change: permissions::TimeChange,
) -> KernelResult<()> {
    let inode = target_for_mutation_nofollow(path)?;
    permissions::check_utimes(inode.as_ref(), change)?;
    inode.set_times(atime, mtime)?;
    crate::fd::notify_attrib(path);
    Ok(())
}

/// Check access mode bits on `path` using real IDs (Linux `access(2)`).
pub fn access_path_mode(path: &str, mode: Mode) -> KernelResult<()> {
    access_path_mode_with_identity(path, mode, AccessIdentity::Real)
}

/// Check access mode bits on `path` with an explicit credential view.
///
/// Resolution follows symlinks and checks directory search permission with the
/// selected real or effective credentials, then applies the POSIX mode bits.
pub(crate) fn access_path_mode_with_identity(
    path: &str,
    mode: Mode,
    identity: AccessIdentity,
) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some(result) = crate::vfs::namespace_magic_meta(&absolute) {
        result?;
        return Ok(());
    }
    if dev_virtual_path(&absolute).is_some() {
        crate::vfs::stat_path(&absolute)?;
        return Ok(());
    }
    let creds = permissions::access_fs_credentials(identity);
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let inode = walk_mount_as(&mount, &normalized, &creds)?;
    permissions::check_access_with(inode.as_ref(), mode.get() & 0o7, &creds)
}

/// Check access mode bits without following a final symlink using real IDs.
pub fn access_path_mode_nofollow(path: &str, mode: Mode) -> KernelResult<()> {
    access_path_mode_nofollow_with_identity(path, mode, AccessIdentity::Real)
}

/// Check access mode bits without following a final symlink using an explicit
/// credential view.
pub(crate) fn access_path_mode_nofollow_with_identity(
    path: &str,
    mode: Mode,
    identity: AccessIdentity,
) -> KernelResult<()> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let absolute = path::resolve_at("/", path)?;
    if let Some(result) = crate::vfs::namespace_magic_meta(&absolute) {
        result?;
        return Ok(());
    }
    if let Some(meta) = crate::vfs::path::dev_virtual_meta(&absolute) {
        let _ = meta;
        return Ok(());
    }
    let creds = permissions::access_fs_credentials(identity);
    let (mount, normalized) = mount_snapshot_current(&absolute)?;
    let inode = walk_mount_nofollow_as(&mount, &normalized, &creds)?;
    permissions::check_access_with(inode.as_ref(), mode.get() & 0o7, &creds)
}

/// Truncate the file at `path` to `size` bytes (`truncate(2)`).
pub fn truncate_path(path: &str, size: u64) -> KernelResult<()> {
    let inode = target_for_mutation(path)?;
    permissions::check_truncate(inode.as_ref())?;
    inode.truncate(size)?;
    crate::fd::notify_modify(path);
    Ok(())
}

/// Check access mode bits on an open descriptor using real IDs.
pub fn access_fd_mode(fd: u64, mode: Mode) -> KernelResult<()> {
    access_fd_mode_with_identity(fd, mode, AccessIdentity::Real)
}

/// Check access mode bits on an open descriptor with an explicit credential
/// view.
pub(crate) fn access_fd_mode_with_identity(
    fd: u64,
    mode: Mode,
    identity: AccessIdentity,
) -> KernelResult<()> {
    let slot = crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0);
    let inode = crate::fd::fd_inode(slot, fd)?;
    let creds = permissions::access_fs_credentials(identity);
    permissions::check_access_with(inode.as_ref(), mode.get() & 0o7, &creds)
}

/// Existence check used by `access` without a mode argument.
pub fn access_path(path: &str) -> KernelResult<()> {
    access_path_mode(path, Mode::new(0))
}

/// Open `path` in the VFS without allocating a descriptor.
pub fn open_file(path: &str, flags: OpenFlags, mode: Mode) -> KernelResult<InodeFile> {
    let access = flags.bits() & 0o3;
    if access == 0o3 {
        return Err(KernelError::InvalidArgument);
    }
    let creds = current_fs_credentials();
    let (mount, absolute) = mount_snapshot_current(path)?;
    let nofollow = flags.contains(OpenFlags::NOFOLLOW);
    let inode_result = if nofollow {
        walk_mount_nofollow_as(&mount, &absolute, &creds)
    } else {
        walk_mount_as(&mount, &absolute, &creds)
    };
    match inode_result {
        Ok(inode) => {
            if nofollow
                && inode.file_type() == FileType::Symlink
                && !flags.contains(OpenFlags::PATH)
            {
                if flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::EXCL) {
                    return Err(KernelError::AlreadyExists);
                }
                return Err(KernelError::SymlinkLoop);
            }
            if mount.flags().contains(MountFlags::NODEV)
                && matches!(
                    inode.file_type(),
                    FileType::CharDevice | FileType::BlockDevice
                )
            {
                return Err(KernelError::PermissionDenied);
            }
            if mount.flags().contains(MountFlags::RDONLY) && access != 0 {
                return Err(KernelError::ReadOnlyFilesystem);
            }
            if flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::EXCL) {
                return Err(KernelError::AlreadyExists);
            }
            if !flags.contains(OpenFlags::PATH) {
                InodeMeta::new(inode.mode(), inode.uid(), inode.gid()).check_open(&creds, flags)?;
            }
            let file = InodeFile::open(inode, flags)?;
            if flags.contains(OpenFlags::TRUNC)
                && access != 0
                && file.inode_ref().mode().get() & S_IFMT == S_IFREG
            {
                file.inode_ref().truncate(0)?;
                crate::fd::notify_modify(&absolute);
            }
            Ok(file)
        }
        Err(error) if flags.contains(OpenFlags::CREAT) && error == KernelError::NotFound => {
            if mount.flags().contains(MountFlags::RDONLY) {
                return Err(KernelError::ReadOnlyFilesystem);
            }
            let inode =
                with_vfs(|vfs| vfs.create_as(&absolute, Mode::new(mode.get() & 0o7777), &creds))?;
            permissions::assign_new_owner(inode.as_ref())?;
            let file = InodeFile::open(inode, flags)?;
            // A freshly created file is already empty; calling `truncate(0)`
            // here would emit an extra metadata mutation and barrier for the
            // common create-with-truncate open.
            crate::fd::notify_create(&absolute, false);
            Ok(file)
        }
        Err(error) => Err(error),
    }
}

/// Open an executable image for kernel reads with path search checks only.
///
/// The returned file bypasses the read permission check because `execve(2)`
/// requires execute permission, not read permission. The caller must check
/// execute permission on the actual opened inode before reading bytes.
pub(crate) fn open_file_for_exec(path: &str) -> KernelResult<InodeFile> {
    if path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let creds = current_fs_credentials();
    let (mount, absolute) = mount_snapshot_current(path)?;
    if mount.flags().contains(MountFlags::NOEXEC) {
        return Err(KernelError::PermissionDenied);
    }
    let inode = walk_mount_as(&mount, &absolute, &creds)?;
    InodeFile::open(inode, OpenFlags::RDONLY)
}
