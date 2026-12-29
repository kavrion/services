//! File-oriented descriptors: memfd, truncate, fallocate and seals.

use alloc::string::String;
use alloc::sync::Arc;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::KernelResult;
use kernel_fs::vfs::{FileType, S_IFREG};

use super::super::table::{
    FdObject, FileObject, SealSet, decode_wire_seals, encode_wire_seals, fd_insert, fd_object,
};

/// Install an anonymous `memfd_create(2)` file in the descriptor table.
///
/// The file is a private tmpfs inode that is never linked into a mount; the
/// descriptor owns the only reference. It supports read/write/seek/truncate
/// like a regular file, which is the surface systemd uses for its serialization
/// memfds. `cloexec` marks the descriptor close-on-exec.
pub fn fd_memfd_alloc(slot: usize, cloexec: bool, allow_sealing: bool) -> KernelResult<u64> {
    let filesystem = kernel_fs::Tmpfs::new();
    let inode = filesystem
        .root()
        .create("memfd", Mode::new(S_IFREG | 0o600))?;
    crate::vfs::assign_new_inode_owner(inode.as_ref())?;
    let file = kernel_fs::vfs::InodeFile::new(inode, OpenFlags::RDWR);
    fd_insert(
        slot,
        FdObject::File(FileObject::new_memfd(
            alloc::boxed::Box::new(file),
            OpenFlags::RDWR.bits(),
            allow_sealing,
        )),
        cloexec,
    )
}

/// Truncate a regular file descriptor to `size` bytes.
///
/// Path-only references are `EBADF`; non-file and non-regular descriptors are
/// `EINVAL`, and read-only descriptors are `EINVAL` (writability is checked on
/// the open descriptor, not re-evaluated against inode mode bits). Permission
/// was enforced at open time, so a descriptor opened writable keeps working
/// after the mode is cleared.
pub fn fd_truncate(slot: usize, fd: u64, size: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let FdObject::File(file) = &*entry else {
        return Err(KernelError::InvalidArgument);
    };
    if file.path_only() {
        return Err(KernelError::BadHandle);
    }
    if file.access_flags() & 0o3 == 0 || file.inode().file_type() != FileType::File {
        return Err(KernelError::InvalidArgument);
    }
    let current = file.inode().size();
    if size > current && file.seals().contains(SealSet::GROW) {
        return Err(KernelError::NotPermitted);
    }
    if size < current && file.seals().contains(SealSet::SHRINK) {
        return Err(KernelError::NotPermitted);
    }
    let result = file.inode().truncate(size);
    let notification = if result.is_ok() && super::super::inotify::has_active_watches() {
        file.path()
            .map(|path| (String::from(path), Arc::clone(file.inode())))
    } else {
        None
    };
    drop(entry);
    if let Some((path, inode)) = notification {
        let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
        super::super::inotify::notify_modify_inode(&path, identity);
    }
    result
}

/// `fallocate(fd, keep_size, offset, len)` for regular VFS files.
///
/// The in-memory filesystems allocate on demand, so without `keep_size` the
/// call only extends the file to `offset + len` with zeroed bytes when that is
/// larger than the current size. With `keep_size` the range is validated
/// without changing the size. Read-only, path-only and non-file descriptors
/// return `EBADF`.
pub fn fd_fallocate(
    slot: usize,
    fd: u64,
    keep_size: bool,
    offset: u64,
    len: u64,
) -> KernelResult<()> {
    let end = offset.checked_add(len).ok_or(KernelError::FileTooLarge)?;
    if end > i64::MAX as u64 {
        return Err(KernelError::FileTooLarge);
    }
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    let FdObject::File(file) = &mut *entry else {
        return Err(KernelError::BadHandle);
    };
    if file.path_only() || file.access_flags() == 0 {
        return Err(KernelError::BadHandle);
    }
    if file.inode().file_type() != FileType::File {
        return Err(KernelError::BadHandle);
    }
    if keep_size {
        return Ok(());
    }
    if end > file.inode().size() {
        file.inode().truncate(end)?;
        let notification = if super::super::inotify::has_active_watches() {
            file.path()
                .map(|path| (String::from(path), Arc::clone(file.inode())))
        } else {
            None
        };
        drop(entry);
        if let Some((path, inode)) = notification {
            let identity = crate::vfs::identity_for_inode(inode.as_ref(), Some(&path));
            super::super::inotify::notify_modify_inode(&path, identity);
        }
    }
    Ok(())
}

/// Add neutral seals to a sealed file descriptor.
pub fn fd_add_seals_set(slot: usize, fd: u64, seals: SealSet) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let mut entry = object.lock();
    match &mut *entry {
        FdObject::File(file) => file.add_seals(seals),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Read the applied neutral seal set of a sealed file descriptor.
pub fn fd_get_seals_set(slot: usize, fd: u64) -> KernelResult<SealSet> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::File(file) => Ok(file.seals()),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Add an ABI-encoded seal mask to a sealed file descriptor.
pub fn fd_add_seals(slot: usize, fd: u64, mask: u32) -> KernelResult<()> {
    let seals = decode_wire_seals(mask)?;
    fd_add_seals_set(slot, fd, seals)
}

/// Read the applied seals and encode them as an ABI wire mask.
pub fn fd_get_seals(slot: usize, fd: u64) -> KernelResult<u32> {
    Ok(encode_wire_seals(fd_get_seals_set(slot, fd)?))
}
