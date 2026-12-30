//! Executable file reads: VFS executable prefix probing and interpreter reads.
//!
//! The neutral service layer owns the file-size bounds and VFS/I/O mechanics.
//! When a file exceeds the heap bound, the registered image format inspects a
//! leading probe and reports how many bytes its loader actually needs, so
//! trailing debug data does not inflate the heap or reject the binary.

use alloc::vec::Vec;

use kavrion_abi::types::{Off, seek};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{File, FileType, InodeRef};

use crate::dynamic;
use crate::exec::image;

/// VFS executable image bytes and the resolved inode they came from.
///
/// Keeping the opened inode lets `execve` derive setuid/setgid and file
/// capability metadata from the same object as the image bytes, avoiding a
/// path re-resolution race between the read and the privilege plan.
pub(super) struct VfsExecutable {
    pub(super) data: Vec<u8>,
    inode: InodeRef,
}

impl VfsExecutable {
    /// The inode whose bytes were read into [`Self::data`].
    pub(super) fn inode(&self) -> &InodeRef {
        &self.inode
    }
}

impl core::fmt::Debug for VfsExecutable {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VfsExecutable")
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Upper bound for a VFS executable read into the kernel heap.
///
/// Matches the 256 MiB high main-image window; larger files only need their
/// loadable image prefix up to this bound (trailing non-loaded data after the
/// segments is never read).
const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;
/// Leading file bytes offered to the registered image format when sizing the
/// loadable prefix of a file larger than [`MAX_EXECUTABLE_BYTES`].
const EXECUTABLE_PROBE_BYTES: usize = 64 * 1024;

/// Load the regular executable selected by `sys_execve` from the VFS.
///
/// Execute permission is checked on the actual opened inode before any bytes
/// are read. The resolved inode is retained with the image bytes so metadata
/// and privilege planning use the same object. Missing, empty and non-regular
/// entries are errors so [`crate::exec::execve`] can fall back to the cpio
/// archive; the empty initramfs placeholders rely on that fallback.
pub(super) fn load_vfs_executable(path: &str) -> KernelResult<VfsExecutable> {
    load_vfs_executable_with_limit(path, MAX_EXECUTABLE_BYTES)
}

/// Read the regular executable selected by `sys_execve` from the VFS.
///
/// Compatibility wrapper returning only the image bytes.
#[cfg(test)]
pub(super) fn read_vfs_executable(path: &str) -> KernelResult<Vec<u8>> {
    Ok(load_vfs_executable(path)?.data)
}

/// Load an executable honouring `max_bytes` for the loaded image.
///
/// Files up to `max_bytes` are read whole. Larger files (for example a binary
/// with trailing debug data after the loadable segments) are read only up to
/// the prefix reported by the registered image format, as long as that loaded
/// prefix fits the limit. The loader never reads trailing non-loaded data, so
/// skipping the tail keeps userland binaries with debug information executable
/// without inflating the kernel heap or rejecting them.
pub(super) fn load_vfs_executable_with_limit(
    path: &str,
    max_bytes: u64,
) -> KernelResult<VfsExecutable> {
    let mut file = crate::vfs::permissions::open_executable(path)?;
    if file.inode_ref().file_type() != FileType::File {
        return Err(enoexec());
    }
    let data = read_image_bytes(&mut file, max_bytes)?;
    Ok(VfsExecutable {
        data,
        inode: file.inode_ref().clone(),
    })
}

/// Read an executable honouring `max_bytes`, returning only its bytes.
#[cfg(test)]
pub(super) fn read_executable_with_limit(path: &str, max_bytes: u64) -> KernelResult<Vec<u8>> {
    Ok(load_vfs_executable_with_limit(path, max_bytes)?.data)
}

fn read_image_bytes(file: &mut kernel_fs::vfs::InodeFile, max_bytes: u64) -> KernelResult<Vec<u8>> {
    let full_size = file.inode_ref().size();
    if full_size == 0 {
        return Err(enoexec());
    }
    if full_size <= max_bytes {
        let size = usize::try_from(full_size).map_err(|_| enoexec())?;
        return read_exact_at(file, 0, size);
    }
    if !image::image_format_hook_registered() {
        return Err(KernelError::NotSupported);
    }
    let probe_len =
        usize::try_from(full_size.min(EXECUTABLE_PROBE_BYTES as u64)).map_err(|_| enoexec())?;
    let probe = read_exact_at(file, 0, probe_len)?;
    let needed = image::required_prefix_bytes(&probe, full_size, max_bytes)?.ok_or_else(enoexec)?;
    if needed == 0 || needed > max_bytes || needed > full_size {
        return Err(enoexec());
    }
    let needed = usize::try_from(needed).map_err(|_| enoexec())?;
    read_exact_at(file, 0, needed)
}

/// Read `len` bytes from `offset`, failing with `ENOEXEC` on a short file.
fn read_exact_at(
    file: &mut kernel_fs::vfs::InodeFile,
    offset: u64,
    len: usize,
) -> KernelResult<Vec<u8>> {
    let offset = i64::try_from(offset).map_err(|_| KernelError::Overflow)?;
    file.seek(Off::new(offset), seek::SET)?;
    let mut image: Vec<u8> = Vec::new();
    image
        .try_reserve_exact(len)
        .map_err(|_| KernelError::NoMemory)?;
    image.resize(len, 0);
    let mut filled = 0;
    while filled < len {
        let count = file.read(&mut image[filled..])?;
        if count == 0 {
            return Err(enoexec());
        }
        filled += count;
    }
    Ok(image)
}

/// Read a complete regular file into a heap buffer.
///
/// The size comes from the inode and the read loop requires a full file, so a
/// truncated or device-backed entry is rejected instead of loading partial
/// bytes.
pub(super) fn read_regular_file(path: &str, max_bytes: u64) -> KernelResult<Vec<u8>> {
    let mut file = crate::vfs::permissions::open_executable(path)?;
    if file.inode_ref().file_type() != FileType::File {
        return Err(enoexec());
    }
    let size = file.inode_ref().size();
    if size == 0 || size > max_bytes {
        return Err(enoexec());
    }
    let size = usize::try_from(size).map_err(|_| enoexec())?;
    read_exact_at(&mut file, 0, size)
}

/// Read a complete regular interpreter into a heap buffer.
pub(super) fn read_interpreter(path: &str) -> KernelResult<Vec<u8>> {
    read_regular_file(path, dynamic::MAX_INTERP_BYTES)
}

/// Map every malformed-image or interpreter error to `ENOEXEC`.
fn enoexec() -> KernelError {
    KernelError::ExecFormatError
}
