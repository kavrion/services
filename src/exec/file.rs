//! Executable file reads: VFS executable prefix probing and interpreter reads.
//!
//! The neutral service layer owns the file-size bounds and VFS/I/O mechanics.
//! When a file exceeds the heap bound, the registered image format inspects a
//! leading probe and reports how many bytes its loader actually needs, so
//! trailing debug data does not inflate the heap or reject the binary.

use alloc::vec::Vec;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::{Mode, Off, seek};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{File, FileType};

use crate::dynamic;
use crate::exec::image;

/// Upper bound for a VFS executable read into the kernel heap.
///
/// Matches the 256 MiB high main-image window; larger files only need their
/// loadable image prefix up to this bound (trailing non-loaded data after the
/// segments is never read).
const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;
/// Leading file bytes offered to the registered image format when sizing the
/// loadable prefix of a file larger than [`MAX_EXECUTABLE_BYTES`].
const EXECUTABLE_PROBE_BYTES: usize = 64 * 1024;

/// Read the regular executable selected by `sys_execve` from the VFS.
///
/// The path is already resolved inside the current root. Missing, empty and
/// non-regular entries are errors so [`crate::exec::execve`] can fall back to
/// the cpio archive; the empty initramfs placeholders rely on that fallback.
pub(super) fn read_vfs_executable(path: &str) -> KernelResult<Vec<u8>> {
    read_executable_with_limit(path, MAX_EXECUTABLE_BYTES)
}

/// Read an executable honouring `max_bytes` for the loaded image.
///
/// Files up to `max_bytes` are read whole. Larger files (for example a binary
/// with trailing debug data after the loadable segments) are read only up to
/// the prefix reported by the registered image format, as long as that loaded
/// prefix fits the limit. The loader never reads trailing non-loaded data, so
/// skipping the tail keeps userland binaries with debug information executable
/// without inflating the kernel heap or rejecting them.
pub(super) fn read_executable_with_limit(path: &str, max_bytes: u64) -> KernelResult<Vec<u8>> {
    let mut file = crate::vfs::open_file(path, OpenFlags::RDONLY, Mode::new(0))?;
    if file.inode_ref().file_type() != FileType::File {
        return Err(enoexec());
    }
    let full_size = file.inode_ref().size();
    if full_size == 0 {
        return Err(enoexec());
    }
    if full_size <= max_bytes {
        let size = usize::try_from(full_size).map_err(|_| enoexec())?;
        return read_exact_at(&mut file, 0, size);
    }
    if !image::image_format_hook_registered() {
        return Err(KernelError::NotSupported);
    }
    let probe_len =
        usize::try_from(full_size.min(EXECUTABLE_PROBE_BYTES as u64)).map_err(|_| enoexec())?;
    let probe = read_exact_at(&mut file, 0, probe_len)?;
    let needed = image::required_prefix_bytes(&probe, full_size, max_bytes)?.ok_or_else(enoexec)?;
    if needed == 0 || needed > max_bytes || needed > full_size {
        return Err(enoexec());
    }
    let needed = usize::try_from(needed).map_err(|_| enoexec())?;
    read_exact_at(&mut file, 0, needed)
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
    let mut file = crate::vfs::open_file(path, OpenFlags::RDONLY, Mode::new(0))?;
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
