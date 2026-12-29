//! Dynamic character-device descriptor helpers.
//!
//! The descriptor layer stores the per-open driver object returned by
//! [`kernel_fs::char::CharDevice::open`]. For `/dev/dri/card0` that object is
//! `crate::drm::file::DrmFile`, which owns the GEM/framebuffer handle tables;
//! these helpers only route `ioctl` and `mmap` without knowing the driver.

use alloc::sync::Arc;

use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::DeviceMapping;

use super::table::{FdObject, fd_object};

/// Look up the block device and declared size behind a descriptor.
///
/// Returns `Ok(None)` for non-block descriptors so an ABI layer can continue
/// with its own request dispatch. Request numbers and user-memory copies stay
/// in the ABI personality.
pub fn fd_block_device(
    slot: usize,
    fd: u64,
) -> KernelResult<Option<(Arc<dyn kernel_fs::block::BlockDevice>, u64)>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let result = match &*entry {
        FdObject::File(file) => file
            .inode()
            .block_device()
            .map(|device| (device, file.inode().size())),
        _ => None,
    };
    Ok(result)
}

/// Route an ioctl to a dynamic character device.
///
/// Returns `Ok(None)` when `fd` is not a character descriptor, so the caller
/// can continue with the terminal paths. The descriptor object lock is
/// released before the driver runs; the driver validates `arg` as a user
/// pointer with the syscall copy helpers.
pub fn fd_char_ioctl(slot: usize, fd: u64, request: u32, arg: u64) -> KernelResult<Option<i64>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    let device = match &*entry {
        FdObject::CharDevice(object) => Arc::clone(&object.device),
        _ => return Ok(None),
    };
    drop(entry);
    device.ioctl(request, arg).map(Some)
}

/// Ask a dynamic character device for a mapping behind `fd`.
///
/// Returns `Ok(None)` for descriptors that are not character devices and
/// `ENODEV` when the device exists but does not implement `mmap`. The caller
/// registers the mapping and builds the device VMA.
pub fn fd_char_mmap(
    slot: usize,
    fd: u64,
    offset: u64,
    length: u64,
) -> KernelResult<Option<Arc<dyn DeviceMapping>>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    enum Target {
        Device(Arc<dyn kernel_fs::char::CharDevice>),
        DmaBuf(Arc<dyn super::dma_buf::DmaBufObject>),
    }
    let target = match &*entry {
        FdObject::CharDevice(object) => Target::Device(Arc::clone(&object.device)),
        FdObject::DmaBuf(dma_buf) => Target::DmaBuf(Arc::clone(dma_buf)),
        _ => return Ok(None),
    };
    drop(entry);
    let mapping = match target {
        Target::Device(device) => device.mmap(offset, length)?,
        Target::DmaBuf(dma_buf) => dma_buf.mmap(offset, length)?,
    };
    match mapping {
        Some(mapping) => Ok(Some(mapping)),
        None => Err(KernelError::DeviceNotFound),
    }
}

#[cfg(test)]
mod tests;
