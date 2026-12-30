//! Program break, anonymous high mappings and VMA bookkeeping.
//!
//! The low window keeps the byte-granular `brk`. Anonymous `mmap` lives in the
//! high user region, is tracked by the per-process [`VmaTable`] and grows down
//! from the reserve below the future dynamic stack. `munmap` and `mprotect`
//! update both the page tables and the VMA table for high mappings; ranges in
//! the low window keep their previous successful no-op behavior.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use kernel_core::sync::SpinLock;

use kavrion_abi::flags::OpenFlags;
use kernel_core::arch::USER_BASE;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::paging::IdentityPageMemory;
use kernel_core::user_space::{self, USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::DeviceMapping;
use kernel_fs::vfs::{FileType, InodeRef};

use crate::user::{USER_HIGH_MMAP_FLOOR, USER_HIGH_MMAP_TOP, USER_STACK_BOTTOM, page_align_up};

use super::limits::Resource;
use super::mm_device::{DeviceMapGuard, materialize_device};
use super::table::{INIT_OK, PROCESSES, mapping_target, resource_index};
pub use super::vma::page_flags;
use super::vma::{
    Vma, VmaKind, VmaTable, allows_write_execute, allows_write_execute_for, file_sharing_policy,
    materialize_file, release_vma, with_table,
};

mod cow;
mod fault;
#[cfg(test)]
mod file_access_tests;
mod fork_pins;
mod madvise;
pub mod memory;
mod mremap;

use memory::{MapFlags, Protection};

pub use cow::unmap_user_range_cow;
pub use cow::{clone_address_space_cow, destroy_address_space_cow, release_root_for_exec};

#[cfg(test)]
pub use fault::fault_in_for_test;
#[cfg(not(any(test, feature = "test-support")))]
pub use fault::fault_in_user_range;
pub use fault::{fault_in_user_range_try, handle_page_fault};
pub use madvise::madvise_drop;
#[cfg(test)]
pub use madvise::madvise_for_test;

pub use fork_pins::{pin_forked_file_pages, unpin_forked_file_pages};

pub const PAGE: u64 = PAGE_SIZE as u64;
/// Serializes address-space mutations that update both page tables and the
/// VMA table. Threads of one process can call mmap/munmap/mprotect
/// concurrently; keeping the whole operation atomic prevents a placement from
/// materializing frames for a range that another thread just removed.
pub static MEM_LOCK: SpinLock<()> = SpinLock::new(());

#[cfg(not(any(test, feature = "test-support")))]
static MMAP_DIAG_LOGS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(not(any(test, feature = "test-support")))]
#[allow(clippy::too_many_arguments)]
fn mmap_diag_failure(
    stage: &str,
    address: u64,
    length: u64,
    protection: Protection,
    flags: MapFlags,
    vmas: usize,
    mapped: Option<u64>,
    limit: u64,
) {
    use kernel_core::console::Console;

    if MMAP_DIAG_LOGS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 16 {
        return;
    }
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: mmap fail stage=");
    console.write_str(stage);
    console.write_str(" pid=");
    console.write_u64(crate::process::current_pid());
    console.write_str(" addr=");
    console.write_hex(address);
    console.write_str(" len=");
    console.write_hex(length);
    console.write_str(" prot=");
    console.write_hex(u64::from(protection.bits()));
    console.write_str(" flags=");
    console.write_str(if flags.anonymous { "anon" } else { "file" });
    console.write_str(if flags.shared { " shared" } else { " private" });
    if flags.fixed {
        console.write_str(" fixed");
    }
    if flags.lazy {
        console.write_str(" lazy");
    }
    console.write_str(" vmas=");
    console.write_u64(vmas as u64);
    if let Some(mapped) = mapped {
        console.write_str(" mapped=");
        console.write_hex(mapped);
    }
    console.write_str(" limit=");
    console.write_hex(limit);
    console.write_str("\n");
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
fn mmap_diag_failure(
    _stage: &str,
    _address: u64,
    _length: u64,
    _protection: Protection,
    _flags: MapFlags,
    _vmas: usize,
    _mapped: Option<u64>,
    _limit: u64,
) {
}

/// Drop cached user translations; host tests have no installed user CR3.
fn flush_user_tlb(start: u64, end: u64) {
    #[cfg(not(any(test, feature = "test-support")))]
    user_space::flush_tlb_range(start, end);
    #[cfg(any(test, feature = "test-support"))]
    let _ = (start, end);
}

/// Highest break that still leaves one guard page below the mmap region.
pub fn brk_limit(mmap_base: u64) -> u64 {
    mmap_base.saturating_sub(PAGE_SIZE as u64)
}

/// Address for a new anonymous mapping, or `None` when it does not fit.
///
/// The low region grows downward from `mmap_base` and must keep one guard page
/// above the current break and stay at or above [`USER_BASE`].
#[cfg(test)]
pub fn mmap_placement(brk: u64, mmap_base: u64, len: u64) -> Option<u64> {
    let len = page_align_up(len).filter(|len| *len != 0)?;
    let address = mmap_base.checked_sub(len)?;
    let floor = brk.checked_add(PAGE_SIZE as u64)?;
    (address >= USER_BASE && address >= floor).then_some(address)
}

/// Page range released when the break shrinks from `current` to `new`.
///
/// Only pages fully above the new break are unmapped; a partial page that still
/// holds bytes below the break stays mapped.
fn brk_shrink_range(current: u64, new: u64) -> Option<(u64, u64)> {
    if new >= current {
        return None;
    }
    let start = page_align_up(new)?;
    let end = page_align_up(current)?;
    (start < end).then_some((start, end))
}

#[cfg(test)]
pub fn brk_shrink_range_for_test(current: u64, new: u64) -> Option<(u64, u64)> {
    brk_shrink_range(current, new)
}

/// Adjust the program break of the running process.
///
/// `0` reports the current break. Growing maps zeroed anonymous pages up to
/// the new value; a request at or beyond the guard page below the mmap region
/// fails by returning the current break, Linux-style. Shrinking unmaps and
/// releases the pages completely above the new break, preserving the partial
/// page that still holds bytes below it.
pub fn brk(new: u64) -> KernelResult<u64> {
    if !INIT_OK.load(Ordering::Acquire) {
        return if new == 0 {
            Ok(USER_BASE)
        } else {
            Err(KernelError::WouldBlock)
        };
    }

    let external_data = super::limits::limit_of_pid(crate::process::current_pid(), Resource::Data)
        .map_or(u64::MAX, |limit| limit.current);
    let mut table = PROCESSES.lock();
    let index = resource_index(&table).ok_or(KernelError::WouldBlock)?;
    let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    let current = process.brk;
    if new == 0 {
        return Ok(current);
    }
    if new > brk_limit(process.mmap_base) {
        return Ok(current);
    }
    if new > current {
        let data_limit = process.limits[Resource::Data.index()]
            .current
            .min(external_data);
        if data_limit != u64::MAX {
            let used = new.saturating_sub(USER_BASE);
            if used > data_limit {
                return Ok(current);
            }
        }
        let start = page_align_up(current).ok_or(KernelError::InvalidArgument)?;
        let end = page_align_up(new).ok_or(KernelError::InvalidArgument)?;
        if start < end && crate::user::map_anon(process.root, start, end).is_none() {
            return Ok(current);
        }
    } else if let Some((start, end)) = brk_shrink_range(current, new) {
        let root = process.root;
        unmap_user_range_cow(root, start, end)?;
        flush_user_tlb(start, end);
    }
    process.brk = new;
    Ok(new)
}

fn validate_mmap(
    address: u64,
    length: u64,
    protection: Protection,
    flags: MapFlags,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    if length == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let protection = protection.validate()?;
    let flags = flags.validate()?;
    let anonymous = flags.anonymous;
    let shared = flags.shared;
    let kind = if anonymous {
        VmaKind::Anon
    } else {
        VmaKind::File
    };
    if protection.write_execute() && !allows_write_execute_for(kind, shared) {
        return Err(KernelError::InvalidArgument);
    }
    if anonymous {
        if offset != 0 {
            return Err(KernelError::InvalidArgument);
        }
    } else {
        if !offset.is_multiple_of(PAGE) {
            return Err(KernelError::InvalidArgument);
        }
        if fd < 0 {
            return Err(KernelError::BadHandle);
        }
    }
    let length = page_align_up(length).ok_or(KernelError::InvalidArgument)?;
    if length == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if flags.fixed {
        let end = address
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        if !address.is_multiple_of(PAGE) || address < USER_HIGH_BASE || end > USER_HIGH_LIMIT {
            return Err(KernelError::InvalidArgument);
        }
    }
    Ok(length)
}

/// Descriptor-derived access permissions for a file-backed mapping.
struct FileMappingAccess {
    inode: InodeRef,
    readable: bool,
    writable: bool,
}

/// Resolve the inode and access mode of a file descriptor for `mmap`.
///
/// The lookup and the access-mode read happen under the same descriptor object
/// lock, so a concurrent `dup2`/close cannot swap the descriptor between the
/// two checks. `O_PATH` descriptors are rejected with `BadHandle` (`EBADF`);
/// non-file objects keep the historical `InvalidArgument`.
fn file_mapping_access(slot: usize, fd: i64) -> KernelResult<FileMappingAccess> {
    let Ok(fd) = u64::try_from(fd) else {
        return Err(KernelError::BadHandle);
    };
    let object = crate::fd::fd_object(slot, fd)?;
    let entry = object.lock();
    let crate::fd::FdObject::File(file) = &*entry else {
        return Err(KernelError::InvalidArgument);
    };
    if file.path_only() {
        return Err(KernelError::BadHandle);
    }
    let access = file.access_flags() & 0o3;
    let readable = access == OpenFlags::RDONLY.bits() || access == OpenFlags::RDWR.bits();
    let writable = access == OpenFlags::WRONLY.bits() || access == OpenFlags::RDWR.bits();
    let inode = Arc::clone(file.inode());
    drop(entry);
    Ok(FileMappingAccess {
        inode,
        readable,
        writable,
    })
}

/// `mmap(address, length, protection, flags, fd, offset)`.
///
/// Anonymous, file and device mappings live in the high user region. The
/// address is a hint unless [`MapFlags::fixed`] is set; high mappings grow
/// down from [`USER_HIGH_MMAP_TOP`] and never cross the low window or the
/// future dynamic stack. [`Protection::NONE`] creates the VMA without frames;
/// a later `mprotect` materializes the pages. Read-only mappings of immutable
/// files and shared mappings of `shared_writable` inodes share the page cache
/// through pinned PTEs; private writable mappings keep private copies. File
/// mappings require a readable descriptor regardless of the requested
/// protection (`EACCES` when the open mode lacks read; `O_PATH` returns
/// `EBADF`). Shared writable file mappings are `EINVAL` unless the inode reports
/// `kernel_fs::vfs::Inode::shared_writable`, and require a descriptor opened
/// for writing (`EACCES` otherwise). Writability plus execution is delegated
/// to the installed `process::vma` mapping policy; the neutral service default
/// rejects it for every backing kind.
///
/// A character-device descriptor that implements `mmap` accepts only a shared
/// mapping and never [`Protection::EXEC`]; the driver supplies the physical
/// pages and the VMA is marked as a device mapping so teardown releases the
/// token.
pub fn mmap(
    address: u64,
    length: u64,
    protection: impl Into<Protection>,
    flags: impl Into<MapFlags>,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    let protection = protection.into();
    let flags = flags.into();
    let _mem = MEM_LOCK.lock();
    let length = validate_mmap(address, length, protection, flags, fd, offset)?;
    let slot = crate::process::current_resource_slot().ok_or(KernelError::WouldBlock)?;
    let (root, index) = mapping_target()?;
    mmap_request(
        slot, root, index, address, length, protection, flags, fd, offset,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn mmap_for_test(
    slot: usize,
    root: Frame,
    index: usize,
    address: u64,
    length: u64,
    protection: Protection,
    flags: MapFlags,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    let _mem = MEM_LOCK.lock();
    let length = validate_mmap(address, length, protection, flags, fd, offset)?;
    mmap_request(
        slot, root, index, address, length, protection, flags, fd, offset,
    )
}

fn mapped_bytes_excluding(vmas: &VmaTable, skip: Option<(u64, u64)>) -> Option<u64> {
    let mut total = 0u64;
    for vma in vmas.as_slice().iter().flatten() {
        let mut bytes = vma.end.checked_sub(vma.start)?;
        if let Some((start, end)) = skip {
            let overlap_start = vma.start.max(start);
            let overlap_end = vma.end.min(end);
            if overlap_start < overlap_end {
                bytes = bytes.checked_sub(overlap_end.checked_sub(overlap_start)?)?;
            }
        }
        total = total.checked_add(bytes)?;
    }
    Some(total)
}

#[allow(clippy::too_many_arguments)]
fn mmap_request(
    slot: usize,
    root: Frame,
    index: usize,
    address: u64,
    length: u64,
    protection: Protection,
    flags: MapFlags,
    fd: i64,
    offset: u64,
) -> KernelResult<u64> {
    let anonymous = flags.anonymous;
    let shared = flags.shared;
    let fixed = flags.fixed;
    let address_limit = super::table::resource_limit_for_slot(index, Resource::AddressSpace);

    // A character device that supports mmap owns the physical pages. Ask it
    // before the generic file path; a non-character descriptor returns
    // `None`. Device mappings are shared-only in F4.1: there is no
    // private snapshot of a dumb buffer.
    let mut device_mapping: Option<(u64, Arc<dyn DeviceMapping>)> = None;
    let mut device_guard: Option<DeviceMapGuard> = None;
    if !anonymous && let Some(mapping) = crate::fd::fd_char_mmap(slot, fd as u64, offset, length)? {
        let pages = length / PAGE;
        // The driver already referenced these pages for the failed request;
        // release them before returning so a rejected private/exec request or a
        // short mapping cannot leak the device mapping count.
        if !shared {
            mapping.release(0, pages);
            return Err(KernelError::InvalidArgument);
        }
        if protection.executable() {
            mapping.release(0, pages);
            return Err(KernelError::InvalidArgument);
        }
        if mapping.len() < length {
            mapping.release(0, pages);
            return Err(KernelError::InvalidArgument);
        }
        let token = kernel_fs::char::register_device_mapping(&mapping, pages);
        device_guard = Some(DeviceMapGuard::new(token, pages));
        device_mapping = Some((token, mapping));
    }

    // Resolve the file before taking the process lock where possible. The
    // returned inode stays alive through the mapping operation.
    let file = if anonymous || device_mapping.is_some() {
        None
    } else {
        let access = file_mapping_access(slot, fd)?;
        let inode = access.inode;
        if inode.file_type() != FileType::File {
            return Err(KernelError::InvalidArgument);
        }
        if protection.executable()
            && let Ok(Some(path)) = crate::fd::fd_recorded_path(slot, fd as u64)
        {
            let mounts = crate::vfs::mount_table();
            if kernel_fs::mount::covering_mount(&mounts, &path)
                .is_some_and(|mount| mount.flags().contains(kernel_fs::mount::MountFlags::NOEXEC))
            {
                return Err(KernelError::PermissionDenied);
            }
        }
        if !access.readable {
            return Err(KernelError::PermissionDenied);
        }
        let id = inode.cache_id().ok_or(KernelError::InvalidArgument)?;
        if offset >= inode.size() {
            return Err(KernelError::InvalidArgument);
        }
        offset
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        let may_write = !shared || access.writable;
        let (share_pages, shared_dirty) =
            file_sharing_policy(&inode, shared, protection, may_write)?;
        Some((inode, id, share_pages, shared_dirty, may_write))
    };

    let make_vma = |start: u64, end: u64| match (&device_mapping, &file) {
        (Some((token, _)), _) => Vma::device(start, end, protection, *token, 0),
        (None, Some((_, id, share_pages, shared_dirty, may_write))) => {
            Vma::file(start, end, protection, *id, offset)
                .with_pinned(*share_pages)
                .with_shared(shared)
                .with_shared_dirty(*shared_dirty)
                .with_may_write(*may_write)
        }
        (None, None) => Vma::anon(start, end, protection),
    };
    let (start, end) = if fixed {
        let end = address
            .checked_add(length)
            .ok_or(KernelError::InvalidArgument)?;
        if address_limit != u64::MAX {
            let remaining = with_table(index, |vmas| {
                mapped_bytes_excluding(vmas, Some((address, end)))
            })
            .ok_or(KernelError::WouldBlock)?
            .ok_or(KernelError::NoMemory)?;
            let total = remaining.checked_add(length).ok_or(KernelError::NoMemory)?;
            if total > address_limit {
                return Err(KernelError::NoMemory);
            }
        }
        // A fixed mapping replaces whatever was mapped in the high range.
        unmap_user_range_cow(root, address, end)?;
        let removed = with_table(index, |vmas| vmas.remove_range_reporting(address, end))
            .ok_or(KernelError::WouldBlock)??;
        // The old leaves may still be cached even with no new mapping.
        flush_user_tlb(address, end);
        release_removed(&removed);
        with_table(index, |vmas| vmas.insert(make_vma(address, end)))
            .ok_or(KernelError::WouldBlock)??;
        (address, end)
    } else {
        // Placement and insertion must share one table lock: two concurrent
        // `mmap` calls would otherwise reserve the same gap and overlap.
        with_table(index, |vmas| -> KernelResult<(u64, u64)> {
            let mapped = mapped_bytes_excluding(vmas, None);
            if address_limit != u64::MAX {
                let total = mapped.ok_or(KernelError::NoMemory)?;
                let total = total.checked_add(length).ok_or(KernelError::NoMemory)?;
                if total > address_limit {
                    mmap_diag_failure(
                        "resource-limit",
                        address,
                        length,
                        protection,
                        flags,
                        vmas.len(),
                        mapped,
                        address_limit,
                    );
                    return Err(KernelError::NoMemory);
                }
            }
            let start =
                match vmas.place_top_down(USER_HIGH_MMAP_TOP, USER_HIGH_MMAP_FLOOR, length, 0) {
                    Some(start) => start,
                    None => {
                        mmap_diag_failure(
                            "place",
                            address,
                            length,
                            protection,
                            flags,
                            vmas.len(),
                            mapped,
                            address_limit,
                        );
                        return Err(KernelError::NoMemory);
                    }
                };
            let end = start
                .checked_add(length)
                .ok_or(KernelError::InvalidArgument)?;
            if let Err(error) = vmas.insert(make_vma(start, end)) {
                if matches!(error, KernelError::NoMemory) {
                    mmap_diag_failure(
                        "insert",
                        address,
                        length,
                        protection,
                        flags,
                        vmas.len(),
                        mapped,
                        address_limit,
                    );
                }
                return Err(error);
            }
            Ok((start, end))
        })
        .ok_or(KernelError::WouldBlock)??
    };
    // The VMA table now owns the mapping token. A later failure is rolled
    // back by `rollback_mapping`, which removes the VMA and releases it.
    if let Some(guard) = device_guard.as_mut() {
        guard.disarm();
    }

    if let Some((inode, id, _, _, _)) = &file {
        // Register even for Protection::NONE: a later mprotect needs the inode to
        // materialize file pages.
        crate::page_cache::register_inode(*id, inode);
    }

    if !protection.is_none() {
        // Device mappings and page-cache-shared file mappings materialize
        // eagerly. Anonymous and private non-pinned file mappings stay lazy:
        // the VMA carries the protection and the fault handler allocates a
        // zero page or loads the private file page on first touch.
        let result = if let Some((_, mapping)) = &device_mapping {
            materialize_device(root, start, end, mapping, u64::from(protection.bits()))
        } else {
            match &file {
                Some((inode, id, share_pages, _, _)) if *share_pages => {
                    materialize_file(root, start, end, offset, *id, inode, protection, true)
                }
                _ => Ok(()),
            }
        };
        if let Err(error) = result {
            rollback_mapping(index, root, start, end);
            return Err(error);
        }
        flush_user_tlb(start, end);
    }
    Ok(start)
}

/// Release a partially materialized mapping after a failure.
fn rollback_mapping(index: usize, root: kernel_core::mem::Frame, start: u64, end: u64) {
    let _ = unmap_user_range_cow(root, start, end);
    let _ = with_table(index, |vmas| vmas.remove_range(start, end));
    flush_user_tlb(start, end);
}

fn validate_munmap(address: u64, length: u64) -> KernelResult<Option<u64>> {
    if length == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let length = page_align_up(length).ok_or(KernelError::InvalidArgument)?;
    let end = address
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    if !address.is_multiple_of(PAGE) {
        return Err(KernelError::InvalidArgument);
    }
    let high = address >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    let low = address >= USER_BASE && end <= USER_STACK_BOTTOM;
    if high {
        Ok(Some(end))
    } else if low {
        Ok(None)
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// `munmap(address, length)`.
///
/// High-region mappings are unmapped page by page, their frames are released
/// and the VMAs are trimmed. Shared writable VMAs write their dirty pages back
/// before releasing the page-cache pins. A range in the low window keeps the
/// previous successful no-op behavior; an unaligned or out-of-range request is
/// `EINVAL`.
pub fn munmap(address: u64, length: u64) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_munmap(address, length)? else {
        return Ok(());
    };
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let (root, index) = mapping_target()?;
    munmap_request(index, root, address, end)
}

#[cfg(test)]
pub fn munmap_for_test(index: usize, root: Frame, address: u64, length: u64) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_munmap(address, length)? else {
        return Ok(());
    };
    munmap_request(index, root, address, end)
}

fn munmap_request(index: usize, root: Frame, address: u64, end: u64) -> KernelResult<()> {
    unmap_user_range_cow(root, address, end)?;
    let removed = with_table(index, |vmas| vmas.remove_range_reporting(address, end))
        .ok_or(KernelError::WouldBlock)??;
    flush_user_tlb(address, end);
    release_removed(&removed);
    Ok(())
}

fn validate_mprotect(
    address: u64,
    length: u64,
    protection: Protection,
) -> KernelResult<Option<u64>> {
    if length == 0 {
        return Err(KernelError::InvalidArgument);
    }
    protection.validate()?;
    let length = page_align_up(length).ok_or(KernelError::InvalidArgument)?;
    let end = address
        .checked_add(length)
        .ok_or(KernelError::InvalidArgument)?;
    if !address.is_multiple_of(PAGE) {
        return Err(KernelError::InvalidArgument);
    }
    let high = address >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
    let low = address >= USER_BASE && end <= USER_STACK_BOTTOM;
    if high {
        Ok(Some(end))
    } else if low {
        Ok(None)
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// `mprotect(address, length, protection)`.
///
/// High mappings must be fully covered by VMAs; the PTEs and the VMA table are
/// updated together. A [`Protection::NONE`] VMA is materialized on the first
/// request that grants permissions. Shared file mappings of `shared_writable`
/// inodes keep their pins and page sharing when write permission is enabled;
/// a shared file VMA created from a read-only descriptor rejects write
/// escalation with `EACCES` (`PermissionDenied`), while other shared file
/// mappings reject writes with `EINVAL`. Writable plus executable is delegated
/// to the installed `process::vma` mapping policy for every covered VMA; the
/// neutral default rejects it with `EINVAL`. Low-window ranges keep the
/// previous successful no-op behavior.
pub fn mprotect(address: u64, length: u64, protection: impl Into<Protection>) -> KernelResult<()> {
    let protection = protection.into();
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_mprotect(address, length, protection)? else {
        return Ok(());
    };
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let (root, index) = mapping_target()?;
    mprotect_request(index, root, address, end, protection)
}

#[cfg(test)]
pub fn mprotect_for_test(
    index: usize,
    root: Frame,
    address: u64,
    length: u64,
    protection: Protection,
) -> KernelResult<()> {
    let _mem = MEM_LOCK.lock();
    let Some(end) = validate_mprotect(address, length, protection)? else {
        return Ok(());
    };
    mprotect_request(index, root, address, end, protection)
}

fn mprotect_request(
    index: usize,
    root: Frame,
    address: u64,
    end: u64,
    protection: Protection,
) -> KernelResult<()> {
    // Split the range at VMA boundaries. Each piece is updated on its own so a
    // pinned mapping can be converted to private without touching its
    // neighbours.
    let segments = with_table(index, |vmas| -> KernelResult<Vec<(Vma, u64, u64)>> {
        let mut segments = Vec::new();
        let mut cursor = address;
        while cursor < end {
            let vma = vma_at(vmas, cursor).ok_or(KernelError::NotFound)?;
            let segment_end = vma.end.min(end);
            segments.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
            segments.push((vma, cursor, segment_end));
            cursor = segment_end;
        }
        Ok(segments)
    })
    .ok_or(KernelError::WouldBlock)??;

    // Device pages are mapped read/write and never executable.
    if protection.executable()
        && segments
            .iter()
            .any(|(vma, _, _)| vma.kind == VmaKind::Device)
    {
        return Err(KernelError::InvalidArgument);
    }

    // Writable plus executable follows the installed mapping policy.
    if protection.write_execute()
        && segments
            .iter()
            .any(|(vma, _, _)| !allows_write_execute(vma))
    {
        return Err(KernelError::InvalidArgument);
    }

    // Preflight every file segment that will read or pin pages, and every
    // device segment that still needs its mapping token. Shared writable
    // file mappings require the inode opt-in and a descriptor that was
    // writable when the VMA was created; other shared mappings reject write
    // escalation here before any PTE or VMA changes.
    for (vma, _, _) in &segments {
        match vma.kind {
            VmaKind::File => {
                if let Some(id) = vma.file {
                    let inode = crate::page_cache::inode(id).ok_or(KernelError::NoMemory)?;
                    let _ = file_sharing_policy(&inode, vma.shared, protection, vma.may_write)?;
                }
            }
            VmaKind::Device => {
                let token = vma
                    .file
                    .map(|(token, _)| token)
                    .ok_or(KernelError::NoMemory)?;
                let _ = kernel_fs::char::device_mapping(token).ok_or(KernelError::NoMemory)?;
            }
            VmaKind::Anon => {}
        }
    }

    // Preflight the VMA splits so a full table fails before any PTE changes.
    let mut preview = VmaTable::new();
    with_table(index, |vmas| preview.copy_from(vmas)).ok_or(KernelError::WouldBlock)??;
    for (_, segment_start, segment_end) in &segments {
        preview.protect_range_with_pinned(*segment_start, *segment_end, protection, false)?;
    }

    for (vma, segment_start, segment_end) in segments {
        if vma.kind == VmaKind::Device {
            super::mm_device::mprotect_device(
                root,
                index,
                &vma,
                segment_start,
                segment_end,
                u64::from(protection.bits()),
            )?;
            continue;
        }
        let inode = vma.file.and_then(crate::page_cache::inode);
        let shared_writable = vma.kind == VmaKind::File
            && vma.shared
            && inode.as_ref().is_some_and(|inode| inode.shared_writable());
        let (wants_share, grants_dirty) = match (vma.kind, &inode) {
            (VmaKind::File, Some(inode)) => {
                file_sharing_policy(inode, vma.shared, protection, vma.may_write)?
            }
            _ => (false, false),
        };
        let first_page_present =
            user_space::user_page_present(&IdentityPageMemory, root, segment_start);
        let convert = vma.pinned && protection.writable() && !shared_writable;
        let materialize =
            !protection.is_none() && vma.protection().is_none() && !first_page_present;
        let mut pinned_after = if shared_writable {
            vma.pinned
        } else {
            vma.pinned && !protection.writable()
        };
        if materialize && wants_share {
            pinned_after = true;
        }
        let dirty_after = vma.shared_dirty || grants_dirty;

        if convert {
            let Some(id) = vma.file else {
                return Err(KernelError::NoMemory);
            };
            let first_page = vma.file_page_for(segment_start)?;
            let count = (segment_end - segment_start) / PAGE;
            unmap_user_range_cow(root, segment_start, segment_end)?;
            crate::page_cache::unpin_range(id, first_page, count);
        } else if materialize && wants_share {
            let flags = page_flags(protection);
            let mut pinned = 0u64;
            let first_page = if wants_share {
                vma.file_page_for(segment_start)?
            } else {
                0
            };
            let mut page = segment_start;
            while page < segment_end {
                let outcome = match (vma.kind, vma.file) {
                    (VmaKind::File, Some(id)) => {
                        let inode = crate::page_cache::inode(id).ok_or(KernelError::NoMemory)?;
                        let file_page = vma.file_page_for(page)?;
                        if wants_share {
                            match crate::page_cache::pin_page(id, &inode, file_page) {
                                Ok(data) => {
                                    pinned += 1;
                                    crate::user::map_page_phys(
                                        root,
                                        page,
                                        data.physical_address(),
                                        flags.union(PageFlags::SHARED),
                                    )
                                    .ok_or(KernelError::NoMemory)
                                }
                                Err(error) => Err(error),
                            }
                        } else {
                            match crate::page_cache::read_page(id, &inode, file_page) {
                                Ok(data) => crate::user::map_page_bytes(root, page, &data, flags)
                                    .ok_or(KernelError::NoMemory),
                                Err(error) => Err(error),
                            }
                        }
                    }
                    _ => crate::user::map_zero_page(root, page, flags).ok_or(KernelError::NoMemory),
                };
                if let Err(error) = outcome {
                    let _ = unmap_user_range_cow(root, segment_start, page);
                    if pinned > 0
                        && let Some(id) = vma.file
                    {
                        crate::page_cache::unpin_range(id, first_page, pinned);
                    }
                    return Err(error);
                }
                page += PAGE;
            }
        }

        with_table(index, |vmas| {
            vmas.protect_range_with_state(
                segment_start,
                segment_end,
                protection,
                pinned_after,
                dirty_after,
            )
        })
        .ok_or(KernelError::WouldBlock)??;
        user_space::protect_user_range(
            &mut IdentityPageMemory,
            root,
            segment_start,
            segment_end,
            page_flags(protection),
        )?;
        cow::adjust_cow_protection(
            root,
            segment_start,
            segment_end,
            u64::from(protection.bits()),
        );
    }
    flush_user_tlb(address, end);
    Ok(())
}

/// Release the page-cache pins and device mapping tokens of removed VMAs.
fn release_removed(removed: &[Vma]) {
    for vma in removed {
        release_vma(vma);
    }
}

/// Return the VMA covering `addr`, if any.
fn vma_at(vmas: &VmaTable, addr: u64) -> Option<Vma> {
    vmas.as_slice()
        .iter()
        .flatten()
        .find(|vma| vma.start <= addr && addr < vma.end)
        .copied()
}
