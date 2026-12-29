//! Neutral materialization of load plans into user page tables.
//!
//! The loader copies segment bytes into fresh frames, enforces W^X page
//! permissions, maps the optional interpreter and the high stack region, and
//! registers the covering VMAs after exec commits. It consumes only the
//! neutral [`ImageInfo`]/[`MainPlan`]/[`InterpPlan`] descriptors supplied by
//! the planner in the parent module.

use alloc::vec::Vec;

use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::mem::{Frame, PAGE_SIZE, PageFlags};
use kernel_core::paging::{FrameSource, PageTableBuilder, PageTableMemory};
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_libs::elf::ElfError;

use crate::exec::image::{ImageInfo, ImageSegment, SegmentPermissions};
use crate::exec::stack::StackFrame;
use crate::user::{
    self, LoadedUser, USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT,
    USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP, USER_RW, USER_STACK_BOTTOM,
};

use super::{InterpPlan, MainPlan};

const PAGE: u64 = PAGE_SIZE as u64;

/// Materialize the main image, the optional interpreter and the high stack.
///
/// Runs inside the caller's `with_frames` scope. A low main image lands in the
/// low window; a large position-independent main lands in
/// `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT`. The interpreter stays in its
/// 8 MiB window below the main window and the stack occupies the full 8 MiB
/// reserve at the top. An image without an interpreter passes
/// `interpreter = None`, so the loader enters `main.entry` after mapping only
/// the main image and the stack.
pub fn load<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    main_elf: &[u8],
    main_info: &ImageInfo,
    main: &MainPlan,
    interpreter: Option<(&[u8], &ImageInfo, &InterpPlan)>,
    stack: &StackFrame,
) -> Result<LoadedUser, ElfError> {
    let mut pages = PageMap::new();
    let main_bounds = if main.high {
        (USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT)
    } else {
        (USER_BASE, USER_STACK_BOTTOM)
    };
    load_image(
        builder,
        main_elf,
        main_info,
        main.bias,
        main_bounds,
        &mut pages,
    )?;

    let entry = match interpreter {
        Some((elf, info, plan)) => {
            load_image(
                builder,
                elf,
                info,
                plan.bias,
                (USER_HIGH_BASE, USER_HIGH_INTERP_LIMIT),
                &mut pages,
            )?;
            plan.entry
        }
        None => main.entry,
    };

    map_stack_region(builder, stack, USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP)?;

    Ok(LoadedUser {
        entry,
        stack_top: stack.start,
        brk: main.brk,
    })
}

/// Materialize a fixed low-window image without an interpreter.
///
/// Used by the generic static-image loader; the caller maps the low stack
/// separately through [`map_stack_region`].
pub(crate) fn load_low_image<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    elf: &[u8],
    info: &ImageInfo,
) -> Result<(), ElfError> {
    let mut pages = PageMap::new();
    load_image(
        builder,
        elf,
        info,
        0,
        (USER_BASE, USER_STACK_BOTTOM),
        &mut pages,
    )
}

/// One materialized image page and its final permissions.
struct ImagePage {
    frame: Frame,
    flags: PageFlags,
}

/// Sorted page map with fallible growth.
///
/// A `BTreeMap` node allocation panics on allocator OOM, so large user
/// images use a sorted vector whose one-slot reservation goes through
/// `try_reserve` and maps failure to [`ElfError::NoMemory`].
struct PageMap {
    entries: Vec<(u64, ImagePage)>,
}

impl PageMap {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn entry_mut(&mut self, index: usize) -> &mut ImagePage {
        &mut self.entries[index].1
    }
}

/// Copy every loadable segment of one image into fresh frames and map them.
///
/// File bytes are written first and `.bss` is zeroed in the same frames, then
/// each page is mapped once with the union of the permissions of every segment
/// covering it. A page that ends up writable and executable is rejected.
fn load_image<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    elf: &[u8],
    info: &ImageInfo,
    bias: u64,
    bounds: (u64, u64),
    pages: &mut PageMap,
) -> Result<(), ElfError> {
    let file_len = u64::try_from(elf.len()).map_err(|_| ElfError::Overflow)?;

    for (index, segment) in info.segments.iter().enumerate() {
        if segment.mem_size == 0 {
            continue;
        }
        if segment.file_size > segment.mem_size {
            return Err(ElfError::InvalidSegment { index });
        }
        let flags = segment_flags(segment.permissions).ok_or(ElfError::InvalidSegment { index })?;
        let vaddr = bias.checked_add(segment.vaddr).ok_or(ElfError::Overflow)?;
        let memory_end = vaddr
            .checked_add(segment.mem_size)
            .ok_or(ElfError::Overflow)?;
        let file_end = vaddr
            .checked_add(segment.file_size)
            .ok_or(ElfError::Overflow)?;
        let file_offset_end = segment
            .offset
            .checked_add(segment.file_size)
            .ok_or(ElfError::Overflow)?;
        if file_offset_end > file_len {
            return Err(ElfError::SegmentOutOfBounds { index });
        }
        let end = user::page_align_up(memory_end).ok_or(ElfError::Overflow)?;
        if vaddr < bounds.0 || end > bounds.1 {
            return Err(ElfError::SegmentOutOfBounds { index });
        }

        let mut page = user::page_align_down(vaddr);
        while page < end {
            let page_end = page.checked_add(PAGE).ok_or(ElfError::Overflow)?;
            let position = pages
                .entries
                .binary_search_by_key(&page, |(candidate, _)| *candidate);
            let slot_index = match position {
                Ok(index) => index,
                Err(index) => {
                    // Reserve the vector slot before allocating the frame so
                    // an exhausted heap never leaks a page.
                    pages
                        .entries
                        .try_reserve(1)
                        .map_err(|_| ElfError::NoMemory)?;
                    let frame = builder
                        .frames_mut()
                        .alloc_frame()
                        .ok_or(ElfError::NoMemory)?;
                    zero_frame(frame);
                    pages
                        .entries
                        .insert(index, (page, ImagePage { frame, flags }));
                    index
                }
            };
            let slot = pages.entry_mut(slot_index);
            let merged = slot.flags.union(flags);
            if merged.is_wx() {
                return Err(ElfError::InvalidSegment { index });
            }
            slot.flags = merged;
            let frame = slot.frame;

            let copy_start = core::cmp::max(page, vaddr);
            let copy_end = core::cmp::min(page_end, file_end);
            if copy_start < copy_end {
                let source = usize::try_from(
                    segment
                        .offset
                        .checked_add(copy_start.checked_sub(vaddr).ok_or(ElfError::Overflow)?)
                        .ok_or(ElfError::Overflow)?,
                )
                .map_err(|_| ElfError::Overflow)?;
                let len =
                    usize::try_from(copy_end.checked_sub(copy_start).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                let destination =
                    usize::try_from(copy_start.checked_sub(page).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                let source_end = source.checked_add(len).ok_or(ElfError::Overflow)?;
                let data = elf
                    .get(source..source_end)
                    .ok_or(ElfError::SegmentOutOfBounds { index })?;
                copy_into_frame(frame, destination, data)
                    .ok_or(ElfError::InvalidSegment { index })?;
            }

            let bss_start = core::cmp::max(page, file_end);
            let bss_end = core::cmp::min(page_end, memory_end);
            if bss_start < bss_end {
                let destination =
                    usize::try_from(bss_start.checked_sub(page).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                let len =
                    usize::try_from(bss_end.checked_sub(bss_start).ok_or(ElfError::Overflow)?)
                        .map_err(|_| ElfError::Overflow)?;
                zero_frame_range(frame, destination, len)
                    .ok_or(ElfError::InvalidSegment { index })?;
            }
            page = page_end;
        }
    }

    for (page, entry) in pages.entries.iter() {
        if *page < bounds.0 || *page >= bounds.1 {
            continue;
        }
        if entry.flags.is_wx() {
            return Err(ElfError::InvalidSegment { index: 0 });
        }
        user::map_page(builder, *page, entry.frame.start(), entry.flags)?;
    }
    Ok(())
}

/// Final page permissions for one loadable segment.
fn segment_flags(permissions: SegmentPermissions) -> Option<PageFlags> {
    if permissions.is_write_execute() {
        return None;
    }
    let mut flags = PageFlags::READ.union(PageFlags::USER);
    if permissions.write {
        flags = flags.union(PageFlags::WRITE);
    }
    if permissions.execute {
        flags = flags.union(PageFlags::EXEC);
    }
    if flags.is_wx() {
        return None;
    }
    Some(flags)
}

/// Register high-region VMAs for a high main image, the interpreter and stack.
///
/// The loader maps the pages directly, but a dynamic loader or self-relocating
/// startup later calls `mprotect` on RELRO ranges, and the generic high-region
/// path requires a covering VMA. A high main registers every loadable segment;
/// a low main keeps `mprotect` as a no-op like every other low image. The
/// optional interpreter and the dynamic stack are registered for the same
/// reason. Segments that share a page or a full table are tolerated: the first
/// covering entry is enough for a later `mprotect`.
pub fn register_vmas(
    slot: usize,
    main_info: &ImageInfo,
    main: &MainPlan,
    interpreter: Option<(&[u8], &ImageInfo, &InterpPlan)>,
) {
    let _ = crate::process::with_table(slot, |vmas| {
        if main.high {
            register_image_vmas(vmas, &main_info.segments, main.bias);
        }
        if let Some((_elf, info, plan)) = interpreter {
            register_image_vmas(vmas, &info.segments, plan.bias);
        }
        let _ = vmas.insert(crate::process::Vma::anon(
            USER_HIGH_STACK_BOTTOM,
            USER_HIGH_STACK_TOP,
            3,
        ));
    });
}

/// Register one anonymous VMA per loadable segment of an image loaded at
/// `bias`.
fn register_image_vmas(vmas: &mut crate::process::VmaTable, segments: &[ImageSegment], bias: u64) {
    for segment in segments {
        if segment.mem_size == 0 {
            continue;
        }
        let Some(start) = segment.vaddr.checked_add(bias).map(user::page_align_down) else {
            continue;
        };
        let Some(end) = segment
            .vaddr
            .checked_add(segment.mem_size)
            .and_then(|value| value.checked_add(bias))
            .and_then(user::page_align_up)
        else {
            continue;
        };
        let mut prot = 0u8;
        if segment.permissions.read {
            prot |= 1;
        }
        if segment.permissions.write {
            prot |= 2;
        }
        if segment.permissions.execute {
            prot |= 4;
        }
        if prot != 0 {
            let _ = vmas.insert(crate::process::Vma::anon(start, end, prot));
        }
    }
}

/// Map a complete stack region and copy the initial frame into its top.
pub(crate) fn map_stack_region<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    stack: &StackFrame,
    bottom: u64,
    top: u64,
) -> Result<(), ElfError> {
    let stack_end = stack
        .start
        .checked_add(u64::try_from(stack.bytes.len()).map_err(|_| ElfError::Overflow)?)
        .ok_or(ElfError::Overflow)?;
    if stack.start < bottom || stack_end > top {
        return Err(ElfError::SegmentOutOfBounds { index: 0 });
    }

    let mut page = bottom;
    while page < top {
        let frame = builder
            .frames_mut()
            .alloc_frame()
            .ok_or(ElfError::NoMemory)?;
        zero_frame(frame);

        let page_end = page.checked_add(PAGE).ok_or(ElfError::Overflow)?;
        let copy_start = core::cmp::max(page, stack.start);
        let copy_end = core::cmp::min(page_end, stack_end);
        if copy_start < copy_end {
            let source = usize::try_from(
                copy_start
                    .checked_sub(stack.start)
                    .ok_or(ElfError::Overflow)?,
            )
            .map_err(|_| ElfError::Overflow)?;
            let len = usize::try_from(copy_end.checked_sub(copy_start).ok_or(ElfError::Overflow)?)
                .map_err(|_| ElfError::Overflow)?;
            let destination =
                usize::try_from(copy_start.checked_sub(page).ok_or(ElfError::Overflow)?)
                    .map_err(|_| ElfError::Overflow)?;
            let source_end = source.checked_add(len).ok_or(ElfError::Overflow)?;
            let data = stack
                .bytes
                .get(source..source_end)
                .ok_or(ElfError::Overflow)?;
            copy_into_frame(frame, destination, data)
                .ok_or(ElfError::InvalidSegment { index: 0 })?;
        }
        user::map_page(builder, page, frame.start(), USER_RW)?;
        page = page_end;
    }
    Ok(())
}

/// Zero a freshly allocated identity-mapped frame.
fn zero_frame(frame: Frame) {
    // SAFETY: the frame was just allocated from the identity-mapped frame
    // allocator and is dedicated to this loader; no other reference exists.
    unsafe {
        core::ptr::write_bytes(frame.start().get() as *mut u8, 0, PAGE_SIZE);
    }
}

/// Zero `len` bytes at `offset` inside an identity-mapped frame.
fn zero_frame_range(frame: Frame, offset: usize, len: usize) -> Option<()> {
    if offset.checked_add(len)? > PAGE_SIZE {
        return None;
    }
    // SAFETY: the frame is identity-mapped, owned by this loader and the
    // caller checked that the range stays inside the 4 KiB page.
    unsafe {
        core::ptr::write_bytes((frame.start().get() as *mut u8).add(offset), 0, len);
    }
    Some(())
}

/// Copy `data` into an identity-mapped frame at `offset`.
fn copy_into_frame(frame: Frame, offset: usize, data: &[u8]) -> Option<()> {
    if offset.checked_add(data.len())? > PAGE_SIZE {
        return None;
    }
    // SAFETY: the frame is identity-mapped and owned by this loader, the
    // destination range stays inside the page, and `data` is a kernel buffer
    // disjoint from the freshly allocated frame. `copy` tolerates overlap.
    unsafe {
        core::ptr::copy(
            data.as_ptr(),
            (frame.start().get() as *mut u8).add(offset),
            data.len(),
        );
    }
    Some(())
}
