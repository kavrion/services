//! Bias-aware image materialization and user address-space placement.
//!
//! `execve` uses this module for position-independent mains and for any image
//! with an interpreter. Parsing/validation of a concrete executable format is
//! delegated to the ABI-installed [`crate::exec::image::ImageFormat`], which
//! returns a neutral [`ImageInfo`] segment table. This module computes the
//! load bias and break inside the neutral user windows, materializes the main
//! image, the optional interpreter and the dynamic stack through the caller's
//! [`PageTableBuilder`], and registers the covering VMAs after commit.
//!
//! The loader must run inside the caller's `with_frames` scope: it only uses
//! the builder and never re-enters the global frame allocator.
//!
//! Layout summary:
//!
//! ```text
//! low window:   small main image (fixed at its link address, position
//!               independent biased to USER_BASE) plus the low brk
//! high region:  interpreter at USER_HIGH_BASE..USER_HIGH_INTERP_LIMIT
//!               large position-independent main at
//!               USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT
//!               mmap floor (= main limit)..USER_HIGH_MMAP_TOP
//!               guard page
//!               dynamic stack (8 MiB) up to USER_HIGH_STACK_TOP
//! ```
//!
//! A large position-independent main keeps its break at `USER_BASE`: the
//! image lives in the high window but `malloc`/`brk` still grow in the low
//! window. A static PIE-like image without an interpreter uses the same
//! placement policy with `base = 0` and its own entry point.

use kernel_core::arch::x86_64::syscall::USER_BASE;
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_libs::elf::Elf64Header;

use crate::exec::image::{ImageInfo, ImageKind};
use crate::user::{
    self, USER_HIGH_INTERP_LIMIT, USER_HIGH_MAIN_BASE, USER_HIGH_MAIN_LIMIT, USER_LOW_DYN_LIMIT,
    USER_STACK_BOTTOM,
};

mod loader;
mod stack;
pub use crate::exec::stack::{AuxvInput, AuxvPair, AuxvProfile, StackKind, StackLayout};
pub use loader::{load, register_vmas};
pub(crate) use loader::{load_low_image, map_stack_region};
pub use stack::{build_stack, random_bytes, stack_size};

/// Maximum interpreter file size, equal to the 8 MiB interpreter window.
pub const MAX_INTERP_BYTES: u64 = USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE;

/// Program-header address, entry and break for the main image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainPlan {
    /// Load bias: zero for a fixed image, `USER_BASE - min_vaddr` or
    /// `USER_HIGH_MAIN_BASE - min_vaddr` for a position-independent image.
    pub bias: u64,
    /// Final entry point (`bias + entry`).
    pub entry: u64,
    /// Page-aligned end of the highest segment when the image lives in the
    /// low window, or `USER_BASE` for a high main image so `brk` keeps growing
    /// in the low window.
    pub brk: u64,
    /// Final address of the program-header table supplied by the format hook.
    pub phdr: u64,
    /// Number of program-header entries.
    pub phnum: u64,
    /// Whether the image was placed in the high main window.
    pub high: bool,
}

/// Placement of the optional interpreter in the high region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterpPlan {
    /// Load bias; also reported as the interpreter base in auxv input.
    pub bias: u64,
    /// Final entry point (`bias + entry`).
    pub entry: u64,
}

/// Compatibility wrapper for neutral ELF placement tests.
///
/// The Linux personality parses and validates images through its registered
/// [`crate::exec::image::ImageFormat`]; this helper keeps the neutral ELF
/// adapter usable with the `kernel-libs` parser.
pub fn plan_main(header: &Elf64Header, elf: &[u8]) -> Option<MainPlan> {
    let info = crate::exec::image::image_info_from_elf(header, elf)?;
    plan_main_image(&info)
}

/// Compute the load bias, entry, break and program-header address for a
/// main image described by `info`.
///
/// Fixed images stay inside `USER_BASE..USER_STACK_BOTTOM`. Position-
/// independent images first try the low bias so the lowest page-aligned
/// segment starts at `USER_BASE`; if the image does not fit below the low
/// stack it is biased to `USER_HIGH_MAIN_BASE` and must stay inside
/// `USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT` with `high = true`. A high main
/// keeps `brk = USER_BASE` so `malloc`/`brk` still grow in the low window.
/// W^X segments, an executable stack request and missing program-header
/// tables are rejected.
pub fn plan_main_image(info: &ImageInfo) -> Option<MainPlan> {
    let (min_page, max_end) = load_window(info)?;
    let (bias, brk, high, end) = match info.kind {
        ImageKind::Fixed => {
            if min_page < USER_BASE || max_end > USER_STACK_BOTTOM {
                return None;
            }
            let brk = user::page_align_up(max_end)?;
            if brk > USER_STACK_BOTTOM {
                return None;
            }
            (0, brk, false, max_end)
        }
        ImageKind::PositionIndependent => {
            let low = USER_BASE.checked_sub(min_page).and_then(|bias| {
                let end = bias.checked_add(max_end)?;
                (end <= USER_LOW_DYN_LIMIT).then_some((bias, end))
            });
            match low {
                Some((bias, end)) => {
                    let brk = user::page_align_up(end)?;
                    if brk > USER_LOW_DYN_LIMIT {
                        return None;
                    }
                    (bias, brk, false, end)
                }
                None => {
                    if min_page > USER_HIGH_MAIN_BASE {
                        return None;
                    }
                    let bias = USER_HIGH_MAIN_BASE.checked_sub(min_page)?;
                    let end = bias.checked_add(max_end)?;
                    if end > USER_HIGH_MAIN_LIMIT {
                        return None;
                    }
                    (bias, USER_BASE, true, end)
                }
            }
        }
    };

    let entry = bias.checked_add(info.entry)?;
    let low_entry_limit = if info.kind == ImageKind::Fixed {
        USER_STACK_BOTTOM
    } else {
        USER_LOW_DYN_LIMIT
    };
    if high {
        if !(USER_HIGH_MAIN_BASE..USER_HIGH_MAIN_LIMIT).contains(&entry) || entry >= end {
            return None;
        }
    } else if !(USER_BASE..low_entry_limit).contains(&entry) || entry >= end {
        return None;
    }
    let phdr = bias.checked_add(info.phdr_vaddr?)?;

    Some(MainPlan {
        bias,
        entry,
        brk,
        phdr,
        phnum: info.phnum,
        high,
    })
}

/// Validate an interpreter image and place it in the high region.
///
/// The interpreter must be position-independent, must not request a nested
/// interpreter or executable stack, and must fit between `USER_HIGH_BASE` and
/// `USER_HIGH_INTERP_LIMIT` (8 MiB).
pub fn plan_interp_image(info: &ImageInfo) -> Option<InterpPlan> {
    if info.kind != ImageKind::PositionIndependent
        || info.interpreter.is_some()
        || info.executable_stack
    {
        return None;
    }
    let (min_page, max_end) = load_window(info)?;
    if min_page > USER_HIGH_BASE {
        return None;
    }
    let bias = USER_HIGH_BASE.checked_sub(min_page)?;
    let end = bias.checked_add(max_end)?;
    if end > USER_HIGH_INTERP_LIMIT {
        return None;
    }
    let entry = bias.checked_add(info.entry)?;
    if entry < USER_HIGH_BASE || entry >= end {
        return None;
    }

    Some(InterpPlan { bias, entry })
}

/// Validate the segment table shared by main and interpreter images.
///
/// Returns the page-aligned `[min_vaddr, max_end)` window of all non-empty
/// loadable segments. Rejects W+X segments, inconsistent segment sizes, an
/// executable stack request and images without loadable memory.
fn load_window(info: &ImageInfo) -> Option<(u64, u64)> {
    if info.executable_stack {
        return None;
    }
    let mut min_page = u64::MAX;
    let mut max_end = 0u64;
    for segment in &info.segments {
        if segment.mem_size == 0 {
            continue;
        }
        if segment.file_size > segment.mem_size || segment.permissions.is_write_execute() {
            return None;
        }
        let start = user::page_align_down(segment.vaddr);
        let end = user::page_align_up(segment.vaddr.checked_add(segment.mem_size)?)?;
        min_page = min_page.min(start);
        max_end = max_end.max(end);
    }
    if min_page == u64::MAX || max_end <= min_page {
        return None;
    }
    Some((min_page, max_end))
}
