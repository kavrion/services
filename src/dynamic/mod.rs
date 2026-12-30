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

use kernel_core::arch::USER_BASE;
use kernel_core::user_space::USER_HIGH_BASE;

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
pub use stack::{build_stack, build_stack_with_top, random_bytes, stack_size};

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
    plan_main_image_aslr(info, 0)
}

/// Maximum ASLR slide applied to one main/interpreter image.
const MAX_IMAGE_ASLR: u64 = 64 * 1024 * 1024;
/// Page size used for sliding image plans.
const ASLR_PAGE: u64 = 4096;

fn aslr_slide(entropy: u64, available: u64) -> u64 {
    let pages = (available.min(MAX_IMAGE_ASLR)) / ASLR_PAGE;
    if pages == 0 {
        return 0;
    }
    let slot = if pages == u64::MAX {
        0
    } else {
        entropy % (pages + 1)
    };
    slot * ASLR_PAGE
}

/// Compute the load bias, entry, break and program-header address with an
/// ASLR slide derived from `entropy` (zero preserves the deterministic plan).
pub fn plan_main_image_aslr(info: &ImageInfo, entropy: u64) -> Option<MainPlan> {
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
                    let available = USER_LOW_DYN_LIMIT.saturating_sub(end);
                    let slide = aslr_slide(entropy, available);
                    let bias = bias.checked_add(slide)?;
                    let end = end.checked_add(slide)?;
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
                    let base_bias = USER_HIGH_MAIN_BASE.checked_sub(min_page)?;
                    let base_end = base_bias.checked_add(max_end)?;
                    if base_end > USER_HIGH_MAIN_LIMIT {
                        return None;
                    }
                    let available = USER_HIGH_MAIN_LIMIT.saturating_sub(base_end);
                    let slide = aslr_slide(entropy, available);
                    let bias = base_bias.checked_add(slide)?;
                    let end = base_end.checked_add(slide)?;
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
    plan_interp_image_aslr(info, 0)
}

/// Validate and place the interpreter with an ASLR slide inside its window.
pub fn plan_interp_image_aslr(info: &ImageInfo, entropy: u64) -> Option<InterpPlan> {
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
    let base_bias = USER_HIGH_BASE.checked_sub(min_page)?;
    let base_end = base_bias.checked_add(max_end)?;
    if base_end > USER_HIGH_INTERP_LIMIT {
        return None;
    }
    let available = USER_HIGH_INTERP_LIMIT.saturating_sub(base_end);
    let slide = aslr_slide(entropy, available);
    let bias = base_bias.checked_add(slide)?;
    let end = base_end.checked_add(slide)?;
    let entry = bias.checked_add(info.entry)?;
    if entry < USER_HIGH_BASE || entry >= end || end > USER_HIGH_INTERP_LIMIT {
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
