//! L0 userland loading: cpio initramfs + image format hook + page mapping.
//!
//! The initramfs contains the initial static programs (`init` and `bin/echo`).
//! Images are mapped at their linked addresses inside the low user window
//! `0x0040_0000..USER_LIMIT` (1 GiB, enough for fixed-address executables such
//! as GCC's `cc1` and the large `malloc`/`brk` arenas of rustc and C++
//! compilers), a 64 KiB initial stack is placed at the top of the window, and
//! execution enters ring 3 through the native `syscall` instruction.
//!
//! Format parsing and initial-stack auxiliary-vector values are delegated to
//! the ABI-installed image-format and auxv-profile hooks. A native-only build
//! installs no hook, so [`load`] returns `None` instead of interpreting another
//! personality's image format.
//!
//! High-region layout (all windows 4 KiB aligned):
//!
//! ```text
//! USER_HIGH_BASE          interpreter window start
//! USER_HIGH_INTERP_LIMIT  interpreter window end (8 MiB)
//! USER_HIGH_MAIN_BASE     large position-independent main start (+16 MiB)
//! USER_HIGH_MAIN_LIMIT    large position-independent main end (+272 MiB)
//! USER_HIGH_MMAP_FLOOR    anonymous mmap floor (= main limit)
//! USER_HIGH_MMAP_TOP      anonymous mmap ceiling (guard page below stack)
//! USER_HIGH_STACK_BOTTOM  8 MiB dynamic stack reserve start
//! USER_HIGH_STACK_TOP     stack top (= USER_HIGH_LIMIT)
//! ```

use alloc::string::String;

use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::mem::{PAGE_SIZE, PageFlags};
use kernel_core::paging::{FrameSource, PageTableBuilder, PageTableMemory};
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};
use kernel_libs::cpio;
use kernel_libs::elf::ElfError;

use crate::exec::image::{ImageInfo, parse_image_required};
use crate::exec::stack::{self, AuxvInput, StackKind};

/// Address one past the top of the user stack window.
pub const USER_STACK_TOP: u64 = USER_LIMIT;
/// Number of 4 KiB pages mapped for the initial user stack.
pub const USER_STACK_PAGES: u64 = 16;
/// Size in bytes of the initial user stack (64 KiB).
pub const USER_STACK_SIZE: u64 = USER_STACK_PAGES * PAGE_SIZE as u64;
/// Lowest address of the initial user stack.
pub const USER_STACK_BOTTOM: u64 = USER_LIMIT - USER_STACK_SIZE;
/// Size of the dynamic stack reserved at the top of the high region.
pub const USER_HIGH_STACK_SIZE: u64 = 8 * 1024 * 1024;
/// One past the top of the high stack reserve.
pub const USER_HIGH_STACK_TOP: u64 = USER_HIGH_LIMIT;
/// Lowest address of the high stack reserve.
pub const USER_HIGH_STACK_BOTTOM: u64 = USER_HIGH_LIMIT - USER_HIGH_STACK_SIZE;
/// One past the top of the interpreter window.
///
/// The dynamic interpreter is biased to [`USER_HIGH_BASE`] and must stay
/// below this limit, which is also the maximum interpreter file size.
pub const USER_HIGH_INTERP_LIMIT: u64 = USER_HIGH_BASE + 8 * 1024 * 1024;
/// End of the small PIE window used to place position-independent images low.
///
/// Retaining this threshold keeps large PIE images (for example Hyprland,
/// `xpm` and `xwww`) in the high main window while fixed-address images and
/// `brk` may use the full 1 GiB low window.
pub const USER_LOW_DYN_LIMIT: u64 = 0x0080_0000 - USER_STACK_SIZE;

/// Base of the high main-image window.
///
/// A large position-independent image that does not fit in the ~8 MiB low PIE
/// window is biased here so its lowest segment starts at this page. The low
/// brk (and therefore `malloc`) stays at [`USER_BASE`].
pub const USER_HIGH_MAIN_BASE: u64 = USER_HIGH_BASE + 16 * 1024 * 1024;
/// One past the top of the high main-image window.
///
/// Large PIE binaries need room for their load segments plus `.bss`:
/// Hyprland's main image is ~16.5 MiB, Mesa-based tools keep growing and
/// test/toolchain binaries may reserve 64 MiB of `.bss`. The 256 MiB window
/// stays disjoint from the interpreter below and from anonymous `mmap` above.
pub const USER_HIGH_MAIN_LIMIT: u64 = USER_HIGH_BASE + 272 * 1024 * 1024;
/// Highest address the anonymous high mmap region may use.
///
/// One guard page is kept between the mmap ceiling and the dynamic stack so a
/// downward-growing mapping or stack overflow cannot silently meet.
pub const USER_HIGH_MMAP_TOP: u64 = USER_HIGH_STACK_BOTTOM - PAGE_SIZE as u64;
/// Lowest address the anonymous high mmap region may use.
///
/// The mmap allocator grows down from [`USER_HIGH_MMAP_TOP`] and never places a
/// mapping below this floor, which starts right above the large main window.
pub const USER_HIGH_MMAP_FLOOR: u64 = USER_HIGH_MAIN_LIMIT;

pub const USER_RW: PageFlags = PageFlags::READ
    .union(PageFlags::WRITE)
    .union(PageFlags::USER);

/// Entry point, initial stack pointer and initial break for a loaded image.
#[derive(Clone, Copy, Debug)]
pub struct LoadedUser {
    pub entry: u64,
    /// Value for `rsp` at program entry (`argc` is stored there).
    pub stack_top: u64,
    /// Initial program break: the page-aligned end of the highest loadable
    /// segment, or [`USER_BASE`] when the image has none.
    pub brk: u64,
}

/// Load `init` from the initramfs into the supplied page-table builder.
pub fn load<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    initramfs: &[u8],
) -> Option<LoadedUser> {
    let archive = cpio::CpioArchive::parse(initramfs).ok()?;
    let init = archive.find("init")?;
    if !init.is_file() {
        return None;
    }
    let argv = [String::from("init")];
    load_elf(builder, init.data, &argv, &[]).ok()
}

/// Load a fixed static image and its initial stack.
///
/// Parses `elf` through the registered image-format hook and materializes the
/// neutral load segments and static stack profile. Segments are mapped W^X at
/// their linked addresses inside `USER_BASE..USER_STACK_BOTTOM` and the stack
/// occupies `USER_STACK_BOTTOM..USER_LIMIT`. The stack layout is supplied by
/// the registered [`StackKind::Static`] auxv profile with 16 CSPRNG bytes for
/// `AT_RANDOM`; `rsp` is 16-byte aligned.
///
/// Returns `NotSupported` when no image-format or auxv-profile hook is
/// installed, `NoMemory` when the heap or frame pool is exhausted, and
/// `ExecFormatError` for an invalid image or a frame that does not fit.
///
/// The loader runs on the 16 KiB child kernel stack, so page-table updates go
/// through the out-of-line [`map_page`] shim: it keeps the 4 KiB
/// `PageTable::new()` temporaries in one shallow frame instead of inlining
/// several of them into this function's frame.
#[inline(never)]
pub fn load_elf<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    elf: &[u8],
    argv: &[String],
    envp: &[String],
) -> KernelResult<LoadedUser> {
    let info = parse_image_required(elf)?;
    load_elf_info(builder, elf, &info, argv, envp)
}

/// Load a fixed static image whose neutral format info is already parsed.
#[inline(never)]
pub(crate) fn load_elf_info<M: PageTableMemory, F: FrameSource>(
    builder: &mut PageTableBuilder<M, F>,
    elf: &[u8],
    info: &ImageInfo,
    argv: &[String],
    envp: &[String],
) -> KernelResult<LoadedUser> {
    // The kernel owns the stack window and writes it after the image. Reject
    // any segment that would alias it instead of silently overwriting it. The
    // highest segment end also seeds the initial program break.
    let mut image_end = USER_BASE;
    for segment in &info.segments {
        let end = segment
            .vaddr
            .checked_add(segment.mem_size)
            .ok_or(KernelError::ExecFormatError)?;
        if segment.vaddr < USER_LIMIT && end > USER_STACK_BOTTOM {
            return Err(KernelError::ExecFormatError);
        }
        image_end = image_end.max(end);
    }
    let brk = page_align_up(image_end).ok_or(KernelError::ExecFormatError)?;
    if brk > USER_STACK_BOTTOM {
        return Err(KernelError::ExecFormatError);
    }

    let random = crate::crypto::random::at_random();
    let stack_size = stack::size_registered(
        StackKind::Static,
        argv,
        envp,
        None,
        true,
        USER_STACK_TOP,
        USER_STACK_BOTTOM,
    )
    .ok_or(KernelError::ArgumentListTooLong)?;
    let free = USER_STACK_SIZE
        .checked_sub(stack_size)
        .ok_or(KernelError::ArgumentListTooLong)?;
    let pages = free / PAGE_SIZE as u64;
    let slide_pages = if pages == 0 {
        0
    } else {
        crate::crypto::random::random_u64() % (pages + 1)
    };
    let stack_top = USER_STACK_TOP - slide_pages * PAGE_SIZE as u64;
    let stack = stack::build_registered(
        StackKind::Static,
        argv,
        envp,
        None,
        Some(&random),
        AuxvInput {
            page_size: PAGE_SIZE as u64,
            ..AuxvInput::default()
        },
        stack_top,
        USER_STACK_BOTTOM,
    )?;

    crate::dynamic::load_low_image(builder, elf, info).map_err(map_image_error)?;
    crate::dynamic::map_stack_region(builder, &stack, USER_STACK_BOTTOM, USER_STACK_TOP)
        .map_err(map_image_error)?;

    Ok(LoadedUser {
        entry: info.entry,
        stack_top: stack.start,
        brk,
    })
}

/// Size of the initial stack frame for `argv` and `envp`.
///
/// Includes the 16-byte `AT_RANDOM` area reserved by [`load_elf_info`].
/// Returns `None` when the size overflows `usize` or does not fit the static
/// window. Callers use this to report `E2BIG` before cloning an address
/// space; it does not check the 64 KiB limit separately, so compare the result
/// with [`USER_STACK_SIZE`].
pub fn initial_stack_size(argv: &[String], envp: &[String]) -> Option<u64> {
    stack::size_registered(
        StackKind::Static,
        argv,
        envp,
        None,
        true,
        USER_STACK_TOP,
        USER_STACK_BOTTOM,
    )
}

/// Round `address` up to the next 4 KiB boundary, or `None` on overflow.
pub fn page_align_up(address: u64) -> Option<u64> {
    address
        .checked_add(PAGE_SIZE as u64 - 1)
        .map(|value| value & !(PAGE_SIZE as u64 - 1))
}

/// Round `address` down to the previous 4 KiB boundary.
pub fn page_align_down(address: u64) -> u64 {
    address & !(PAGE_SIZE as u64 - 1)
}

mod map;

pub use map::map_page;
pub use map::{map_anon, map_page_bytes, map_page_phys, map_pages_bytes, map_zero_page};

fn map_image_error(error: ElfError) -> KernelError {
    match error {
        ElfError::NoMemory => KernelError::NoMemory,
        _ => KernelError::ExecFormatError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| String::from(*value)).collect()
    }

    #[test]
    fn high_mmap_ceiling_keeps_a_guard_page_below_the_dynamic_stack() {
        assert_eq!(
            USER_HIGH_MMAP_TOP + PAGE_SIZE as u64,
            USER_HIGH_STACK_BOTTOM
        );
    }

    #[test]
    fn high_layout_keeps_interp_main_mmap_and_stack_disjoint() {
        assert_eq!(USER_HIGH_INTERP_LIMIT, USER_HIGH_BASE + 8 * 1024 * 1024);
        assert_eq!(USER_HIGH_MAIN_BASE, USER_HIGH_BASE + 16 * 1024 * 1024);
        assert_eq!(USER_HIGH_MAIN_LIMIT, USER_HIGH_BASE + 272 * 1024 * 1024);
        assert_eq!(USER_HIGH_MMAP_FLOOR, USER_HIGH_MAIN_LIMIT);

        assert_eq!(USER_HIGH_INTERP_LIMIT - USER_HIGH_BASE, 8 * 1024 * 1024);
        assert_eq!(
            USER_HIGH_MAIN_BASE - USER_HIGH_INTERP_LIMIT,
            8 * 1024 * 1024
        );
        assert_eq!(
            USER_HIGH_MAIN_LIMIT - USER_HIGH_MAIN_BASE,
            256 * 1024 * 1024
        );
        assert_eq!(
            USER_HIGH_MMAP_FLOOR - USER_HIGH_MAIN_BASE,
            256 * 1024 * 1024
        );
        assert_eq!(
            USER_HIGH_STACK_BOTTOM - USER_HIGH_MMAP_TOP,
            PAGE_SIZE as u64
        );
        assert_eq!(
            USER_HIGH_STACK_TOP - USER_HIGH_STACK_BOTTOM,
            USER_HIGH_STACK_SIZE
        );
    }

    #[test]
    fn initial_stack_size_stays_in_the_static_window() {
        let argv = strings(&["echo", "hello", "from", "exec"]);
        let envp = strings(&["A=B", "C=D"]);
        let size = initial_stack_size(&argv, &envp).expect("stack size");
        assert_eq!(size % 16, 0);
        assert!(size <= USER_STACK_SIZE);

        let big = String::from("x").repeat(USER_STACK_SIZE as usize);
        assert_eq!(initial_stack_size(core::slice::from_ref(&big), &[]), None);
    }
}
