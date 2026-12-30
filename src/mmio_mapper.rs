//! Service-side binding for the core MMIO mapper.
//!
//! The page-table mapping implementation and the `unsafe impl MmioMapper`
//! marker live in `kernel_core::mmio_mapper`. This module only registers the
//! frame-allocator scope used while mapping BAR windows.

use kernel_core::KernelResult;
use kernel_core::frame::BitmapFrameAllocator;

pub use kernel_core::mmio_mapper::{
    ActivePageTablesMapper, MAX_MMIO_RANGES, MMIO_MAP_FLAGS, MMIO_WINDOW_BASE, MMIO_WINDOW_SIZE,
    MmioWindow,
};

fn map_with_frames(
    f: &mut dyn FnMut(&mut BitmapFrameAllocator) -> KernelResult<()>,
) -> KernelResult<()> {
    crate::init::with_frames(|frames| f(frames))
}

/// Install the service frame-allocator callback in the core mapper.
pub fn install_frame_hook() {
    kernel_core::mmio_mapper::set_frame_hook(map_with_frames);
}
