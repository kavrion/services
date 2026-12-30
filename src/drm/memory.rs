//! Frame storage for DRM dumb buffers.
//!
//! Bare-metal and UEFI builds allocate physically contiguous frames from the
//! boot allocator, zero them through the identity map and return them when the
//! owning dumb buffer is dropped. Host tests (and host `clippy` builds) only
//! track page-aligned fake physical ranges because they cannot touch RAM.

#[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
use kernel_core::mem::Frame;

use kernel_core::mem::PAGE_SIZE;

/// Size of one page.
const PAGE: u64 = PAGE_SIZE as u64;

/// Host-only fake physical base for a dumb buffer.
#[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
static NEXT_FAKE_PHYS: AtomicU64 = AtomicU64::new(0x0000_0100_0000_0000);

/// Physically contiguous frame run owned by one dumb buffer.
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
#[derive(Clone, Copy)]
struct FrameRun {
    first: Frame,
    count: usize,
}

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn release_frame_run(frames: FrameRun) {
    crate::init::with_frames(|allocator| {
        for offset in 0..frames.count {
            allocator.free_frame(Frame::from_number(
                frames.first.number().saturating_add(offset as u64),
            ));
        }
    });
}

/// Memory behind one dumb buffer.
pub struct DumbMemory {
    #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
    frames: FrameRun,
    #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
    base: u64,
}

impl DumbMemory {
    /// Allocate and zero a frame run for `byte_len` bytes.
    pub fn alloc(byte_len: u64) -> Option<Self> {
        let pages = byte_len.div_ceil(PAGE);
        if pages == 0 {
            return None;
        }
        let _count = usize::try_from(pages).ok()?;
        #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
        {
            let length = _count.checked_mul(PAGE_SIZE)?;
            let first = crate::init::with_frames(|frames| frames.alloc_contiguous(_count))?;
            let frames = FrameRun {
                first,
                count: _count,
            };
            if kernel_core::phys::zero_identity(first.start().get(), length).is_err() {
                release_frame_run(frames);
                return None;
            }
            Some(Self { frames })
        }
        #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
        {
            let size = pages.checked_mul(PAGE)?;
            let base = NEXT_FAKE_PHYS.fetch_add(size, Ordering::Relaxed);
            if base == 0 || base.checked_add(size).is_none() || !base.is_multiple_of(PAGE) {
                return None;
            }
            Some(Self { base })
        }
    }

    /// Physical address of the first page.
    pub fn base_phys(&self) -> u64 {
        #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
        {
            self.frames.first.start().get()
        }
        #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
        {
            self.base
        }
    }

    /// Byte slice over the buffer's frame run (bare metal) or an empty slice
    /// on host builds where frames have no backing memory.
    #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
    pub fn as_slice(&self) -> &[u8] {
        let length = self.frames.count.saturating_mul(PAGE_SIZE);
        kernel_core::phys::slice_identity(self.frames.first.start().get(), length).unwrap_or(&[])
    }

    #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
    pub fn as_slice(&self) -> &[u8] {
        &[]
    }
}

impl Drop for DumbMemory {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
        release_frame_run(self.frames);
    }
}
