//! Service-side frame allocator and address-space helper state.
//!
//! The composition root owns boot sequencing; services use these helpers to
//! allocate frames and clone/destroy user address spaces.

use kernel_core::KernelResult;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::Frame;
use kernel_core::paging::IdentityPageMemory;
use kernel_core::sync::SpinLock;

static FRAME_ALLOCATOR: SpinLock<BitmapFrameAllocator> = SpinLock::new(BitmapFrameAllocator::new());
static INITRAMFS: SpinLock<Option<&'static [u8]>> = SpinLock::new(None);
static KERNEL_IMAGE: SpinLock<Option<&'static [u8]>> = SpinLock::new(None);

/// Install the boot initramfs slice captured by the composition root.
pub fn set_initramfs(image: &'static [u8]) {
    *INITRAMFS.lock() = Some(image);
}

/// Install the loaded kernel image slice captured by the composition root.
pub fn set_kernel_image(image: &'static [u8]) {
    *KERNEL_IMAGE.lock() = Some(image);
}

/// Run `f` with exclusive access to the global physical frame allocator.
pub fn with_frames<R>(f: impl FnOnce(&mut BitmapFrameAllocator) -> R) -> R {
    let mut allocator = FRAME_ALLOCATOR.lock();
    f(&mut allocator)
}

/// The boot initramfs image, once captured.
pub fn initramfs() -> Option<&'static [u8]> {
    *INITRAMFS.lock()
}

/// The loaded kernel image, once captured.
pub fn kernel_image() -> Option<&'static [u8]> {
    *KERNEL_IMAGE.lock()
}

/// Clone both user regions of `parent_root` into a fresh address space.
pub fn clone_address_space(parent_root: Frame) -> KernelResult<Frame> {
    with_frames(|allocator| {
        let mut frames = &mut *allocator;
        kernel_core::user_space::clone_user_space(&mut IdentityPageMemory, &mut frames, parent_root)
    })
}

/// Create a fresh empty user address space sharing `parent_root`'s kernel
/// mappings without copying any of its user pages.
pub fn fresh_address_space(parent_root: Frame) -> KernelResult<Frame> {
    with_frames(|allocator| {
        let mut frames = &mut *allocator;
        kernel_core::user_space::fresh_user_space(&mut IdentityPageMemory, &mut frames, parent_root)
    })
}

/// Release an address space that is no longer installed in CR3.
pub fn destroy_address_space(root: Frame) {
    let _ = with_frames(|allocator| {
        let mut frames = &mut *allocator;
        kernel_core::user_space::destroy_user_space(&mut IdentityPageMemory, &mut frames, root)
    });
}
