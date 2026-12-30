//! Global initial VFS state, mount generation counters and boot setup.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use kavrion_abi::types::Timespec;
use kernel_core::console::Console;
use kernel_core::sync::{Once, SpinLock};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::Vfs;

/// Portable metadata subset reported by the `stat` family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// Non-zero filesystem/device identifier used to populate `st_dev`.
    pub dev: u64,
    /// Opaque device identifier for `st_rdev` on device nodes; the active ABI
    /// personality owns its major/minor layout.
    pub rdev: u64,
    pub ino: u64,
    pub mode: u32,
    pub size: u64,
    /// Allocated size in 512-byte blocks; 0 means derive from `size`.
    pub blocks: u64,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            dev: 0,
            rdev: 0,
            ino: 0,
            mode: 0,
            size: 0,
            blocks: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime: Timespec::ZERO,
            mtime: Timespec::ZERO,
            ctime: Timespec::ZERO,
        }
    }
}

pub static VFS: SpinLock<Vfs> = SpinLock::new(Vfs::new());
static INIT: Once = Once::new();
static INIT_OK: AtomicBool = AtomicBool::new(false);
/// Monotonic generation of the visible mount table.
///
/// Mount-table readers poll this counter to receive one edge-triggered
/// notification per visible mount change.
static MOUNT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Paths whose change notification must wait until the caller releases its
/// descriptor or filesystem locks. A driver hook may run from inside
/// `Inode::write`, which the descriptor layer calls under the object lock.
static PENDING_NOTIFY_PATHS: SpinLock<Vec<String>> = SpinLock::new(Vec::new());
/// Number of queued paths in [`PENDING_NOTIFY_PATHS`]; lets the no-watcher
/// fast path avoid taking the lock when nothing was queued.
static PENDING_NOTIFY_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Prefix of the synthetic mount targets used before a detached mount is
/// attached to a user-visible path.
///
/// The component is a single level below `/` so the VFS walker finds the
/// mount exact match without requiring a parent directory, and the entries are
/// filtered out of `mount_table()`/`mount_table_try()` so mount IDs never
/// expose them.
pub const DETACHED_MOUNT_PREFIX: &str = "/@kavrion-mnt-";

/// Serializes host tests that touch the global VFS and descriptor state.
#[cfg(any(test, feature = "test-support"))]
pub static TEST_LOCK: SpinLock<()> = SpinLock::new(());

/// Take the deferred change notifications queued by driver hooks.
pub fn take_pending_notify_paths() -> Vec<String> {
    if PENDING_NOTIFY_COUNT.load(Ordering::Acquire) == 0 {
        return Vec::new();
    }
    let mut pending = PENDING_NOTIFY_PATHS.lock();
    let paths = core::mem::take(&mut *pending);
    PENDING_NOTIFY_COUNT.store(0, Ordering::Release);
    paths
}

/// Queue one deferred change notification path for an ABI/driver hook.
///
/// The neutral queue is bounded at 256 entries; overflow entries are dropped.
pub fn queue_pending_notify_path(path: String) {
    let mut pending = PENDING_NOTIFY_PATHS.lock();
    if pending.len() < 256 {
        pending.push(path);
        PENDING_NOTIFY_COUNT.store(pending.len(), Ordering::Release);
    }
}

/// Hook installing ABI-specific root directories and bootstrap nodes during
/// VFS setup.
pub type RootLayoutHook = fn(&mut Vfs) -> KernelResult<()>;

static ROOT_LAYOUT_HOOK: SpinLock<Option<RootLayoutHook>> = SpinLock::new(None);

/// Install the ABI root-layout policy called by [`init`]/setup.
pub fn set_root_layout_hook(hook: RootLayoutHook) {
    *ROOT_LAYOUT_HOOK.lock() = Some(hook);
}

/// Remove the ABI root-layout policy, restoring the neutral default layout.
pub fn clear_root_layout_hook() {
    *ROOT_LAYOUT_HOOK.lock() = None;
}

/// Current visible mount-table generation.
pub fn mount_generation() -> u64 {
    MOUNT_GENERATION.load(Ordering::Acquire)
}

pub fn bump_mount_generation() {
    MOUNT_GENERATION.fetch_add(1, Ordering::Release);
}

pub fn bump_result(result: KernelResult<()>) -> KernelResult<()> {
    if result.is_ok() {
        bump_mount_generation();
    }
    result
}

/// True when `path` names an internal detached-mount target.
pub fn is_detached_mount_path(path: &str) -> bool {
    path.starts_with(DETACHED_MOUNT_PREFIX)
}

#[cfg(any(test, feature = "test-support"))]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub use test_support::mount_readlink_fixture;

/// Mount the neutral root tmpfs and invoke the installed bootstrap hook. Only
/// the first call does work.
pub fn init() -> KernelResult<()> {
    INIT.call_once(|| {
        // The console callbacks are global to the device filesystem driver.
        // Installing them is best effort: without them `console`/`tty` answer
        // `ENXIO`, but the boot path must keep going.
        if kernel_fs::devfs::set_console_io(devfs_console_write, devfs_console_read).is_err() {
            crate::console::EARLY_CONSOLE.write(b"kernel: devfs console error\n");
        }
        // Keep the page cache coherent with writable filesystems (memory,
        // copy-on-write and block filesystems); immutable cpio never notifies.
        kernel_fs::set_modify_hook(crate::page_cache::invalidate);
        crate::page_cache::set_capacity(crate::page_cache::capacity_for_memory(
            kernel_fs::tmpfs::total_memory_bytes(),
        ));
        // Slot 0 gets the console descriptors first; process::init installs
        // PID 1's table again once the process exists.
        INIT_OK.store(
            setup().is_ok() && crate::fd::fd_init(0).is_ok(),
            Ordering::Release,
        );
    });
    if INIT_OK.load(Ordering::Acquire) {
        Ok(())
    } else {
        Err(KernelError::Io)
    }
}

fn devfs_console_write(bytes: &[u8]) {
    crate::console::EARLY_CONSOLE.write(bytes);
}

fn devfs_console_read(buffer: &mut [u8]) -> usize {
    // The device filesystem callback cannot report EINTR; the ISIG signal was
    // already queued inside `console_read`, so a zero-length read is the
    // safest result.
    crate::console_io::console_read(buffer).unwrap_or(0)
}

fn setup() -> KernelResult<()> {
    // Neutral boot layout: a writable root tmpfs plus the installed bootstrap
    // hook. ABI personalities and host tests install their own directories,
    // mounts and files through the layout hook.
    let tmpfs = Tmpfs::new();
    #[cfg(any(test, feature = "test-support"))]
    test_support::install_if_unset();
    let mut vfs = VFS.lock();
    vfs.mount_fs("/", &tmpfs, "tmpfs", MountFlags::empty())?;
    let hook = *ROOT_LAYOUT_HOOK.lock();
    if let Some(hook) = hook {
        hook(&mut vfs)?;
    }
    Ok(())
}
