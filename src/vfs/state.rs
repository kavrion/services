//! Global initial VFS state, mount generation counters and boot setup.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use kavrion_abi::types::Mode;
use kavrion_abi::types::Timespec;
use kernel_core::console::Console;
use kernel_core::sync::{Once, SpinLock};
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::Vfs;
use kernel_fs::{CpioEntrySpec, CpioFs, DevFs, OverlayFs};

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

/// Mount the demo tmpfs and populate it. Only the first call does work.
pub fn init() -> KernelResult<()> {
    INIT.call_once(|| {
        // The console callbacks are global to the devtmpfs driver. Installing
        // them is best effort: without them `console`/`tty` answer `ENXIO`,
        // but the boot path must keep going.
        if kernel_fs::devfs::set_console_io(devfs_console_write, devfs_console_read).is_err() {
            crate::console::EARLY_CONSOLE.write(b"kernel: devfs console error\n");
        }
        // Keep the page cache coherent with writable filesystems (tmpfs,
        // overlay and ext4 RW); immutable cpio never notifies.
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
    // The devtmpfs callback cannot report EINTR; the ISIG signal was already
    // queued inside `console_read`, so a zero-length read is the safest result.
    crate::console_io::console_read(buffer).unwrap_or(0)
}

fn setup() -> KernelResult<()> {
    // Neutral boot layout: a writable root tmpfs, the generic directories
    // needed by the demo tree and mount targets, devtmpfs and demo files. ABI
    // personalities install their own directories/files through the layout
    // hook.
    let tmpfs = Tmpfs::with_mount_data("mode=0755")?;
    #[cfg(any(test, feature = "test-support"))]
    test_support::install_if_unset();
    let mut vfs = VFS.lock();
    vfs.mount_fs("/", &tmpfs, "tmpfs", MountFlags::empty())?;
    for directory in [
        "/etc", "/tmp", "/run", "/bin", "/overlay", "/persist", "/usr", "/lib", "/lib64", "/host",
    ] {
        vfs.mkdir(directory, Mode::new(0o755))?;
    }
    vfs.mkdir("/dev", Mode::new(0o755))?;
    vfs.mount_fs("/dev", &DevFs::new(), "devtmpfs", MountFlags::empty())?;
    vfs.mkdir("/mnt", Mode::new(0o555))?;
    create_file(&vfs, "/hello.txt", 0o644, b"hello from tmpfs\n")?;
    create_file(&vfs, "/motd", 0o644, b"welcome to kavrion\n")?;
    if let Some(hook) = *ROOT_LAYOUT_HOOK.lock() {
        hook(&mut vfs)?;
    }
    match setup_cpio(&mut vfs) {
        Ok(()) => crate::console::EARLY_CONSOLE.write_str("kernel: cpio ok\n"),
        Err(_) => crate::console::EARLY_CONSOLE.write_str("kernel: cpio error\n"),
    }
    match setup_overlay(&mut vfs) {
        Ok(()) => crate::console::EARLY_CONSOLE.write_str("kernel: overlay ok\n"),
        Err(_) => crate::console::EARLY_CONSOLE.write_str("kernel: overlay error\n"),
    }
    Ok(())
}

/// Mount the initramfs cpio as read-only views at `/usr`, `/lib` and `/lib64`.
fn setup_cpio(vfs: &mut Vfs) -> KernelResult<()> {
    let bytes = crate::init::initramfs().ok_or(KernelError::NotFound)?;
    let archive =
        kernel_libs::cpio::CpioArchive::parse(bytes).map_err(|_| KernelError::Corrupted)?;
    let mut entries = Vec::with_capacity(archive.len());
    for entry in archive.entries() {
        entries.push(CpioEntrySpec {
            name: entry.name,
            mode: entry.mode,
            data: entry.data,
        });
    }
    for (target, prefix) in [("/usr", "usr"), ("/lib", "lib"), ("/lib64", "lib64")] {
        let filesystem = CpioFs::new(prefix, &entries)?;
        vfs.mount_fs(target, &filesystem, "initramfs", MountFlags::RDONLY)?;
    }
    Ok(())
}

/// Build the overlay demo at `/overlay`: a read-only tmpfs lower with
/// `hello.txt` and `dir/a`, an empty writable tmpfs upper and an unused work
/// tmpfs. Writes and whiteouts land in the upper layer.
fn setup_overlay(vfs: &mut Vfs) -> KernelResult<()> {
    let lower_fs = Tmpfs::new();
    let upper_fs = Tmpfs::new();
    let work_fs = Tmpfs::new();
    let lower = lower_fs.root();
    let upper = upper_fs.root();
    let work = work_fs.root();

    let hello = lower.create("hello.txt", Mode::new(0o644))?;
    hello.write(0, b"hello from overlay\n")?;
    let dir = lower.mkdir("dir", Mode::new(0o755))?;
    let a = dir.create("a", Mode::new(0o644))?;
    a.write(0, b"a\n")?;

    let overlay = OverlayFs::new(lower, upper, work)?;
    vfs.mount_fs("/overlay", &overlay, "overlay", MountFlags::empty())
}

/// Mount a read-only fixture exposing `/tmp/link -> /hello.txt`.
///
/// The current `Inode` API has no tmpfs symlink constructor, so host tests use
/// a tiny cpio archive mounted over `/tmp` for the duration of the readlink
/// test and unmount it afterwards.
#[cfg(any(test, feature = "test-support"))]
pub fn mount_readlink_fixture() -> KernelResult<()> {
    const ENTRIES: [CpioEntrySpec; 1] = [CpioEntrySpec {
        name: "link",
        mode: 0o120777,
        data: b"/hello.txt",
    }];
    let filesystem = CpioFs::new("", &ENTRIES)?;
    VFS.lock()
        .mount_fs("/tmp", &filesystem, "readlink-test", MountFlags::empty())
}

fn create_file(vfs: &Vfs, path: &str, mode: u32, contents: &[u8]) -> KernelResult<()> {
    let inode = vfs.create(path, Mode::new(mode))?;
    if !contents.is_empty() {
        inode.write(0, contents)?;
    }
    Ok(())
}
