use super::*;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use kavrion_abi::types::seek;
use kernel_fs::vfs::{S_IFBLK, S_IFLNK};

const HELLO: &[u8] = b"hello from tmpfs\n";

/// Dispositivo de bloque en memoria para los tests de devfs y mount.
pub struct MockBlockDevice {
    data: Vec<u8>,
}

impl BlockDevice for MockBlockDevice {
    fn block_size(&self) -> u32 {
        512
    }

    fn read_blocks(&self, first: u64, buffer: &mut [u8]) -> KernelResult<()> {
        if buffer.is_empty() || !buffer.len().is_multiple_of(512) {
            return Err(KernelError::InvalidArgument);
        }
        let start = usize::try_from(first)
            .ok()
            .and_then(|block| block.checked_mul(512))
            .ok_or(KernelError::InvalidArgument)?;
        let end = start
            .checked_add(buffer.len())
            .ok_or(KernelError::InvalidArgument)?;
        let source = self.data.get(start..end).ok_or(KernelError::Io)?;
        buffer.copy_from_slice(source);
        Ok(())
    }
}

/// Vacía el registro global de bloque al terminar el test, incluso con panic.
pub struct BlockRegistryReset;

impl Drop for BlockRegistryReset {
    fn drop(&mut self) {
        kernel_fs::devfs::reset_block_devices();
    }
}

pub fn register_mock_block(name: &str, sectors: usize) -> Arc<dyn BlockDevice> {
    let mut data = vec![0u8; sectors * 512];
    for (index, chunk) in data.chunks_mut(512).enumerate() {
        chunk.fill(index as u8);
    }
    let size = data.len() as u64;
    let device: Arc<dyn BlockDevice> = Arc::new(MockBlockDevice { data });
    kernel_fs::devfs::register_block_device(name, Arc::clone(&device), size, true).unwrap();
    device
}

pub fn setup() {
    init().unwrap();
    fd_init(0).unwrap();
}

#[test]
fn init_open_read_seek_and_close() {
    let _guard = TEST_LOCK.lock();
    setup();
    let fd = open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert!(fd >= 3);

    let mut buffer = [0u8; 32];
    let first = read(fd, &mut buffer).unwrap();
    assert_eq!(&buffer[..first], HELLO);
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let mut again = [0u8; 32];
    let second = read(fd, &mut again).unwrap();
    assert_eq!(&again[..second], HELLO);
    assert_eq!(lseek(fd, 0, seek::END).unwrap(), HELLO.len() as u64);
    close(fd).unwrap();
}

#[test]
fn open_missing_is_enoent_and_root_lists_demo_tree() {
    let _guard = TEST_LOCK.lock();
    setup();
    assert_eq!(
        open("/missing", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::NotFound
    );

    let fd = open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    let mut entries = Vec::new();
    while let Some(entry) = next_dir_entry(fd).unwrap() {
        entries.push(entry);
    }
    for name in [".", "..", "dev", "etc", "hello.txt", "motd", "tmp"] {
        assert!(
            entries.iter().any(|entry| entry.name == name),
            "missing {name}"
        );
    }
    let hello = entries
        .iter()
        .find(|entry| entry.name == "hello.txt")
        .unwrap();
    assert_eq!(hello.file_type, kernel_fs::vfs::FileType::File);
    assert!(hello.ino.get() > 0);
    let dev = entries.iter().find(|entry| entry.name == "dev").unwrap();
    assert_eq!(dev.file_type, kernel_fs::vfs::FileType::Dir);

    assert_eq!(next_dir_entry(fd).unwrap(), None);
    close(fd).unwrap();
}

#[test]
fn directory_iteration_respects_seek_and_completion() {
    let _guard = TEST_LOCK.lock();
    setup();
    let fd = open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();

    let first = next_dir_entry(fd).unwrap().expect("first entry");
    assert_eq!(first.name, ".");
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let again = next_dir_entry(fd).unwrap().expect("re-read first entry");
    assert_eq!(again.name, ".");
    let mut count = 1;
    while next_dir_entry(fd).unwrap().is_some() {
        count += 1;
    }
    assert!(count > 1);
    assert_eq!(next_dir_entry(fd).unwrap(), None);
    close(fd).unwrap();
}

#[test]
fn create_write_read_tracks_the_offset() {
    let _guard = TEST_LOCK.lock();
    setup();
    let path = "/vfs-create-test";
    let fd = open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(write(fd, b"abcdef").unwrap(), 6);
    assert_eq!(lseek(fd, 2, seek::SET).unwrap(), 2);
    assert_eq!(write(fd, b"XY").unwrap(), 2);
    assert_eq!(lseek(fd, 0, seek::SET).unwrap(), 0);
    let mut buffer = [0u8; 6];
    assert_eq!(read(fd, &mut buffer).unwrap(), 6);
    assert_eq!(&buffer, b"abXYef");
    assert_eq!(lseek(fd, 0, seek::END).unwrap(), 6);
    close(fd).unwrap();

    assert_eq!(
        open(
            path,
            OpenFlags::CREAT | OpenFlags::EXCL | OpenFlags::RDONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::AlreadyExists
    );
    VFS.lock().unlink(path).unwrap();
}

#[test]
fn error_paths() {
    let _guard = TEST_LOCK.lock();
    setup();

    close(0).unwrap();
    assert_eq!(close(0).unwrap_err(), KernelError::BadHandle);
    close(1).unwrap();
    close(2).unwrap();
    assert_eq!(close(2).unwrap_err(), KernelError::BadHandle);
    assert_eq!(close(999).unwrap_err(), KernelError::BadHandle);
    assert_eq!(
        open("/hello.txt", OpenFlags(0o3), Mode::new(0)).unwrap_err(),
        KernelError::InvalidArgument
    );

    let fd = open("/motd", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        lseek(fd, -1, seek::SET).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(lseek(fd, 0, 99).unwrap_err(), KernelError::InvalidArgument);
    assert_eq!(next_dir_entry(fd).unwrap_err(), KernelError::NotADirectory);
    close(fd).unwrap();

    let mut empty = [];
    assert_eq!(read(1, &mut empty).unwrap_err(), KernelError::BadHandle);
}

#[test]
fn stat_path_reports_the_demo_tree() {
    use kernel_fs::vfs::{S_IFDIR, S_IFREG};

    let _guard = TEST_LOCK.lock();
    setup();

    let root = stat_path("/").unwrap();
    assert_eq!(root.ino, 1);
    assert_eq!(root.mode, S_IFDIR | 0o755);
    assert_eq!(root.size, 0);

    let hello = stat_path("/hello.txt").unwrap();
    assert!(hello.ino > 1);
    assert_eq!(hello.mode, S_IFREG | 0o644);
    assert_eq!(hello.size, HELLO.len() as u64);
    assert_eq!(stat_path("hello.txt").unwrap(), hello);
    assert_eq!(stat_path("./hello.txt").unwrap(), hello);

    assert_eq!(stat_path("").unwrap_err(), KernelError::InvalidArgument);
    assert_eq!(stat_path("/missing").unwrap_err(), KernelError::NotFound);
    assert!(access_path("/").is_ok());
    assert_eq!(access_path("/missing").unwrap_err(), KernelError::NotFound);
}

#[test]
fn stat_fd_reports_console_and_open_files() {
    let _guard = TEST_LOCK.lock();
    setup();

    for fd in 0..3u64 {
        let meta = stat_fd(fd).unwrap();
        assert_eq!(meta.ino, fd + 1);
        assert_eq!(meta.mode, S_IFCHR | 0o620);
        assert_eq!(meta.size, 0);
    }
    assert_eq!(stat_fd(999).unwrap_err(), KernelError::BadHandle);

    let dir = open(
        "/",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0o755),
    )
    .unwrap();
    assert_eq!(stat_fd(dir).unwrap(), stat_path("/").unwrap());
    close(dir).unwrap();

    let fd = open("/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(stat_fd(fd).unwrap(), stat_path("/hello.txt").unwrap());
    close(fd).unwrap();
    assert_eq!(stat_fd(fd).unwrap_err(), KernelError::BadHandle);
}

#[test]
fn setup_creates_neutral_mount_targets_without_abi_layout() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/proc");
    let _ = umount("/sys/fs/cgroup");
    let _ = umount("/sys");
    assert_eq!(stat_path("/proc").unwrap_err(), KernelError::NotFound);
    assert_eq!(
        stat_path("/sys/fs/cgroup").unwrap_err(),
        KernelError::NotFound
    );
    let mnt = stat_path("/mnt").unwrap();
    assert_eq!(mnt.mode, S_IFDIR | 0o555);
}

static UNMOUNT_CALLS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static UNMOUNT_DETACH: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn test_virtual_mount(
    target: &str,
    source: &str,
    fstype: &str,
    flags: MountFlags,
    data: &str,
) -> KernelResult<bool> {
    if fstype != "virtual" {
        return Ok(false);
    }
    mount_filesystem(target, source, &kernel_fs::Tmpfs::new(), flags, data)?;
    Ok(true)
}

fn test_unmount_hook(_target: &str, detach: bool) {
    UNMOUNT_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    UNMOUNT_DETACH.store(detach, core::sync::atomic::Ordering::Relaxed);
}

struct VirtualHookGuard;

impl Drop for VirtualHookGuard {
    fn drop(&mut self) {
        clear_virtual_mount_hook();
        clear_unmount_hook();
    }
}

#[test]
fn virtual_mount_and_unmount_hooks_handle_abi_filesystems() {
    let _guard = TEST_LOCK.lock();
    setup();
    let _ = umount("/mnt");
    let _hooks = VirtualHookGuard;
    set_virtual_mount_hook(test_virtual_mount);
    set_unmount_hook(test_unmount_hook);
    UNMOUNT_CALLS.store(0, core::sync::atomic::Ordering::Relaxed);

    mount("/mnt", "virtual", "virtual", 0).unwrap();
    assert_eq!(
        mount_table()
            .iter()
            .find(|point| point.target() == "/mnt")
            .map(|point| point.flags()),
        Some(MountFlags::empty())
    );
    // Re-mounting an occupied target replaces the previous mount.
    mount("/mnt", "virtual", "virtual", 0).unwrap();
    assert_eq!(
        mount_table()
            .iter()
            .filter(|point| point.target() == "/mnt")
            .count(),
        1
    );
    umount_with_request("/mnt", UmountRequest::Detach).unwrap();
    assert_eq!(UNMOUNT_CALLS.load(core::sync::atomic::Ordering::Relaxed), 1);
    assert!(UNMOUNT_DETACH.load(core::sync::atomic::Ordering::Relaxed));
}

#[test]
fn pending_notify_paths_are_bounded_and_drained() {
    let _guard = TEST_LOCK.lock();
    let _ = take_pending_notify_paths();
    queue_pending_notify_path(String::from("/tmp/notify-a"));
    assert_eq!(
        take_pending_notify_paths(),
        vec![String::from("/tmp/notify-a")]
    );
    for index in 0..300 {
        queue_pending_notify_path(format!("/tmp/notify-{index}"));
    }
    assert_eq!(take_pending_notify_paths().len(), 256);
    assert!(take_pending_notify_paths().is_empty());
}

mod mounts;
