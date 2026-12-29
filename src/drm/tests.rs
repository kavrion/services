//! Host tests for the DRM node registration and descriptor routing.

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_fs::vfs::S_IFCHR;
use kernel_gfx::drm::DrmError;

use super::*;

const TEST_DRM_NODE_MAJOR: u32 = 240;
const TEST_DRM_PRIMARY_MINOR: u32 = 3;
const TEST_DRM_RENDER_NODE_MINOR: u32 = 40;

fn setup() {
    crate::vfs::init().unwrap();
    crate::fd::fd_init(0).unwrap();
    devfs::reset_char_devices();
}

fn cleanup() {
    crate::fd::fd_close_all(0);
    crate::fd::fd_init(0).unwrap();
    devfs::reset_char_devices();
    clear_ioctl_hook();
    clear_file_open_hook();
    clear_file_close_hook();
    clear_vt_switch_hook();
    clear_node_numbers();
}

#[test]
fn kernel_error_maps_every_drm_error() {
    assert_eq!(kernel_error(DrmError::NotFound), KernelError::NotFound);
    assert_eq!(kernel_error(DrmError::OutOfMemory), KernelError::NoMemory);
    assert_eq!(kernel_error(DrmError::Busy), KernelError::Busy);
    assert_eq!(
        kernel_error(DrmError::InvalidArgument),
        KernelError::InvalidArgument
    );
    assert_eq!(
        kernel_error(DrmError::NotSupported),
        KernelError::NotATerminal
    );
    assert_eq!(kernel_error(DrmError::NoSpace), KernelError::NoSpaceLeft);
    assert_eq!(
        kernel_error(DrmError::AccessDenied),
        KernelError::PermissionDenied
    );
    assert_eq!(
        kernel_error(DrmError::OperationNotSupported),
        KernelError::OperationNotSupported
    );
}

fn test_hook(file: &file::DrmFile, request: u32, arg: u64) -> KernelResult<i64> {
    match request {
        1 => Ok(arg as i64),
        3 if file.is_render() => Ok(3),
        _ => Err(KernelError::NotATerminal),
    }
}

#[test]
fn init_publishes_a_root_only_card_node() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    set_node_numbers(
        TEST_DRM_NODE_MAJOR,
        TEST_DRM_PRIMARY_MINOR,
        TEST_DRM_RENDER_NODE_MINOR,
    );

    init().unwrap();
    let numbers = devfs::char_device_numbers();
    assert!(numbers.iter().any(|(name, major, minor)| {
        name == "dri/card0" && *major == TEST_DRM_NODE_MAJOR && *minor == TEST_DRM_PRIMARY_MINOR
    }));
    assert!(numbers.iter().any(|(name, major, minor)| {
        name == "dri/renderD128"
            && *major == TEST_DRM_NODE_MAJOR
            && *minor == TEST_DRM_RENDER_NODE_MINOR
    }));
    let metadata = crate::vfs::stat_path(CARD_DEVICE_PATH).unwrap();
    assert_eq!(metadata.mode, S_IFCHR | 0o600);
    assert_eq!(metadata.size, 0);
    let entry = devfs::char_device("dri/card0").unwrap();
    assert!(!entry.is_tty());

    let fd = crate::fd::fd_open(0, CARD_DEVICE_PATH, OpenFlags::RDWR, Mode::new(0o600)).unwrap();
    let stat = crate::fd::fd_stat(0, fd).unwrap();
    assert_eq!(stat.mode, S_IFCHR | 0o600);
    assert_eq!(crate::fd::fd_is_tty(0, fd), Some(false));
    assert_eq!(crate::fd::fd_access(0, fd), Some((true, true)));
    assert_eq!(
        crate::fd::fd_lseek(0, fd, 0, 0).unwrap_err(),
        KernelError::NotSeekable
    );

    // Without an ABI personality hook raw ioctls are unsupported.
    assert_eq!(
        crate::fd::fd_char_ioctl(0, fd, 1, 0),
        Err(KernelError::NotATerminal)
    );
    set_ioctl_hook(test_hook);
    assert!(ioctl_hook_installed());
    assert_eq!(crate::fd::fd_char_ioctl(0, fd, 1, 9), Ok(Some(9)));
    assert_eq!(
        crate::fd::fd_char_ioctl(0, fd, 0xdead_beef, 0),
        Err(KernelError::NotATerminal)
    );
    assert!(devfs::char_device("dri/renderD128").is_ok());
    let render_meta = crate::vfs::stat_path(RENDER_DEVICE_PATH).unwrap();
    assert_eq!(render_meta.mode, S_IFCHR | 0o600);
    let render_fd =
        crate::fd::fd_open(0, RENDER_DEVICE_PATH, OpenFlags::RDWR, Mode::new(0o600)).unwrap();
    let render_file = crate::fd::fd_object(0, render_fd).unwrap();
    let render_file = render_file.lock();
    let is_render = matches!(&*render_file, crate::fd::FdObject::CharDevice(_));
    drop(render_file);
    assert!(is_render);
    assert_eq!(crate::fd::fd_char_ioctl(0, render_fd, 1, 5), Ok(Some(5)));
    crate::fd::fd_close(0, render_fd).unwrap();
    assert!(matches!(
        crate::fd::fd_char_mmap(0, fd, 0, 4096),
        Err(KernelError::NotFound)
    ));
    assert!(matches!(
        crate::fd::fd_char_mmap(0, fd, 1, 4096),
        Err(KernelError::InvalidArgument)
    ));
    crate::fd::fd_close(0, fd).unwrap();

    cleanup();
}

#[test]
fn init_is_idempotent_only_until_unregister() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    set_node_numbers(
        TEST_DRM_NODE_MAJOR,
        TEST_DRM_PRIMARY_MINOR,
        TEST_DRM_RENDER_NODE_MINOR,
    );
    init().unwrap();
    assert_eq!(init().err(), Some(KernelError::AlreadyExists));
    devfs::unregister_char_device("dri/card0").unwrap();
    devfs::unregister_char_device("dri/renderD128").unwrap();
    assert_eq!(
        devfs::char_device("dri/card0").err(),
        Some(KernelError::NotFound)
    );
    assert!(init().is_ok());
    cleanup();
}

#[test]
fn node_numbers_default_neutral_and_are_configurable() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(node_numbers(), DrmNodeNumbers::NEUTRAL);
    set_node_numbers(
        TEST_DRM_NODE_MAJOR,
        TEST_DRM_PRIMARY_MINOR,
        TEST_DRM_RENDER_NODE_MINOR,
    );
    assert_eq!(
        node_numbers(),
        DrmNodeNumbers {
            card_major: TEST_DRM_NODE_MAJOR,
            card_minor: TEST_DRM_PRIMARY_MINOR,
            render_minor: TEST_DRM_RENDER_NODE_MINOR,
        }
    );
    cleanup();
}

#[test]
fn file_lifecycle_hooks_receive_identity_and_render_flag() {
    use alloc::vec::Vec;
    use kernel_core::sync::SpinLock;

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    static OPEN: SpinLock<Vec<(usize, u64, bool)>> = SpinLock::new(Vec::new());
    static CLOSE: SpinLock<Vec<(usize, u64, bool)>> = SpinLock::new(Vec::new());
    fn on_open(backend_key: usize, file_id: u64, render: bool) {
        OPEN.lock().push((backend_key, file_id, render));
    }
    fn on_close(backend_key: usize, file_id: u64, render: bool) {
        CLOSE.lock().push((backend_key, file_id, render));
    }
    OPEN.lock().clear();
    CLOSE.lock().clear();
    set_file_open_hook(on_open);
    set_file_close_hook(on_close);

    let backend: Arc<dyn DrmBackendOps> = Arc::new(DrmBackend::new());
    let card = file::DrmFile::new(Arc::clone(&backend));
    let key = card.backend_key();
    let card_id = card.file_id();
    assert_eq!(*OPEN.lock(), [(key, card_id, false)]);
    assert!(!card.is_render());
    drop(card);
    assert_eq!(*CLOSE.lock(), [(key, card_id, false)]);

    let render = file::DrmFile::new_render(Arc::clone(&backend));
    let render_id = render.file_id();
    assert_eq!(
        *OPEN.lock(),
        [(key, card_id, false), (key, render_id, true)]
    );
    assert!(render.is_render());
    drop(render);
    assert_eq!(
        *CLOSE.lock(),
        [(key, card_id, false), (key, render_id, true)]
    );
    cleanup();
}

#[test]
fn notify_vt_switch_invokes_the_installed_hook() {
    use core::sync::atomic::{AtomicU64, Ordering};

    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    static CALLS: AtomicU64 = AtomicU64::new(0);
    fn on_vt_switch() {
        CALLS.fetch_add(1, Ordering::Relaxed);
    }
    CALLS.store(0, Ordering::Relaxed);
    set_vt_switch_hook(on_vt_switch);
    notify_vt_switch();
    notify_vt_switch();
    assert_eq!(CALLS.load(Ordering::Relaxed), 2);
    cleanup();
}

#[test]
fn backend_selection_keeps_memory_and_accepts_virtio() {
    use kernel_drivers::virtio_gpu::{MockGpu, VirtioGpu2D};

    let memory = choose_backend(None);
    assert_eq!(memory.kind(), BackendKind::Memory);

    let gpu = VirtioGpu2D::new(MockGpu::new(), 1).unwrap();
    let virtio: Arc<dyn DrmBackendOps> = Arc::new(VirtioGpuBackend::new(gpu, 1024, 768));
    let selected = choose_backend(Some(virtio));
    assert_eq!(selected.kind(), BackendKind::VirtioGpu);
}
