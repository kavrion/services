//! Host tests for the DRM node registration and descriptor routing.

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_fs::vfs::S_IFCHR;
use kernel_gfx::drm::DrmError;

use super::*;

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
        2 if file.is_master() => Ok(2),
        3 if file.is_render() => Ok(3),
        _ => Err(KernelError::NotATerminal),
    }
}

#[test]
fn init_publishes_a_root_only_card_node() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    init().unwrap();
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
    assert_eq!(crate::fd::fd_char_ioctl(0, fd, 2, 0), Ok(Some(2)));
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
fn backend_selection_keeps_memory_and_accepts_virtio() {
    use kernel_drivers::virtio_gpu::{MockGpu, VirtioGpu2D};

    let memory = choose_backend(None);
    assert_eq!(memory.kind(), BackendKind::Memory);

    let gpu = VirtioGpu2D::new(MockGpu::new(), 1).unwrap();
    let virtio: Arc<dyn DrmBackendOps> = Arc::new(VirtioGpuBackend::new(gpu, 1024, 768));
    let selected = choose_backend(Some(virtio));
    assert_eq!(selected.kind(), BackendKind::VirtioGpu);
}
