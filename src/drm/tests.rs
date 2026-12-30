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
const TEST_CARD_NODE: &str = "devnodes/primary";
const TEST_RENDER_NODE: &str = "devnodes/render";
const TEST_CARD_PATH: &str = "/dev/devnodes/primary";
const TEST_RENDER_PATH: &str = "/dev/devnodes/render";

fn test_config() -> DrmNodeConfig {
    DrmNodeConfig {
        card_name: alloc::string::String::from(TEST_CARD_NODE),
        render_name: alloc::string::String::from(TEST_RENDER_NODE),
        card_major: TEST_DRM_NODE_MAJOR,
        card_minor: TEST_DRM_PRIMARY_MINOR,
        render_minor: TEST_DRM_RENDER_NODE_MINOR,
    }
}

fn setup() {
    crate::vfs::init().unwrap();
    crate::fd::fd_init(0).unwrap();
    devfs::reset_char_devices();
    clear_node_config();
    kernel_fs::sysfs::clear_drm_connectors_hook();
    kernel_fs::sysfs::clear_vt_active_hook();
}

fn cleanup() {
    crate::fd::fd_close_all(0);
    crate::fd::fd_init(0).unwrap();
    devfs::reset_char_devices();
    clear_ioctl_hook();
    clear_file_open_hook();
    clear_file_close_hook();
    clear_vt_switch_hook();
    crate::console::clear_vt_switch_hook();
    clear_node_config();
    kernel_fs::sysfs::clear_drm_connectors_hook();
    kernel_fs::sysfs::clear_vt_active_hook();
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
fn init_publishes_configured_root_only_nodes() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    set_node_config(Some(test_config()));

    init().unwrap();
    let numbers = devfs::char_device_numbers();
    assert!(numbers.iter().any(|(name, major, minor)| {
        name == TEST_CARD_NODE && *major == TEST_DRM_NODE_MAJOR && *minor == TEST_DRM_PRIMARY_MINOR
    }));
    assert!(numbers.iter().any(|(name, major, minor)| {
        name == TEST_RENDER_NODE
            && *major == TEST_DRM_NODE_MAJOR
            && *minor == TEST_DRM_RENDER_NODE_MINOR
    }));
    let metadata = crate::vfs::stat_path(TEST_CARD_PATH).unwrap();
    assert_eq!(metadata.mode, S_IFCHR | 0o600);
    assert_eq!(metadata.size, 0);
    let entry = devfs::char_device(TEST_CARD_NODE).unwrap();
    assert!(!entry.is_tty());

    let fd = crate::fd::fd_open(0, TEST_CARD_PATH, OpenFlags::RDWR, Mode::new(0o600)).unwrap();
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
    assert!(devfs::char_device(TEST_RENDER_NODE).is_ok());
    let render_meta = crate::vfs::stat_path(TEST_RENDER_PATH).unwrap();
    assert_eq!(render_meta.mode, S_IFCHR | 0o600);
    let render_fd =
        crate::fd::fd_open(0, TEST_RENDER_PATH, OpenFlags::RDWR, Mode::new(0o600)).unwrap();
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
fn init_without_node_config_is_a_noop() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(node_config(), None);
    assert_eq!(init(), Ok(()));
    assert!(devfs::char_device_names().is_empty());
    assert!(kernel_fs::sysfs::drm_connectors_snapshot().is_none());
    assert_eq!(init(), Ok(()));
    cleanup();
}

#[test]
fn init_is_idempotent_only_until_unregister() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    set_node_config(Some(test_config()));
    init().unwrap();
    assert_eq!(init().err(), Some(KernelError::AlreadyExists));
    devfs::unregister_char_device(TEST_CARD_NODE).unwrap();
    devfs::unregister_char_device(TEST_RENDER_NODE).unwrap();
    assert_eq!(
        devfs::char_device(TEST_CARD_NODE).err(),
        Some(KernelError::NotFound)
    );
    assert!(init().is_ok());
    cleanup();
}

#[test]
fn node_config_defaults_unconfigured_and_is_configurable() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    assert_eq!(node_config(), None);
    assert_eq!(node_numbers(), DrmNodeNumbers::NEUTRAL);
    set_node_config(Some(test_config()));
    assert_eq!(node_config(), Some(test_config()));
    assert_eq!(
        node_numbers(),
        DrmNodeNumbers {
            card_major: TEST_DRM_NODE_MAJOR,
            card_minor: TEST_DRM_PRIMARY_MINOR,
            render_minor: TEST_DRM_RENDER_NODE_MINOR,
        }
    );
    set_node_numbers(241, 4, 41);
    let config = node_config().unwrap();
    assert_eq!(config.card_name, TEST_CARD_NODE);
    assert_eq!(config.render_name, TEST_RENDER_NODE);
    assert_eq!(
        node_numbers(),
        DrmNodeNumbers {
            card_major: 241,
            card_minor: 4,
            render_minor: 41,
        }
    );
    clear_node_config();
    assert_eq!(node_config(), None);
    assert_eq!(node_numbers(), DrmNodeNumbers::NEUTRAL);
    cleanup();
}

#[test]
fn sysfs_hooks_publish_neutral_connector_and_vt_state() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    set_node_config(Some(test_config()));
    init().unwrap();
    let snapshot = kernel_fs::sysfs::drm_connectors_snapshot().expect("connector snapshot");
    assert_eq!(snapshot.len(), 1);
    assert_eq!(
        snapshot[0].connector_type,
        kernel_fs::sysfs::DrmConnectorType::Virtual
    );
    assert_eq!(snapshot[0].connector_type_id, 1);
    assert_eq!(
        snapshot[0].connection,
        kernel_fs::sysfs::DrmConnectionState::Connected
    );
    assert_eq!(snapshot[0].dpms, kernel_fs::sysfs::DrmDpms::On);
    assert!(!snapshot[0].enabled);
    assert_eq!(
        kernel_fs::sysfs::vt_active(),
        Some(crate::console::console_vt_active())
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

#[test]
fn production_sources_have_no_linux_node_or_sysfs_vocabulary() {
    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect(&path, out);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name == "tests.rs" || name.starts_with("tests_") {
                continue;
            }
            out.push(path);
        }
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/drm");
    let mut paths = Vec::new();
    collect(&root, &mut paths);
    assert!(!paths.is_empty());
    const PATH_LITERALS: &[&str] = &["/dev/dri", "dri/card", "renderD128", "card0-"];
    const SYSFS_LITERALS: &[&str] = &[
        "\"connected\"",
        "\"disconnected\"",
        "\"unknown\"",
        "\"On\"",
        "\"Standby\"",
        "\"Suspend\"",
        "\"Off\"",
        "tty{}",
        "format!(\"tty",
    ];
    for path in &paths {
        let source = std::fs::read_to_string(path).unwrap();
        let code = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let relative = path.strip_prefix(&root).unwrap();
        let name = relative.display();
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        for forbidden in PATH_LITERALS {
            assert!(
                !code.contains(forbidden),
                "services/src/drm/{name} contains forbidden literal {forbidden:?}"
            );
        }
        if file_name == "mod.rs" || file_name == "sysfs_hooks.rs" {
            for forbidden in SYSFS_LITERALS {
                assert!(
                    !source.contains(forbidden),
                    "services/src/drm/{name} contains forbidden literal {forbidden:?}"
                );
            }
        }
    }
}

#[test]
fn neutral_drm_sources_have_no_linux_uapi_flag_or_property_identity() {
    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().and_then(|name| name.to_str()) == Some("tests") {
                    continue;
                }
                collect(&path, out);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name == "tests.rs"
                || name.starts_with("tests_")
                || name.ends_with("_tests.rs")
                || name == "test_support.rs"
            {
                continue;
            }
            out.push(path);
        }
    }

    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let services_root = manifest.join("src/drm");
    let gfx_root = manifest.join("../gfx/src/drm");
    let mut paths = Vec::new();
    collect(&services_root, &mut paths);
    collect(&gfx_root, &mut paths);
    assert!(!paths.is_empty());

    const UAPI_TOKENS: &[&str] = &[
        "DRM_",
        "0x8000_0000",
        "0x80000000",
        "Self(0x",
        "Self(1 << 0)",
        "Self(1 << 1)",
        "Self(1 << 2)",
        "Self(1 << 3)",
        "Self(1 << 4)",
        "Self(1 << 5)",
        "Self(1 << 6)",
        "Self(1 << 7)",
        "PROPERTY_NAME_LEN",
        "DISPLAY_MODE_NAME_LEN",
        "MAX_DIRTY_CLIPS: u32 = 256",
    ];
    const KMS_PROPERTY_LITERALS: &[&str] = &[
        "\"DPMS\"",
        "\"CRTC_ID\"",
        "\"ACTIVE\"",
        "\"MODE_ID\"",
        "\"type\"",
        "\"FB_ID\"",
        "\"CRTC_X\"",
        "\"CRTC_Y\"",
        "\"CRTC_W\"",
        "\"CRTC_H\"",
        "\"SRC_X\"",
        "\"SRC_Y\"",
        "\"SRC_W\"",
        "\"SRC_H\"",
        "\"GAMMA_LUT_SIZE\"",
        "\"DEGAMMA_LUT_SIZE\"",
        "\"GAMMA_LUT\"",
        "\"DEGAMMA_LUT\"",
        "\"IN_FORMATS\"",
        "\"EDID\"",
        "\"On\"",
        "\"Standby\"",
        "\"Suspend\"",
        "\"Off\"",
        "\"Overlay\"",
        "\"Primary\"",
        "\"Cursor\"",
    ];

    for path in &paths {
        let source = std::fs::read_to_string(path).unwrap();
        let code = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let relative = path
            .strip_prefix(&services_root)
            .or_else(|_| path.strip_prefix(&gfx_root))
            .unwrap();
        let tree = if path.starts_with(&services_root) {
            "services/src/drm"
        } else {
            "gfx/src/drm"
        };
        let name = relative.display();
        for forbidden in UAPI_TOKENS {
            assert!(
                !code.contains(forbidden),
                "{tree}/{name} contains forbidden Linux uapi identity {forbidden:?}"
            );
        }
        for forbidden in KMS_PROPERTY_LITERALS {
            assert!(
                !code.contains(forbidden),
                "{tree}/{name} contains forbidden Linux KMS property name {forbidden:?}"
            );
        }
    }
}
