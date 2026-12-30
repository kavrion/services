//! DRM/KMS character devices with memory and virtio-gpu backends.
//!
//! The module composes four layers:
//!
//! 1. [`backend`] defines the [`DrmBackendOps`] seam, the memory fallback and
//!    the shared dumb-buffer/framebuffer bookkeeping.
//! 2. [`file`] holds per-open handle ownership and implements [`CharDevice`].
//! 3. [`file`] delegates raw ioctls to an ABI personality hook, which parses
//!    its wire layout and calls the typed operations.
//! 4. [`init`] probes the modern virtio-gpu device, selects virtio-gpu or the
//!    memory backend and publishes the configured card and render nodes in
//!    devtmpfs.
//!
//! Both backends serve the same dumb-scanout contract. The guest frames behind
//! a dumb buffer are the same frames the device reads through the attached
//! virtio-gpu backing, so `mmap` keeps working unchanged.
//!
//! `mmap` uses `handle << PAGE_SHIFT` offsets (with `0` accepted as the
//! legacy handle-1 alias). The descriptor layer resolves those through
//! [`kernel_fs::char::DeviceMapping`]; the process VMA layer stores a token
//! and releases it on `munmap`, `exec` and `exit`.

pub mod backend;
mod dma_buf;
pub mod events;
pub mod file;
mod memory;
pub mod props;
mod sysfs_hooks;
mod virtio;

#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::sync::Arc;

use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::CharDevice;
use kernel_fs::devfs;
use kernel_gfx::drm::DrmError;

use backend::{BackendKind, DrmBackend, DrmBackendOps};
use file::{DrmFile, DrmNode};
#[cfg(any(test, not(feature = "test-support")))]
use virtio::VirtioGpuBackend;

/// Device-node naming/numbering policy installed by an ABI personality before
/// [`init`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrmNodeConfig {
    pub card_name: String,
    pub render_name: String,
    pub card_major: u32,
    pub card_minor: u32,
    pub render_minor: u32,
}

impl DrmNodeConfig {
    /// Whether both node names are non-empty and can be registered.
    pub fn is_configured(&self) -> bool {
        !self.card_name.is_empty() && !self.render_name.is_empty()
    }
}

/// Device numbers assigned to the primary and render DRM nodes.
///
/// The neutral default is `0:0`, leaving numbering to a personality or devfs
/// policy installed before [`init`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmNodeNumbers {
    pub card_major: u32,
    pub card_minor: u32,
    pub render_minor: u32,
}

impl DrmNodeNumbers {
    pub const NEUTRAL: Self = Self {
        card_major: 0,
        card_minor: 0,
        render_minor: 0,
    };
}

static NODE_CONFIG: kernel_core::sync::SpinLock<Option<DrmNodeConfig>> =
    kernel_core::sync::SpinLock::new(None);

/// Install or clear the device-node naming/numbering policy used by [`init`].
pub fn set_node_config(config: Option<DrmNodeConfig>) {
    *NODE_CONFIG.lock() = config;
}

/// Restore the unconfigured neutral node policy (host tests).
pub fn clear_node_config() {
    set_node_config(None);
}

/// Configured DRM node policy, or `None` when unconfigured.
pub fn node_config() -> Option<DrmNodeConfig> {
    let config = NODE_CONFIG.lock().clone();
    config.filter(DrmNodeConfig::is_configured)
}

/// Update the device numbers used by the configured card and render nodes.
///
/// Without a configured node policy the numbers are kept with empty names, so
/// [`init`] still publishes nothing until a personality installs both names.
pub fn set_node_numbers(card_major: u32, card_minor: u32, render_minor: u32) {
    let mut policy = NODE_CONFIG.lock();
    match policy.as_mut() {
        Some(config) => {
            config.card_major = card_major;
            config.card_minor = card_minor;
            config.render_minor = render_minor;
        }
        None => {
            *policy = Some(DrmNodeConfig {
                card_name: String::new(),
                render_name: String::new(),
                card_major,
                card_minor,
                render_minor,
            });
        }
    }
}

/// Restore the neutral node numbering policy (host tests).
pub fn clear_node_numbers() {
    clear_node_config();
}

/// Current DRM node numbering policy.
pub fn node_numbers() -> DrmNodeNumbers {
    match &*NODE_CONFIG.lock() {
        Some(config) => DrmNodeNumbers {
            card_major: config.card_major,
            card_minor: config.card_minor,
            render_minor: config.render_minor,
        },
        None => DrmNodeNumbers::NEUTRAL,
    }
}

/// Neutral per-open file lifecycle hook: `(backend_key, file_id, render)`.
pub type DrmFileHook = fn(usize, u64, bool);

/// Neutral hook invoked when the active console/VT changes.
pub type DrmVtSwitchHook = fn();

static FILE_OPEN_HOOK: kernel_core::sync::SpinLock<Option<DrmFileHook>> =
    kernel_core::sync::SpinLock::new(None);
static FILE_CLOSE_HOOK: kernel_core::sync::SpinLock<Option<DrmFileHook>> =
    kernel_core::sync::SpinLock::new(None);
static VT_SWITCH_HOOK: kernel_core::sync::SpinLock<Option<DrmVtSwitchHook>> =
    kernel_core::sync::SpinLock::new(None);

/// Install the hook notified when a DRM file description is created.
pub fn set_file_open_hook(hook: DrmFileHook) {
    *FILE_OPEN_HOOK.lock() = Some(hook);
}

/// Clear the DRM file-open hook (host tests).
pub fn clear_file_open_hook() {
    *FILE_OPEN_HOOK.lock() = None;
}

/// Install the hook notified when a DRM file description is closed.
pub fn set_file_close_hook(hook: DrmFileHook) {
    *FILE_CLOSE_HOOK.lock() = Some(hook);
}

/// Clear the DRM file-close hook (host tests).
pub fn clear_file_close_hook() {
    *FILE_CLOSE_HOOK.lock() = None;
}

/// Install the hook notified on VT switches.
pub fn set_vt_switch_hook(hook: DrmVtSwitchHook) {
    *VT_SWITCH_HOOK.lock() = Some(hook);
}

/// Clear the DRM VT-switch hook (host tests).
pub fn clear_vt_switch_hook() {
    *VT_SWITCH_HOOK.lock() = None;
}

/// Notify the installed hook that the active VT changed.
pub fn notify_vt_switch() {
    let hook = *VT_SWITCH_HOOK.lock();
    if let Some(hook) = hook {
        hook();
    }
}

pub(crate) fn file_opened(backend_key: usize, file_id: u64, render: bool) {
    let hook = *FILE_OPEN_HOOK.lock();
    if let Some(hook) = hook {
        hook(backend_key, file_id, render);
    }
}

pub(crate) fn file_closed(backend_key: usize, file_id: u64, render: bool) {
    let hook = *FILE_CLOSE_HOOK.lock();
    if let Some(hook) = hook {
        hook(backend_key, file_id, render);
    }
}

/// Publish the configured DRM card and render nodes behind the selected
/// backend.
///
/// The nodes are root-only (`0o600`) and become visible in every mounted
/// devtmpfs immediately. `init` runs after `paging active` and after the
/// virtio/VFS subsystems, so the virtio-gpu probe can map BARs into the active
/// page tables. Without a configured node policy this is a neutral no-op;
/// without a modern device the memory backend is kept and the boot path
/// continues unchanged. A second configured call returns
/// [`KernelError::AlreadyExists`] from the devfs registry.
pub fn init() -> KernelResult<()> {
    let Some(config) = node_config() else {
        return Ok(());
    };
    let backend = select_backend();
    log_kind(backend.kind());
    let node: Arc<dyn CharDevice> = Arc::new(DrmNode::new(Arc::clone(&backend)));
    devfs::register_char_device(
        &config.card_name,
        config.card_major,
        config.card_minor,
        node,
    )?;
    let render: Arc<dyn CharDevice> = Arc::new(DrmNode::new_render(Arc::clone(&backend)));
    if let Err(error) = devfs::register_char_device(
        &config.render_name,
        config.card_major,
        config.render_minor,
        render,
    ) {
        let _ = devfs::unregister_char_device(&config.card_name);
        return Err(error);
    }
    sysfs_hooks::install(&backend);
    Ok(())
}

/// Fall back to the firmware GOP/simple-framebuffer backend when no
/// virtio-gpu device exists (real UEFI hardware, bochs/VGA firmware scanout).
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn select_framebuffer_backend() -> Arc<dyn DrmBackendOps> {
    use kernel_core::console::Console;
    match crate::gfx::fbcon::scanout_geometry() {
        Some((width, height, _stride)) => {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: simpledrm ok width=");
            console.write_u64(u64::from(width));
            console.write_str(" height=");
            console.write_u64(u64::from(height));
            console.write_str("\n");
            Arc::new(backend::SimpleFramebufferBackend::new(width, height))
        }
        None => choose_backend(None),
    }
}

#[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
#[allow(dead_code)]
fn select_framebuffer_backend() -> Arc<dyn DrmBackendOps> {
    choose_backend(None)
}

/// Selection result independent from the probe: a missing device keeps the
/// memory backend.
fn choose_backend(probed: Option<Arc<dyn DrmBackendOps>>) -> Arc<dyn DrmBackendOps> {
    probed.unwrap_or_else(|| Arc::new(DrmBackend::new()))
}

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn select_backend() -> Arc<dyn DrmBackendOps> {
    use kernel_core::console::Console;

    match crate::virtio_gpu::probe() {
        Ok((gpu, (width, height))) => {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: virtio-gpu ok width=");
            console.write_u64(u64::from(width));
            console.write_str(" height=");
            console.write_u64(u64::from(height));
            console.write_str("\n");
            Arc::new(VirtioGpuBackend::new(gpu, width, height))
        }
        Err(KernelError::NotFound) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: virtio-gpu none\n");
            select_framebuffer_backend()
        }
        Err(_) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: virtio-gpu error\n");
            select_framebuffer_backend()
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
fn select_backend() -> Arc<dyn DrmBackendOps> {
    choose_backend(None)
}

/// Log the selected backend on the kernel console.
///
/// The detailed `virtio-gpu ok`/`none`/`error` line is emitted by the probe;
/// this line only records which backend is actually serving the node.
fn log_kind(kind: BackendKind) {
    #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
    {
        use kernel_core::console::Console;
        crate::console::EARLY_CONSOLE.write_str("kernel: drm backend=");
        crate::console::EARLY_CONSOLE.write_str(kind.name());
        crate::console::EARLY_CONSOLE.write_str("\n");
    }
    #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
    {
        let _ = kind.name();
    }
}

/// Handler for raw ABI ioctl requests on a DRM file description.
pub type DrmIoctlHook = fn(&DrmFile, u32, u64) -> KernelResult<i64>;

static IOCTL_HOOK: kernel_core::sync::SpinLock<Option<DrmIoctlHook>> =
    kernel_core::sync::SpinLock::new(None);

/// Install the ABI DRM ioctl dispatcher.
pub fn set_ioctl_hook(hook: DrmIoctlHook) {
    *IOCTL_HOOK.lock() = Some(hook);
}

/// Clear the installed DRM ioctl dispatcher (host tests).
pub fn clear_ioctl_hook() {
    *IOCTL_HOOK.lock() = None;
}

/// Whether a DRM ioctl dispatcher is installed.
pub fn ioctl_hook_installed() -> bool {
    IOCTL_HOOK.lock().is_some()
}

pub(crate) fn ioctl_hook() -> Option<DrmIoctlHook> {
    *IOCTL_HOOK.lock()
}

/// Translate the kernel-gfx DRM error into the kernel error vocabulary.
pub fn kernel_error(error: DrmError) -> KernelError {
    match error {
        DrmError::NotFound => KernelError::NotFound,
        DrmError::OutOfMemory => KernelError::NoMemory,
        DrmError::Busy => KernelError::Busy,
        DrmError::InvalidArgument => KernelError::InvalidArgument,
        DrmError::NotSupported => KernelError::NotATerminal,
        DrmError::NoSpace => KernelError::NoSpaceLeft,
        DrmError::AccessDenied => KernelError::PermissionDenied,
        DrmError::OperationNotSupported => KernelError::OperationNotSupported,
    }
}
