//! Loop block devices backed by regular VFS files.
//!
//! The neutral core owns loop state, bindings and the device-node lifecycle
//! policy installed by an ABI personality. Bindings are read-only; writes fail
//! with `EROFS`. Raw ioctl requests and their wire layouts belong to the ABI
//! layer, which installs a hook and calls the typed operations below.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::block::{BlockDevice, SECTOR_SIZE};
use kernel_fs::char::{CharDevice, Readiness};
use kernel_fs::devfs;
use kernel_fs::vfs::{FileType, InodeRef};

/// Device-node policy installed by an ABI personality before [`init`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopNodeConfig {
    pub control_name: String,
    pub control_major: u32,
    pub control_minor: u32,
    pub node_prefix: String,
    pub preallocated: u32,
}

/// Snapshot of one bound loop device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopStatus {
    pub index: u32,
    pub offset: u64,
    pub sizelimit: u64,
    pub read_only: bool,
}

/// Handler for raw ABI ioctl requests on loop control (`None`) or one loop
/// block device (`Some(index)`).
pub type LoopIoctlHook = fn(Option<u32>, u32, u64) -> KernelResult<i64>;

const MAX_LOOPS: u32 = 1024;

static NODE_CONFIG: SpinLock<Option<LoopNodeConfig>> = SpinLock::new(None);
static IOCTL_HOOK: SpinLock<Option<LoopIoctlHook>> = SpinLock::new(None);

/// Install or clear the device-node naming/numbering policy used by [`init`].
pub fn set_node_config(config: Option<LoopNodeConfig>) {
    *NODE_CONFIG.lock() = config;
}

fn node_config() -> Option<LoopNodeConfig> {
    NODE_CONFIG.lock().clone()
}

/// Install the ABI loop ioctl dispatcher.
pub fn set_ioctl_hook(hook: LoopIoctlHook) {
    *IOCTL_HOOK.lock() = Some(hook);
}

/// Clear the installed loop ioctl dispatcher.
pub fn clear_ioctl_hook() {
    *IOCTL_HOOK.lock() = None;
}

/// Whether a loop ioctl dispatcher is installed.
pub fn ioctl_hook_installed() -> bool {
    IOCTL_HOOK.lock().is_some()
}

fn ioctl_hook() -> Option<LoopIoctlHook> {
    *IOCTL_HOOK.lock()
}

/// Clear loop state, policy and hooks (host tests).
#[cfg(any(test, feature = "test-support"))]
pub fn reset_for_test() {
    LOOPS.lock().clear();
    set_node_config(None);
    clear_ioctl_hook();
}

#[derive(Clone)]
struct LoopBinding {
    inode: InodeRef,
    offset: u64,
    sizelimit: u64,
    size: u64,
}

struct LoopState {
    index: u32,
    binding: SpinLock<Option<LoopBinding>>,
}

struct LoopBlockDevice {
    state: Arc<LoopState>,
}

fn current_slot() -> usize {
    crate::process::current_resource_slot()
        .or_else(crate::process::current_index)
        .unwrap_or(0)
}

fn require_loop_admin() -> KernelResult<()> {
    if crate::process::current_credentials_or_root().has_cap_effective(kavrion_abi::caps::SYS_ADMIN)
    {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn binding_size(inode: &InodeRef, offset: u64, sizelimit: u64) -> u64 {
    let total = inode.size();
    let available = total.saturating_sub(offset);
    let limited = if sizelimit == 0 {
        available
    } else {
        core::cmp::min(available, sizelimit)
    };
    limited / SECTOR_SIZE * SECTOR_SIZE
}

impl BlockDevice for LoopBlockDevice {
    fn block_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_blocks(&self, first: u64, buf: &mut [u8]) -> KernelResult<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR_SIZE as usize) {
            return Err(KernelError::InvalidArgument);
        }
        let binding = {
            let guard = self.state.binding.lock();
            guard.clone().ok_or(KernelError::NoSuchDeviceOrAddress)?
        };
        let relative = first
            .checked_mul(SECTOR_SIZE)
            .ok_or(KernelError::InvalidArgument)?;
        let end = relative
            .checked_add(buf.len() as u64)
            .ok_or(KernelError::InvalidArgument)?;
        if end > binding.size {
            return Err(KernelError::InvalidArgument);
        }
        let offset = binding
            .offset
            .checked_add(relative)
            .ok_or(KernelError::InvalidArgument)?;
        let read = binding.inode.read(offset, buf)?;
        if read != buf.len() {
            return Err(KernelError::Io);
        }
        Ok(())
    }

    fn is_writable(&self) -> bool {
        false
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        let hook = ioctl_hook().ok_or(KernelError::NotATerminal)?;
        hook(Some(self.state.index), request, arg)
    }
}

struct LoopControl;

static LOOPS: SpinLock<BTreeMap<u32, Arc<LoopState>>> = SpinLock::new(BTreeMap::new());

fn ensure_loop_locked(
    loops: &mut BTreeMap<u32, Arc<LoopState>>,
    index: u32,
) -> (Arc<LoopState>, bool) {
    if let Some(state) = loops.get(&index) {
        return (Arc::clone(state), false);
    }
    let state = Arc::new(LoopState {
        index,
        binding: SpinLock::new(None),
    });
    loops.insert(index, Arc::clone(&state));
    (state, true)
}

fn state_for(index: u32) -> KernelResult<Arc<LoopState>> {
    LOOPS
        .lock()
        .get(&index)
        .cloned()
        .ok_or(KernelError::NoSuchDeviceOrAddress)
}

fn register_loop_node(state: &Arc<LoopState>) -> KernelResult<()> {
    let Some(config) = node_config() else {
        return Ok(());
    };
    let name = format!("{}{}", config.node_prefix, state.index);
    let device: Arc<dyn BlockDevice> = Arc::new(LoopBlockDevice {
        state: Arc::clone(state),
    });
    match devfs::register_block_device(&name, device, 0, true) {
        Ok(()) | Err(KernelError::AlreadyExists) => Ok(()),
        Err(error) => Err(error),
    }
}

impl CharDevice for LoopControl {
    fn poll(&self, request: Readiness) -> Readiness {
        request.intersect(Readiness::READABLE.union(Readiness::WRITABLE))
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        let hook = ioctl_hook().ok_or(KernelError::NotATerminal)?;
        hook(None, request, arg)
    }
}

/// Find or allocate an unbound loop device and return its index.
pub fn control_get_free() -> KernelResult<u32> {
    require_loop_admin()?;
    let (state, created) = {
        let mut loops = LOOPS.lock();
        let mut chosen = None;
        for state in loops.values() {
            if state.binding.lock().is_none() {
                chosen = Some((Arc::clone(state), false));
                break;
            }
        }
        match chosen {
            Some(result) => result,
            None => {
                let index = loops
                    .keys()
                    .next_back()
                    .map_or(0, |last| last.saturating_add(1));
                if index >= MAX_LOOPS {
                    return Err(KernelError::NoSpaceLeft);
                }
                ensure_loop_locked(&mut loops, index)
            }
        }
    };
    if created {
        register_loop_node(&state)?;
    }
    Ok(state.index)
}

/// Create (or reuse) the loop device at `index`.
pub fn control_add(index: u32) -> KernelResult<u32> {
    require_loop_admin()?;
    if index >= MAX_LOOPS {
        return Err(KernelError::InvalidArgument);
    }
    let (state, created) = {
        let mut loops = LOOPS.lock();
        ensure_loop_locked(&mut loops, index)
    };
    if created {
        register_loop_node(&state)?;
    }
    Ok(state.index)
}

/// Remove an unbound loop device at `index`.
pub fn control_remove(index: u32) -> KernelResult<()> {
    require_loop_admin()?;
    let state = {
        let mut loops = LOOPS.lock();
        match loops.get(&index) {
            Some(state) => {
                if state.binding.lock().is_some() {
                    return Err(KernelError::Busy);
                }
                loops.remove(&index)
            }
            None => None,
        }
    };
    if state.is_some()
        && let Some(config) = node_config()
    {
        let name = format!("{}{}", config.node_prefix, index);
        let _ = devfs::unregister_block_device(&name);
    }
    Ok(())
}

/// Attach the regular file behind `fd` to loop device `index`.
pub fn attach_fd(index: u32, fd: u64) -> KernelResult<()> {
    require_loop_admin()?;
    let state = state_for(index)?;
    let inode = crate::fd::fd_inode(current_slot(), fd)?;
    if inode.file_type() != FileType::File {
        return Err(KernelError::InvalidArgument);
    }
    let size = binding_size(&inode, 0, 0);
    let mut guard = state.binding.lock();
    if guard.is_some() {
        return Err(KernelError::Busy);
    }
    *guard = Some(LoopBinding {
        inode,
        offset: 0,
        sizelimit: 0,
        size,
    });
    Ok(())
}

/// Detach the backing file of loop device `index`.
pub fn clear_fd(index: u32) -> KernelResult<()> {
    require_loop_admin()?;
    let state = state_for(index)?;
    let mut guard = state.binding.lock();
    if guard.take().is_none() {
        return Err(KernelError::NoSuchDeviceOrAddress);
    }
    Ok(())
}

/// Update the offset and byte limit of a bound loop device.
pub fn set_status(index: u32, offset: u64, sizelimit: u64) -> KernelResult<()> {
    require_loop_admin()?;
    let state = state_for(index)?;
    let mut guard = state.binding.lock();
    let binding = guard.as_mut().ok_or(KernelError::NoSuchDeviceOrAddress)?;
    let inode = Arc::clone(&binding.inode);
    binding.offset = offset;
    binding.sizelimit = sizelimit;
    binding.size = binding_size(&inode, offset, sizelimit);
    Ok(())
}

/// Snapshot the status of a bound loop device.
pub fn get_status(index: u32) -> KernelResult<LoopStatus> {
    require_loop_admin()?;
    let state = state_for(index)?;
    let guard = state.binding.lock();
    let binding = guard.as_ref().ok_or(KernelError::NoSuchDeviceOrAddress)?;
    Ok(LoopStatus {
        index: state.index,
        offset: binding.offset,
        sizelimit: binding.sizelimit,
        read_only: true,
    })
}

/// Recompute the capacity of a bound loop device from its backing file.
pub fn set_capacity(index: u32) -> KernelResult<()> {
    require_loop_admin()?;
    let state = state_for(index)?;
    let mut guard = state.binding.lock();
    let binding = guard.as_mut().ok_or(KernelError::NoSuchDeviceOrAddress)?;
    let inode = Arc::clone(&binding.inode);
    binding.sizelimit = 0;
    binding.size = binding_size(&inode, binding.offset, 0);
    Ok(())
}

/// Validate and apply a logical block size request (`0` or one sector).
pub fn set_block_size(_index: u32, block_size: u32) -> KernelResult<()> {
    require_loop_admin()?;
    if block_size == 0 || u64::from(block_size) == SECTOR_SIZE {
        Ok(())
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// Apply a direct-I/O request; only disabling direct I/O is supported.
pub fn set_direct_io(_index: u32, enabled: bool) -> KernelResult<()> {
    require_loop_admin()?;
    if enabled {
        Err(KernelError::InvalidArgument)
    } else {
        Ok(())
    }
}

/// Register the configured control node and preallocated block nodes.
///
/// Without an installed [`LoopNodeConfig`] this is a no-op, so neutral/native
/// boots do not publish loop device nodes.
pub fn init() -> KernelResult<()> {
    let Some(config) = node_config() else {
        return Ok(());
    };
    let control: Arc<dyn CharDevice> = Arc::new(LoopControl);
    match devfs::register_char_device(
        &config.control_name,
        config.control_major,
        config.control_minor,
        control,
    ) {
        Ok(()) | Err(KernelError::AlreadyExists) => {}
        Err(error) => return Err(error),
    }
    for index in 0..config.preallocated {
        let (state, created) = {
            let mut loops = LOOPS.lock();
            ensure_loop_locked(&mut loops, index)
        };
        if created {
            register_loop_node(&state)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kavrion_abi::flags::OpenFlags;
    use kavrion_abi::types::Mode;

    use super::*;

    fn reset_environment() {
        reset_for_test();
        devfs::reset_char_devices();
        devfs::reset_block_devices();
    }

    fn test_config() -> LoopNodeConfig {
        LoopNodeConfig {
            control_name: String::from("testloopctl"),
            control_major: 249,
            control_minor: 7,
            node_prefix: String::from("testloop"),
            preallocated: 2,
        }
    }

    fn setup_vfs() {
        crate::vfs::init().unwrap();
        crate::fd::fd_init(0).unwrap();
    }

    #[test]
    fn neutral_module_contains_no_abi_literals() {
        let source = include_str!("loop_device.rs");
        for forbidden in [
            concat!("LO", "OP_"),
            concat!("BL", "KR", "RP", "ART"),
            concat!("loop", "-control"),
            concat!("/dev/", "loop"),
            concat!("= 237", ";"),
            concat!("= 10", ";"),
            concat!("23", "2"),
            concat!("12", "0"),
            concat!("LO", "OP_FLAGS_", "READ_ONLY"),
        ] {
            assert!(
                !source.contains(forbidden),
                "forbidden literal: {forbidden}"
            );
        }
    }

    #[test]
    fn init_without_node_config_is_a_noop() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_environment();
        assert_eq!(init(), Ok(()));
        assert!(devfs::char_device_names().is_empty());
        assert!(devfs::block_device_names().is_empty());
        reset_environment();
    }

    #[test]
    fn configured_init_preallocates_nodes_and_control_operations() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_environment();
        set_node_config(Some(test_config()));
        init().unwrap();
        assert!(
            devfs::char_device_numbers()
                .iter()
                .any(|(name, major, minor)| {
                    name == "testloopctl" && *major == 249 && *minor == 7
                })
        );
        let blocks = devfs::block_device_names();
        assert!(blocks.contains(&String::from("testloop0")));
        assert!(blocks.contains(&String::from("testloop1")));

        assert_eq!(control_get_free(), Ok(0));
        assert_eq!(control_add(5), Ok(5));
        assert!(devfs::block_device_names().contains(&String::from("testloop5")));
        assert_eq!(control_remove(5), Ok(()));
        assert!(!devfs::block_device_names().contains(&String::from("testloop5")));
        reset_environment();
    }

    #[test]
    fn neutral_operations_update_binding_status_and_errors() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_environment();
        setup_vfs();
        set_node_config(Some(test_config()));
        init().unwrap();

        let fd = crate::fd::fd_open(
            0,
            "/loop-neutral-file",
            OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
            Mode::new(0o600),
        )
        .unwrap();
        crate::fd::fd_write(0, fd, &[0x5a; 1024]).unwrap();

        attach_fd(0, fd).unwrap();
        assert_eq!(
            get_status(0),
            Ok(LoopStatus {
                index: 0,
                offset: 0,
                sizelimit: 0,
                read_only: true,
            })
        );
        assert_eq!(attach_fd(0, fd), Err(KernelError::Busy));
        assert_eq!(control_remove(0), Err(KernelError::Busy));

        set_status(0, 0, 256).unwrap();
        assert_eq!(
            get_status(0),
            Ok(LoopStatus {
                index: 0,
                offset: 0,
                sizelimit: 256,
                read_only: true,
            })
        );
        set_capacity(0).unwrap();
        assert_eq!(
            get_status(0),
            Ok(LoopStatus {
                index: 0,
                offset: 0,
                sizelimit: 0,
                read_only: true,
            })
        );

        assert_eq!(set_block_size(0, 0), Ok(()));
        assert_eq!(set_block_size(0, 512), Ok(()));
        assert_eq!(set_block_size(0, 1024), Err(KernelError::InvalidArgument));
        assert_eq!(set_direct_io(0, false), Ok(()));
        assert_eq!(set_direct_io(0, true), Err(KernelError::InvalidArgument));

        clear_fd(0).unwrap();
        assert_eq!(clear_fd(0), Err(KernelError::NoSuchDeviceOrAddress));
        assert_eq!(get_status(0), Err(KernelError::NoSuchDeviceOrAddress));
        assert_eq!(set_capacity(0), Err(KernelError::NoSuchDeviceOrAddress));
        assert_eq!(set_status(0, 0, 0), Err(KernelError::NoSuchDeviceOrAddress));
        control_remove(0).unwrap();
        assert!(!devfs::block_device_names().contains(&String::from("testloop0")));

        crate::fd::fd_close(0, fd).unwrap();
        reset_environment();
    }

    fn test_loop_hook(index: Option<u32>, request: u32, arg: u64) -> KernelResult<i64> {
        match request {
            1 => Ok(index.map_or(-1, i64::from)),
            2 => Ok(arg as i64),
            3 => Err(KernelError::NotSupported),
            _ => Err(KernelError::NotATerminal),
        }
    }

    #[test]
    fn ioctl_hook_delegates_control_and_block_requests() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_environment();
        set_node_config(Some(test_config()));
        init().unwrap();
        set_ioctl_hook(test_loop_hook);
        assert!(ioctl_hook_installed());

        let control = devfs::char_device("testloopctl").unwrap();
        assert_eq!(CharDevice::ioctl(control.as_ref(), 1, 0), Ok(-1));
        assert_eq!(CharDevice::ioctl(control.as_ref(), 2, 41), Ok(41));
        assert_eq!(
            CharDevice::ioctl(control.as_ref(), 3, 0),
            Err(KernelError::NotSupported)
        );

        let block = devfs::block_device("testloop0").unwrap();
        assert_eq!(BlockDevice::ioctl(block.as_ref(), 1, 0), Ok(0));
        assert_eq!(BlockDevice::ioctl(block.as_ref(), 2, 42), Ok(42));
        assert_eq!(
            BlockDevice::ioctl(block.as_ref(), 3, 0),
            Err(KernelError::NotSupported)
        );

        clear_ioctl_hook();
        assert!(!ioctl_hook_installed());
        assert_eq!(
            CharDevice::ioctl(control.as_ref(), 1, 0),
            Err(KernelError::NotATerminal)
        );
        assert_eq!(
            BlockDevice::ioctl(block.as_ref(), 1, 0),
            Err(KernelError::NotATerminal)
        );
        reset_environment();
    }
}
