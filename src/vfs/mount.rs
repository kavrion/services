//! Mount and unmount service operations and filesystem driver selection.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kavrion_abi::mount as mount_attrs;
use kavrion_abi::types::Mode;
use kernel_core::console::Console;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::block::{BlockDevice, PartitionDevice};
use kernel_fs::ext4_fs::Ext4Fs;
use kernel_fs::mount::{DetachedMountTree, MountFlags, MountPoint, MountPropagation, OpenTree};
use kernel_fs::partition::read_partitions_with_capacity;
use kernel_fs::path;
use kernel_fs::tmpfs::Tmpfs;
use kernel_fs::vfs::InodeRef;
use kernel_fs::{
    Cgroup2Fs, DevFs, DevPtsFs, Iso9660Fs, OverlayFs, ProcFs, SquashFs, SysFs, VFatFs,
};

use crate::vfs::backing::OverlayBackingInode;
use crate::vfs::mutate::mkdir;
use crate::vfs::namespace::{
    mounts_current, mounts_current_try, remove_detached_current, with_current_mounts, with_vfs,
    with_vfs_read,
};
use crate::vfs::path::inode_at;
use crate::vfs::path::stat_path;
use crate::vfs::permissions;
use crate::vfs::state::{CGROUP_MOUNT_TARGET, bump_result};

/// Neutral operation requested by a mount call.
///
/// ABI layers decode their userspace flag words into one of these operations
/// and provide the neutral per-mount flags separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountRequest {
    /// Mount a new filesystem instance at the target path.
    Mount,
    /// Update the per-mount flags of an existing mount.
    Remount { merge: bool },
    /// Bind a source tree onto the target path.
    Bind { recursive: bool },
    /// Move an existing mount to a new target path.
    Move,
    /// Request a propagation mode (validated as a no-op for now).
    Propagation(MountPropagation),
}

/// Neutral unmount operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UmountRequest {
    /// Remove the mount, failing when nested mounts are attached.
    Normal,
    /// Detach the mount and every nested mount below it.
    Detach,
}

/// Next identifier for synthetic detached-mount targets.
static NEXT_DETACHED_MOUNT: AtomicU64 = AtomicU64::new(1);

/// Prefix of synthetic detached mount targets created before attaching a
/// mount to a user-visible path.
pub const DETACHED_MOUNT_PREFIX: &str = "/@kavrion-mnt-";

/// Normalize a mount target or source and require an absolute path.
pub fn absolute_mount_path(path: &str) -> KernelResult<String> {
    let path = path::normalize(path)?;
    if !path::is_absolute(&path) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(path)
}

/// Translate a neutral mount attribute mask into internal per-mount flags.
pub fn mount_flags_from_attr(attrs: u32) -> KernelResult<MountFlags> {
    kernel_fs::mount::flags_from_mount_attrs(attrs)
}

/// Attach a freshly created filesystem root at a hidden detached-mount target.
pub fn attach_detached_mount(root: InodeRef, flags: MountFlags) -> KernelResult<String> {
    let id = NEXT_DETACHED_MOUNT.fetch_add(1, Ordering::Relaxed);
    let target = format!("{DETACHED_MOUNT_PREFIX}{id}");
    let mount = MountPoint::new(&target, root, flags, "tmpfs")?;
    with_vfs(|vfs| vfs.mount(mount))?;
    Ok(target)
}

/// Remove a detached mount that was never attached to a user-visible target.
pub fn remove_detached_mount(path: &str) {
    if !crate::vfs::is_detached_mount_path(path) {
        return;
    }
    remove_detached_current(path);
}

/// Update the internal flags of the mount currently attached at `target`.
pub fn set_mount_flags(target: &str, flags: MountFlags) -> KernelResult<()> {
    bump_result(with_vfs(|vfs| vfs.remount(target, flags, false)))
}

/// Validate a user-visible mount target and move the detached mount `source`
/// there.
pub fn move_detached_mount(source: &str, target: &str) -> KernelResult<()> {
    if !crate::vfs::is_detached_mount_path(source) {
        return Err(KernelError::InvalidArgument);
    }
    let target = absolute_mount_path(target)?;
    if target == "/" || crate::vfs::is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::NotADirectory);
    }
    bump_result(with_vfs(|vfs| vfs.move_mount(source, &target)))
}

/// Move an already attached mount referenced by path to `target`.
pub fn move_mount_path(source: &str, target: &str) -> KernelResult<()> {
    let source = absolute_mount_path(source)?;
    let target = absolute_mount_path(target)?;
    if target == "/" || crate::vfs::is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::NotADirectory);
    }
    bump_result(with_vfs(|vfs| vfs.move_mount(&source, &target)))
}

/// Mount `fstype` on `target` without options.
///
/// `flags` carries neutral per-mount flag bits (`MountFlags::bits()`).
pub fn mount(target: &str, source: &str, fstype: &str, flags: u32) -> KernelResult<()> {
    mount_with_data(target, source, Some(fstype), flags, "")
}

/// Mount a new filesystem instance with optional `fstype` and `data`.
///
/// `flags` carries neutral per-mount flag bits (`MountFlags::bits()`); ABI
/// layers that support remount, bind, move or propagation decode the operation
/// and call [`mount_with_request`].
pub fn mount_with_data(
    target: &str,
    source: &str,
    fstype: Option<&str>,
    flags: u32,
    data: &str,
) -> KernelResult<()> {
    mount_with_request(
        target,
        source,
        fstype,
        MountRequest::Mount,
        MountFlags(flags),
        data,
    )
}

/// Execute a neutral mount request in the calling namespace.
pub fn mount_with_request(
    target: &str,
    source: &str,
    fstype: Option<&str>,
    request: MountRequest,
    flags: MountFlags,
    data: &str,
) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    match request {
        MountRequest::Remount { merge } => {
            let target = absolute_mount_path(target)?;
            let requested_nosymfollow = flags.contains(MountFlags::NOSYMFOLLOW);
            let current_nosymfollow = mount_nosymfollow_for_path(&target);
            if requested_nosymfollow != current_nosymfollow {
                return Err(KernelError::NotSupported);
            }
            bump_result(with_vfs(|vfs| vfs.remount(&target, flags, merge)))
        }
        MountRequest::Move => {
            let source = absolute_mount_path(source)?;
            let target = absolute_mount_path(target)?;
            bump_result(with_vfs(|vfs| vfs.move_mount(&source, &target)))
        }
        MountRequest::Bind { recursive } => {
            let source = absolute_mount_path(source)?;
            let target = absolute_mount_path(target)?;
            bump_result(with_vfs(|vfs| {
                vfs.bind_mount(&source, &target, recursive, flags)
            }))
        }
        MountRequest::Propagation(propagation) => {
            let target = absolute_mount_path(target)?;
            let _ = propagation;
            stat_path(&target)?;
            Ok(())
        }
        MountRequest::Mount => mount_new(target, source, fstype, flags, data),
    }
}

fn mount_new(
    target: &str,
    source: &str,
    fstype: Option<&str>,
    mount_flags: MountFlags,
    data: &str,
) -> KernelResult<()> {
    let Some(fstype) = fstype else {
        return Err(KernelError::InvalidArgument);
    };
    let target = absolute_mount_path(target)?;
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::NotADirectory);
    }

    bump_result(match fstype {
        "proc" => {
            crate::proc_backend::install();
            with_vfs(|vfs| vfs.mount_fs(&target, &ProcFs::new(), source, mount_flags))
        }
        "tmpfs" => with_vfs(|vfs| {
            vfs.mount_fs_with_data(&target, &Tmpfs::new(), source, mount_flags, data)
        }),
        "devtmpfs" => with_vfs(|vfs| vfs.mount_fs(&target, &DevFs::new(), source, mount_flags)),
        "devpts" => with_vfs(|vfs| {
            vfs.mount_fs(
                &target,
                &DevPtsFs::new(),
                source,
                mount_flags | MountFlags::NOSUID | MountFlags::NOEXEC,
            )
        }),
        "sysfs" => with_vfs(|vfs| vfs.mount_fs(&target, &SysFs::new(), source, mount_flags)),
        "cgroup2" => {
            kernel_fs::cgroup2::set_process_hooks(crate::process::current_pid, |pid| {
                pid == 1
                    || crate::process::process_info(pid).is_some_and(|info| {
                        !matches!(
                            info.state,
                            kernel_core::task::TaskState::Zombie
                                | kernel_core::task::TaskState::Dead
                        )
                    })
            });
            let result = with_vfs(|vfs| {
                vfs.mount_fs(
                    &target,
                    &Cgroup2Fs::new(),
                    source,
                    mount_flags | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                )
            });
            if result.is_ok() {
                *CGROUP_MOUNT_TARGET.lock() = Some(target.clone());
                kernel_fs::cgroup2::set_event_hook(crate::vfs::state::cgroup_event_hook);
                kernel_fs::cgroup2::set_pid_cgroup_hook(crate::proc_backend::set_process_cgroup);
            }
            result
        }
        "ext4" => {
            let device = block_device_from_source(source)?;
            let filesystem = Ext4Fs::new_deferred(device)?;
            with_vfs(|vfs| vfs.mount_fs(&target, &filesystem, source, mount_flags))
        }
        "iso9660" | "iso" => {
            let device = block_device_from_source(source)?;
            let filesystem = Iso9660Fs::new(device)?;
            with_vfs(|vfs| {
                vfs.mount_fs(
                    &target,
                    &filesystem,
                    source,
                    mount_flags | MountFlags::RDONLY,
                )
            })
        }
        "squashfs" => {
            let device = block_device_from_source(source)?;
            let filesystem = SquashFs::new(device)?;
            with_vfs(|vfs| {
                vfs.mount_fs(
                    &target,
                    &filesystem,
                    source,
                    mount_flags | MountFlags::RDONLY,
                )
            })
        }
        "overlay" => {
            let options = parse_overlay_options(data)?;
            let lower = inode_at(&options.lower)?;
            let upper = inode_at(&options.upper)?;
            let work = inode_at(&options.work)?;
            let overlay = OverlayFs::new(
                OverlayBackingInode::wrap(lower),
                OverlayBackingInode::wrap(upper),
                OverlayBackingInode::wrap(work),
            )?;
            with_vfs(|vfs| vfs.mount_fs(&target, &overlay, source, mount_flags))
        }
        "vfat" | "msdos" | "fat" => {
            let device = block_device_from_source(source)?;
            let filesystem = VFatFs::new(device)?;
            with_vfs(|vfs| vfs.mount_fs(&target, &filesystem, source, mount_flags))
        }
        _ => Err(KernelError::DeviceNotFound),
    })
}

struct OverlayOptions {
    lower: String,
    upper: String,
    work: String,
}

fn parse_overlay_options(data: &str) -> KernelResult<OverlayOptions> {
    let mut lower = None;
    let mut upper = None;
    let mut work = None;
    for item in data.split(',') {
        if item.is_empty() {
            continue;
        }
        let (key, value) = item.split_once('=').ok_or(KernelError::InvalidArgument)?;
        if value.is_empty() {
            return Err(KernelError::InvalidArgument);
        }
        match key {
            "lowerdir" => {
                if value.contains(':') {
                    return Err(KernelError::NotSupported);
                }
                lower = Some(String::from(value));
            }
            "upperdir" => upper = Some(String::from(value)),
            "workdir" => work = Some(String::from(value)),
            _ => return Err(KernelError::NotSupported),
        }
    }
    Ok(OverlayOptions {
        lower: lower.ok_or(KernelError::InvalidArgument)?,
        upper: upper.ok_or(KernelError::InvalidArgument)?,
        work: work.ok_or(KernelError::InvalidArgument)?,
    })
}

/// Resolve an ext4 `source` through the devfs block registry.
pub fn block_device_from_source(source: &str) -> KernelResult<Arc<dyn BlockDevice>> {
    let name = source.strip_prefix("/dev/").unwrap_or(source);
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(KernelError::DeviceNotFound);
    }
    kernel_fs::devfs::block_device(name).map_err(|_| KernelError::DeviceNotFound)
}

/// Mount the boot ext4 filesystem read-only at `/mnt`.
pub fn mount_ext4(device: Arc<dyn BlockDevice>) -> KernelResult<()> {
    let filesystem = Ext4Fs::new(device)?;
    bump_result(with_vfs(|vfs| {
        vfs.mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY)
    }))?;
    crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted\n");
    Ok(())
}

/// Mount the ext4 filesystem of a partitioned virtio-blk disk at `/mnt`.
pub fn mount_ext4_disk(device: Arc<dyn BlockDevice>, capacity_sectors: u64) -> KernelResult<()> {
    let partitions = read_partitions_with_capacity(&*device, Some(capacity_sectors))?;
    for partition in partitions {
        let partition_device =
            match PartitionDevice::new(Arc::clone(&device), partition.start_lba, partition.sectors)
            {
                Ok(device) => device,
                Err(_) => continue,
            };
        let block_device: Arc<dyn BlockDevice> = Arc::new(partition_device);
        let Ok(filesystem) = Ext4Fs::new(block_device) else {
            continue;
        };
        bump_result(with_vfs(|vfs| {
            vfs.mount_fs("/mnt", &filesystem, "virtio-blk", MountFlags::RDONLY)
        }))?;
        crate::console::EARLY_CONSOLE.write_str("kernel: ext4 mounted partition=");
        crate::console::write_u64(u64::from(partition.index));
        crate::console::EARLY_CONSOLE.write_str("\n");
        return Ok(());
    }
    mount_ext4(device)
}

/// Mount a writable 9P share at `/host`.
pub fn mount_9p(channel: Arc<dyn kernel_fs::NinePChannel>, tag: &str) -> KernelResult<()> {
    let filesystem = kernel_fs::NinePFs::new(channel, tag)?;
    bump_result(with_vfs(|vfs| {
        vfs.mount_fs("/host", &filesystem, tag, MountFlags::empty())
    }))?;
    Ok(())
}

/// Mount the persistent overlay at `/persist` over the 9P share at `/host`.
pub fn mount_persistent_overlay() -> KernelResult<()> {
    let host_mounted = mount_table()
        .iter()
        .any(|mount| mount.target() == "/host" && mount.fs_name() == "9p");
    if !host_mounted {
        return Err(KernelError::NotFound);
    }
    for directory in [
        "/host/root",
        "/host/root/lower",
        "/host/root/upper",
        "/host/root/work",
    ] {
        match mkdir(directory, Mode::new(0o755)) {
            Ok(()) => {}
            Err(KernelError::AlreadyExists) => {}
            Err(error) => return Err(error),
        }
    }
    let lower = OverlayBackingInode::wrap(inode_at("/host/root/lower")?);
    let upper = OverlayBackingInode::wrap(inode_at("/host/root/upper")?);
    let work = OverlayBackingInode::wrap(inode_at("/host/root/work")?);
    let overlay = OverlayFs::new(lower, upper, work)?;
    bump_result(with_vfs(|vfs| {
        vfs.mount_fs("/persist", &overlay, "overlay", MountFlags::empty())
    }))
}

fn mount_ids_for_umount(target: &str, detach: bool) -> Vec<u64> {
    let Ok(target) = path::normalize(target) else {
        return Vec::new();
    };
    if target == "/" {
        return Vec::new();
    }
    let mounts = mounts_current();
    mounts
        .iter()
        .filter(|mount| {
            mount.target() == target
                || (detach && kernel_fs::mount::path_covers(&target, mount.target()))
        })
        .map(|mount| mount.id())
        .collect()
}

pub fn clear_cgroup_mount(target: &str, detach: bool) -> bool {
    let Ok(target) = path::normalize(target) else {
        return false;
    };
    let mut slot = CGROUP_MOUNT_TARGET.lock();
    let covered = match slot.as_deref() {
        Some(current) => {
            current == target || (detach && kernel_fs::mount::path_covers(&target, current))
        }
        None => false,
    };
    if covered {
        *slot = None;
        kernel_fs::cgroup2::clear_pid_cgroup_hook();
        crate::proc_backend::clear_process_cgroups();
    }
    covered
}

/// Detach the mount at `target`.
pub fn umount(target: &str) -> KernelResult<()> {
    umount_with_request(target, UmountRequest::Normal)
}

/// Execute a neutral unmount request in the calling namespace.
pub fn umount_with_request(target: &str, request: UmountRequest) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let detach = matches!(request, UmountRequest::Detach);
    let ids = mount_ids_for_umount(target, detach);
    let result = if detach {
        bump_result(with_vfs(|vfs| vfs.umount_detach(target)))
    } else {
        bump_result(with_vfs(|vfs| vfs.umount(target)))
    };
    if result.is_ok() {
        clear_cgroup_mount(target, detach);
        crate::fd::Inotify::notify_unmount(&ids);
    }
    result
}

/// Stable mount identity covering `path`, if the path is mounted.
pub fn mount_id_of_path(path: &str) -> Option<u64> {
    let absolute = path::resolve_at("/", path).ok()?;
    with_vfs_read(|vfs| vfs.mount_snapshot(&absolute))
        .ok()
        .map(|(mount, _)| mount.id())
}

/// Clone the live mount table for `/proc/mounts`.
pub fn mount_table() -> Vec<MountPoint> {
    mounts_current()
}

/// Clone the live mount table without blocking on the VFS registry.
pub fn mount_table_try() -> Option<Vec<MountPoint>> {
    mounts_current_try()
}

/// Longest visible mount covering `path` in a borrowed mount slice.
fn covering_visible_mount<'a>(mounts: &'a [MountPoint], path: &str) -> Option<&'a MountPoint> {
    mounts
        .iter()
        .filter(|mount| !crate::vfs::is_detached_mount_path(mount.target()))
        .filter(|mount| mount.covers(path))
        .max_by_key(|mount| mount.target().len())
}

/// Mount flags covering `path` in the calling namespace, without cloning the
/// mount table.
pub fn mount_flags_for_path(path: &str) -> MountFlags {
    with_current_mounts(|mounts| {
        covering_visible_mount(mounts, path)
            .map(MountPoint::flags)
            .unwrap_or_default()
    })
}

/// True when any visible mount in the calling namespace carries the
/// no-symlink-follow flag.
pub fn has_nosymfollow_mount() -> bool {
    with_current_mounts(|mounts| {
        mounts.iter().any(|mount| {
            !crate::vfs::is_detached_mount_path(mount.target())
                && mount.flags().contains(MountFlags::NOSYMFOLLOW)
        })
    })
}

/// Whether the mount covering `path` carries the no-symlink-follow flag.
pub fn mount_nosymfollow_for_path(path: &str) -> bool {
    with_current_mounts(|mounts| {
        covering_visible_mount(mounts, path)
            .is_some_and(|mount| mount.flags().contains(MountFlags::NOSYMFOLLOW))
    })
}

/// Mount identity covering `path` in the calling namespace, without cloning
/// the mount table.
pub fn covering_mount_id_current(path: &str) -> Option<u64> {
    with_current_mounts(|mounts| covering_visible_mount(mounts, path).map(MountPoint::id))
}

/// Apply neutral mount attribute changes in the calling namespace.
///
/// The no-symlink-follow attribute is carried by the per-mount flag set when
/// the mount is created; attempting to change only that bit here is rejected
/// with `NotSupported` instead of being silently ignored. Other neutral
/// attribute bits are delegated to the VFS.
pub fn set_mount_attrs(
    target: &str,
    attr_set: u32,
    attr_clr: u32,
    recursive: bool,
) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let target = absolute_mount_path(target)?;
    kernel_fs::mount::MountAttrUpdate::new(attr_set, attr_clr).validate()?;
    let nosymfollow = mount_attrs::NOSYMFOLLOW;
    let current = mount_nosymfollow_for_path(&target);
    if attr_set & nosymfollow != 0 && !current {
        return Err(KernelError::NotSupported);
    }
    if attr_clr & nosymfollow != 0 && current {
        return Err(KernelError::NotSupported);
    }
    let standard_set = attr_set & !nosymfollow;
    let standard_clr = attr_clr & !nosymfollow;
    bump_result(with_vfs(|vfs| {
        vfs.set_mount_attrs(&target, standard_set, standard_clr, recursive)
    }))
}

/// Whether any mount covering `path` in the calling namespace is `nosuid`.
pub fn mount_nosuid_for_path(path: &str) -> bool {
    with_current_mounts(|mounts| {
        covering_visible_mount(mounts, path)
            .is_some_and(|mount| mount.flags().contains(MountFlags::NOSUID))
    })
}

/// Open a mount tree in the calling namespace.
pub fn open_tree_current(target: &str, clone: bool, recursive: bool) -> KernelResult<OpenTree> {
    let target = absolute_mount_path(target)?;
    with_vfs_read(|vfs| vfs.open_tree(&target, clone, recursive))
}

/// Attach a detached mount tree to a user-visible target.
pub fn attach_detached_tree(tree: &DetachedMountTree, target: &str) -> KernelResult<()> {
    permissions::require_sys_admin()?;
    let target = absolute_mount_path(target)?;
    if target == "/" || crate::vfs::is_detached_mount_path(&target) {
        return Err(KernelError::Busy);
    }
    let metadata = stat_path(&target)?;
    if metadata.mode & kernel_fs::vfs::S_IFMT != kernel_fs::vfs::S_IFDIR {
        return Err(KernelError::NotADirectory);
    }
    bump_result(with_vfs(|vfs| vfs.attach_mount_tree(tree, &target)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nosymfollow_flags_are_tracked_by_both_mount_apis() {
        let attr = mount_flags_from_attr(mount_attrs::NOSYMFOLLOW).expect("nosymfollow attr");
        assert_eq!(attr, MountFlags::RELATIME | MountFlags::NOSYMFOLLOW);
        let plain = mount_flags_from_attr(mount_attrs::RDONLY).expect("rdonly attr");
        assert!(plain.contains(MountFlags::RDONLY));
        assert!(plain.contains(MountFlags::RELATIME));
        assert!(!plain.contains(MountFlags::NOSYMFOLLOW));
    }

    #[test]
    fn mount_flags_from_attr_validates_neutral_mask() {
        assert_eq!(
            mount_flags_from_attr(mount_attrs::IDMAP).unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            mount_flags_from_attr(mount_attrs::NOATIME | mount_attrs::STRICTATIME).unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            mount_flags_from_attr(0x8000).unwrap_err(),
            KernelError::InvalidArgument
        );
    }
}
