//! Process credential mapping and POSIX DAC enforcement helpers.
//!
//! The kernel process model stores IDs, supplementary groups and capability
//! sets in [`crate::process::Credentials`]; `kernel-fs` checks DAC with
//! [`kernel_fs::vfs::Credentials`]. This module converts between the two and
//! wraps the `kernel-fs` permission helpers so every path and descriptor
//! operation applies the same rules.

use kavrion_abi::caps::{CHOWN, FOWNER, LAST_CAP};
use kavrion_abi::types::{Mode, Timespec};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::{
    AccessMode, Credentials as FsCredentials, Inode, InodeFile, InodeMeta, InodeRef, S_IFDIR,
    S_IFMT, S_IFREG, check_rename, check_sticky_delete,
};

use crate::process::Credentials as ProcessCredentials;

/// Convert the running process credentials into the `kernel-fs` DAC view.
///
/// The filesystem IDs come from the current filesystem user/group IDs, and
/// the effective capability mask folds in the root-user shortcut (unless the
/// no-root policy bit is set) so `kernel-fs` sees the same capabilities as
/// `Credentials::has_cap_effective`.
pub fn current_fs_credentials() -> FsCredentials {
    let creds = crate::process::current_credentials_or_root();
    let mut capabilities = 0u64;
    for cap in 0..=LAST_CAP {
        if creds.has_cap_effective(cap) {
            capabilities |= 1u64 << cap;
        }
    }
    let base = FsCredentials::new(creds.fsuid, creds.fsgid, capabilities);
    base.with_groups(creds.groups()).unwrap_or(base)
}

/// Selects the credential view used by `access(2)`-style checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessIdentity {
    /// Real user/group IDs (the default for `access(2)`/`faccessat(2)`).
    Real,
    /// Effective filesystem IDs and capabilities (`AT_EACCESS`).
    Effective,
}

fn access_capability_view(creds: &ProcessCredentials, identity: AccessIdentity) -> u64 {
    let mut capabilities = 0u64;
    match identity {
        AccessIdentity::Effective => {
            for cap in 0..=LAST_CAP {
                if creds.has_cap_effective(cap) {
                    capabilities |= 1u64 << cap;
                }
            }
        }
        AccessIdentity::Real => {
            // Match Linux `access_override_creds()`: the real IDs are used,
            // effective capabilities are cleared for a non-root real UID, and a
            // root real UID promotes its permitted set. `SECBIT_NO_SETUID_FIXUP`
            // (the neutral FREEZE_ID_FIXUP policy) leaves the capability sets
            // untouched.
            if creds.policy.freezes_id_fixup() {
                for cap in 0..=LAST_CAP {
                    if creds.has_cap_effective(cap) {
                        capabilities |= 1u64 << cap;
                    }
                }
            } else if creds.uid == 0 {
                for cap in 0..=LAST_CAP {
                    if creds.has_cap_permitted(cap) {
                        capabilities |= 1u64 << cap;
                    }
                }
            }
        }
    }
    capabilities
}

/// Build the `kernel-fs` DAC view for an explicit access identity.
///
/// Supplementary groups are shared by both views, mirroring Linux where
/// `access_override_creds()` replaces the filesystem IDs and effective
/// capabilities but keeps the supplementary group list.
pub fn access_fs_credentials_for(
    creds: &ProcessCredentials,
    identity: AccessIdentity,
) -> FsCredentials {
    let (uid, gid) = match identity {
        AccessIdentity::Real => (creds.uid, creds.gid),
        AccessIdentity::Effective => (creds.fsuid, creds.fsgid),
    };
    let base = FsCredentials::new(uid, gid, access_capability_view(creds, identity));
    base.with_groups(creds.groups()).unwrap_or(base)
}

/// Current credentials for an `access(2)`/`faccessat2(2)` identity view.
pub fn access_fs_credentials(identity: AccessIdentity) -> FsCredentials {
    let creds = crate::process::current_credentials_or_root();
    access_fs_credentials_for(&creds, identity)
}

/// Check path access with an explicit real or effective credential view.
pub fn access_path_mode_with_identity(
    path: &str,
    mode: Mode,
    identity: AccessIdentity,
) -> KernelResult<()> {
    crate::vfs::mutate::access_path_mode_with_identity(path, mode, identity)
}

/// Check path access without following the final symlink using an explicit
/// real or effective credential view.
pub fn access_path_mode_nofollow_with_identity(
    path: &str,
    mode: Mode,
    identity: AccessIdentity,
) -> KernelResult<()> {
    crate::vfs::mutate::access_path_mode_nofollow_with_identity(path, mode, identity)
}

/// Check descriptor access with an explicit real or effective credential view.
pub fn access_fd_mode_with_identity(
    fd: u64,
    mode: Mode,
    identity: AccessIdentity,
) -> KernelResult<()> {
    crate::vfs::mutate::access_fd_mode_with_identity(fd, mode, identity)
}

/// Whether the running process has the effective capability `cap`.
///
/// This is the neutral credential query used by the DAC mode-bit helpers; the
/// capability numbers come from the neutral `kavrion_abi` contract.
pub fn has_effective_cap(cap: u32) -> bool {
    crate::process::current_credentials_or_root().has_cap_effective(cap)
}

/// Hook enforcing a neutral capability requirement for an ABI personality.
pub type CapabilityGateHook = fn(u32) -> KernelResult<()>;

static CAPABILITY_GATE_HOOK: SpinLock<Option<CapabilityGateHook>> = SpinLock::new(None);

/// Install the ABI capability-gate policy.
pub fn set_capability_gate_hook(hook: CapabilityGateHook) {
    *CAPABILITY_GATE_HOOK.lock() = Some(hook);
}

/// Remove the ABI capability-gate policy.
pub fn clear_capability_gate_hook() {
    *CAPABILITY_GATE_HOOK.lock() = None;
}

/// Require capability `cap` under the installed ABI policy.
///
/// The neutral default has no capability policy and accepts the request.
pub fn require_cap(cap: u32) -> KernelResult<()> {
    match *CAPABILITY_GATE_HOOK.lock() {
        Some(hook) => hook(cap),
        None => Ok(()),
    }
}

/// Hook enforcing the neutral mount authorization policy.
pub type MountAuthorizationHook = fn() -> KernelResult<()>;

static MOUNT_AUTHORIZATION_HOOK: SpinLock<Option<MountAuthorizationHook>> = SpinLock::new(None);

/// Install the ABI mount/namespace authorization policy.
pub fn set_mount_authorization_hook(hook: MountAuthorizationHook) {
    *MOUNT_AUTHORIZATION_HOOK.lock() = Some(hook);
}

/// Remove the ABI mount/namespace authorization policy.
pub fn clear_mount_authorization_hook() {
    *MOUNT_AUTHORIZATION_HOOK.lock() = None;
}

/// Require mount/namespace administration authorization under the installed
/// ABI policy. The neutral default accepts the request.
pub fn require_mount_authorization() -> KernelResult<()> {
    match *MOUNT_AUTHORIZATION_HOOK.lock() {
        Some(hook) => hook(),
        None => Ok(()),
    }
}

/// Require administrative authorization for namespace/mount operations.
///
/// Kept as a neutral alias for callers outside the mount service; the active
/// ABI hook decides which capability (if any) is required.
pub fn require_sys_admin() -> KernelResult<()> {
    require_mount_authorization()
}

/// Hook enforcing the neutral mknod authorization policy for a mode word.
pub type MknodAuthorizationHook = fn(u32) -> KernelResult<()>;

static MKNOD_AUTHORIZATION_HOOK: SpinLock<Option<MknodAuthorizationHook>> = SpinLock::new(None);

/// Install the ABI mknod authorization policy.
pub fn set_mknod_authorization_hook(hook: MknodAuthorizationHook) {
    *MKNOD_AUTHORIZATION_HOOK.lock() = Some(hook);
}

/// Remove the ABI mknod authorization policy.
pub fn clear_mknod_authorization_hook() {
    *MKNOD_AUTHORIZATION_HOOK.lock() = None;
}

/// Filesystem IDs assigned to newly created inodes.
pub fn new_owner_ids() -> (u32, u32) {
    let creds = crate::process::current_credentials_or_root();
    (creds.fsuid, creds.fsgid)
}

/// Assign the caller's filesystem IDs to a freshly created inode.
pub fn assign_new_owner(inode: &dyn Inode) -> KernelResult<()> {
    let (uid, gid) = new_owner_ids();
    if inode.uid() == uid && inode.gid() == gid {
        return Ok(());
    }
    match inode.set_owner(uid, gid) {
        Ok(()) => Ok(()),
        // Filesystems without ownership semantics (for example a 9p export
        // with no ownership or a FAT mount) may reject owner updates; creation
        // still succeeds with the ownership reported by the filesystem.
        Err(
            KernelError::NotPermitted
            | KernelError::OperationNotSupported
            | KernelError::NotSupported,
        ) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Check creating an entry inside `parent` (`W | X`).
pub fn check_create(parent: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    InodeMeta::from_inode(parent).check_create(&creds)
}

/// Check truncating an inode using the running process credentials.
pub fn check_truncate(inode: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    InodeMeta::from_inode(inode).check_truncate(&creds)
}

/// Check access mode bits on an inode with explicit credentials.
pub fn check_access_with(inode: &dyn Inode, mode: u32, creds: &FsCredentials) -> KernelResult<()> {
    let wanted = mode & 0o7;
    InodeMeta::from_inode(inode).check_access(creds, AccessMode(wanted))
}

/// Check access mode bits on an inode with the running credentials.
pub fn check_access(inode: &dyn Inode, mode: u32) -> KernelResult<()> {
    let creds = current_fs_credentials();
    check_access_with(inode, mode, &creds)
}

/// Check execute permission on an opened executable or interpreter inode.
///
/// Uses the normal POSIX owner/group/other execute bits and the existing
/// root/`DAC_OVERRIDE` semantics: at least one execute bit is still required.
pub fn check_execute(inode: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    check_access_with(inode, AccessMode::EXEC.bits(), &creds)
}

/// Open an executable or interpreter and check execute permission on the
/// actual opened inode.
///
/// Read permission is intentionally not required: `execve(2)` checks execute
/// permission and directory search, not file read access. The returned handle
/// keeps the resolved inode so callers can read image bytes and privilege
/// metadata without resolving the path a second time.
pub(crate) fn open_executable(path: &str) -> KernelResult<InodeFile> {
    let file = crate::vfs::mutate::open_file_for_exec(path)?;
    check_execute(file.inode_ref().as_ref())?;
    Ok(file)
}

/// Check deleting `victim` from `parent`, including sticky-directory rules.
pub fn check_delete(parent: &dyn Inode, victim: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    let parent_meta = InodeMeta::from_inode(parent);
    parent_meta.check_create(&creds)?;
    parent_meta.check_sticky_delete(victim.uid(), &creds)
}

/// Check renaming `victim` between two parents.
///
/// Requires `W | X` and the sticky rule on the source parent, `W | X` on the
/// destination parent and the sticky rule on any replaced destination entry.
pub fn check_rename_entry(
    old_parent: &dyn Inode,
    victim: &dyn Inode,
    new_parent: &dyn Inode,
    replaced: Option<&dyn Inode>,
) -> KernelResult<()> {
    let creds = current_fs_credentials();
    check_rename(
        InodeMeta::from_inode(old_parent),
        victim.uid(),
        InodeMeta::from_inode(new_parent),
        &creds,
    )?;
    if let Some(replaced) = replaced {
        check_sticky_delete(InodeMeta::from_inode(new_parent), replaced.uid(), &creds)?;
    }
    Ok(())
}

/// Mode change permission check: the inode owner or a process with `FOWNER`
/// may change permission bits.
pub fn check_chmod(inode: &dyn Inode) -> KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    if creds.fsuid == inode.uid() || creds.has_cap_effective(FOWNER) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

/// Ownership change permission check.
///
/// A caller must be the inode owner or hold `FOWNER`/`CHOWN` to change
/// ownership at all. Changing the user ID requires `CHOWN`. Changing the
/// group ID requires `CHOWN`, or an owner/`FOWNER` caller whose
/// effective or supplementary groups contain the target group.
pub fn check_chown(
    inode: &dyn Inode,
    new_uid: Option<u32>,
    new_gid: Option<u32>,
) -> KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    let owner = creds.fsuid == inode.uid();
    let cap_chown = creds.has_cap_effective(CHOWN);
    let cap_fowner = creds.has_cap_effective(FOWNER);
    if !owner && !cap_chown && !cap_fowner {
        return Err(KernelError::NotPermitted);
    }
    if let Some(uid) = new_uid
        && uid != inode.uid()
        && !cap_chown
    {
        return Err(KernelError::NotPermitted);
    }
    if let Some(gid) = new_gid
        && gid != inode.gid()
        && !cap_chown
    {
        let in_group = creds.fsgid == gid
            || creds.egid == gid
            || creds.gid == gid
            || creds.groups().contains(&gid);
        if !(owner || cap_fowner) || !in_group {
            return Err(KernelError::NotPermitted);
        }
    }
    Ok(())
}

/// Timestamp update classification used for POSIX permission checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeChange {
    /// Both timestamps are omitted; the operation is a no-op.
    Omit,
    /// Both timestamps are set to the current time.
    Current,
    /// At least one timestamp is an explicit value.
    Explicit,
}

/// Check whether the running caller may update timestamps on `inode`.
pub fn check_utimes(inode: &dyn Inode, change: TimeChange) -> KernelResult<()> {
    if change == TimeChange::Omit {
        return Ok(());
    }
    let creds = crate::process::current_credentials_or_root();
    if creds.fsuid == inode.uid() || creds.has_cap_effective(FOWNER) {
        return Ok(());
    }
    if change == TimeChange::Explicit {
        return Err(KernelError::NotPermitted);
    }
    let fs_creds = current_fs_credentials();
    InodeMeta::from_inode(inode).check_access(&fs_creds, AccessMode(2))
}

/// Apply timestamp updates with an explicit permission policy.
pub fn set_times_with_policy(
    path: &str,
    atime: Option<Timespec>,
    mtime: Option<Timespec>,
    change: TimeChange,
) -> KernelResult<()> {
    crate::vfs::mutate::set_times_with_policy(path, atime, mtime, change)
}

/// Apply no-follow timestamp updates with an explicit permission policy.
pub fn set_times_nofollow_with_policy(
    path: &str,
    atime: Option<Timespec>,
    mtime: Option<Timespec>,
    change: TimeChange,
) -> KernelResult<()> {
    crate::vfs::mutate::set_times_nofollow_with_policy(path, atime, mtime, change)
}

/// Check read permission for extended-attribute reads and listings.
pub fn check_xattr_read(inode: &dyn Inode) -> KernelResult<()> {
    let creds = current_fs_credentials();
    InodeMeta::from_inode(inode).check_access(&creds, AccessMode(4))
}

/// Check owner/write permission for extended-attribute updates and removals.
pub fn check_xattr_write(inode: &dyn Inode) -> KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    if creds.fsuid == inode.uid() || creds.has_cap_effective(FOWNER) {
        return Ok(());
    }
    let fs_creds = current_fs_credentials();
    InodeMeta::from_inode(inode).check_access(&fs_creds, AccessMode(2))
}

/// Check protected-hardlinks rules for creating a link to `inode`.
pub fn check_hard_link(inode: &dyn Inode, path: Option<&str>) -> KernelResult<()> {
    let mode = inode.mode().get();
    if mode & S_IFMT == S_IFDIR {
        return Err(KernelError::NotPermitted);
    }
    let creds = crate::process::current_credentials_or_root();
    if creds.fsuid == inode.uid() || creds.has_cap_effective(FOWNER) {
        return Ok(());
    }
    if mode & S_IFMT != S_IFREG || mode & (0o4000 | 0o2000) != 0 {
        return Err(KernelError::NotPermitted);
    }
    let privileged = crate::process::read_file_privilege(inode, path)
        .map(|privilege| privilege.is_some())
        .unwrap_or(true);
    if privileged {
        return Err(KernelError::NotPermitted);
    }
    let fs_creds = current_fs_credentials();
    match InodeMeta::from_inode(inode).check_access(&fs_creds, AccessMode(6)) {
        Ok(()) => Ok(()),
        Err(KernelError::PermissionDenied) => Err(KernelError::NotPermitted),
        Err(error) => Err(error),
    }
}

/// Resolve an inode without following a final symlink, with search checks.
pub fn resolve_inode_nofollow(path: &str) -> KernelResult<InodeRef> {
    crate::vfs::path::inode_at_nofollow(path)
}

/// Resolve a watch target with current-credential search and read checks.
pub fn resolve_inotify_watch(
    path: &str,
    follow_final: bool,
) -> KernelResult<crate::vfs::InodeIdentity> {
    let creds = current_fs_credentials();
    crate::vfs::path::watch_identity(path, follow_final, &creds)
}

/// Require creation authorization for `mode` under the installed ABI policy.
///
/// The neutral default accepts every mode; an ABI personality may require a
/// device-node capability for character or block nodes.
pub fn check_mknod_mode(mode: u32) -> KernelResult<()> {
    match *MKNOD_AUTHORIZATION_HOOK.lock() {
        Some(hook) => hook(mode),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
