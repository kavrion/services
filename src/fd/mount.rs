//! Filesystem context and mount descriptors for the new mount API.
//!
//! A filesystem-context descriptor holds pending mount options and realizes a
//! tmpfs root on create. The mount descriptor turns that root into a detached
//! mount (`FdObject::Mount`) which can be attached to the visible VFS.
//!
//! The neutral service natively realizes tmpfs contexts and accepts options
//! through an ABI-installed [`FsContextHook`] for additional filesystem
//! containers. The hook validates and translates textual option events into
//! typed [`TmpfsMountOptions`] and neutral [`MountFlags`] values; the service
//! stores only those typed values and never interprets option names itself.
//! User pointers are copied by the syscall layer.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::{DetachedMountTree, MountFlags, MountPoint};
use kernel_fs::tmpfs::{Tmpfs, TmpfsMountOptions};
use kernel_fs::vfs::InodeRef;

use crate::vfs;
use crate::vfs::permissions;

use super::table::{FdObject, fd_insert, fd_object};

/// Neutral classification of a filesystem name by an ABI [`FsContextHook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsContextSupport {
    /// The hook provides this filesystem context.
    Supported,
    /// The filesystem exists but is unsupported by the new mount API; callers
    /// should fall back to the classic mount path.
    Unsupported,
    /// The filesystem name is not known.
    Unknown,
}

/// Option event passed to an ABI [`FsContextHook`] validator.
pub enum FsContextOption<'a> {
    Flag(&'a str),
    String(&'a str, &'a str),
    Binary(&'a str),
    Path(&'a str, &'a str),
    Fd(&'a str),
}

/// ABI-provided filesystem-context policy.
#[derive(Clone, Copy)]
pub struct FsContextHook {
    /// Classify a filesystem name not handled natively by the service.
    pub support: fn(&str) -> FsContextSupport,
    /// Validate one option for an ABI-provided filesystem type.
    pub validate: fn(&str, FsContextOption<'_>) -> KernelResult<()>,
    /// Realize a root inode for an ABI-provided filesystem type.
    pub realize: fn(&str) -> KernelResult<InodeRef>,
    /// Static mount name recorded for a supported ABI filesystem type.
    pub mount_name: fn(&str) -> Option<&'static str>,
    /// Validate and translate one typed tmpfs context option.
    pub tmpfs_option:
        fn(FsContextOption<'_>, &mut TmpfsMountOptions, &mut MountFlags) -> KernelResult<()>,
    /// Apply one flag option validated for an ABI-provided filesystem type.
    pub apply_flag: fn(&str, &mut MountFlags) -> KernelResult<()>,
}

static FS_CONTEXT_HOOK: SpinLock<Option<FsContextHook>> = SpinLock::new(None);

/// Install the ABI filesystem-context hook.
pub fn set_fs_context_hook(hook: FsContextHook) {
    *FS_CONTEXT_HOOK.lock() = Some(hook);
}

/// Remove the ABI filesystem-context hook.
pub fn clear_fs_context_hook() {
    *FS_CONTEXT_HOOK.lock() = None;
}

/// Filesystem type realized by an [`FsContext`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum FsKind {
    Tmpfs,
    External(String),
}

/// A pending or realized mount context behind a filesystem-context descriptor.
pub struct FsContext {
    kind: FsKind,
    mount_name: &'static str,
    ready: bool,
    root: Option<InodeRef>,
    flags: MountFlags,
    /// Typed tmpfs options translated by the installed hook.
    tmpfs_options: TmpfsMountOptions,
    /// Detached mount targets created from this context, with
    /// the per-mount attributes they were created with.
    mounts: Vec<(String, MountFlags)>,
    /// Realized tmpfs instance so reconfiguration can update its root options.
    tmpfs: Option<Tmpfs>,
}

impl FsContext {
    fn new(kind: FsKind, mount_name: &'static str) -> Self {
        Self {
            kind,
            mount_name,
            ready: false,
            root: None,
            flags: MountFlags::empty(),
            tmpfs_options: TmpfsMountOptions::default(),
            mounts: Vec::new(),
            tmpfs: None,
        }
    }

    fn realize(&mut self) -> KernelResult<InodeRef> {
        match self.kind.clone() {
            FsKind::Tmpfs => {
                let filesystem = Tmpfs::with_options(self.tmpfs_options);
                let root = filesystem.root();
                self.tmpfs = Some(filesystem);
                Ok(root)
            }
            FsKind::External(fstype) => {
                let hook = (*FS_CONTEXT_HOOK.lock())
                    .as_ref()
                    .copied()
                    .ok_or(KernelError::InvalidArgument)?;
                let realize = hook.realize;
                realize(&fstype)
            }
        }
    }

    fn reapply_options(&self) -> KernelResult<()> {
        if self.kind == FsKind::Tmpfs
            && let Some(tmpfs) = &self.tmpfs
        {
            tmpfs.apply_options(self.tmpfs_options)?;
        }
        Ok(())
    }
}

/// A detached mount created from a filesystem context or mount tree.
///
/// Until `move_mount(2)` attaches it to a user path it lives under an internal
/// hidden target in the VFS; dropping the last descriptor removes it. Once
/// moved, `moved` is set and the descriptor cannot be moved a second time, but
/// it keeps working as a directory reference for `openat(mfd, ".", ...)`.
enum MountSource {
    /// Single mount attached at a hidden target until `move_mount`.
    Hidden(String),
    /// Detached tree cloned by `open_tree(OPEN_TREE_CLONE)`.
    Tree(DetachedMountTree),
    /// Reference to the existing mount at a path (`open_tree` without clone).
    Reference(String),
}

pub struct MountFd {
    path: String,
    root: InodeRef,
    source: MountSource,
    moved: bool,
    /// `mount_setattr` updates queued before a detached tree is attached.
    pending_attrs: Vec<(u32, u32, bool)>,
}

impl MountFd {
    fn new_hidden(path: String, root: InodeRef) -> Self {
        Self {
            path: path.clone(),
            root,
            source: MountSource::Hidden(path),
            moved: false,
            pending_attrs: Vec::new(),
        }
    }

    fn new_tree(tree: DetachedMountTree, root: InodeRef) -> Self {
        Self {
            path: String::new(),
            root,
            source: MountSource::Tree(tree),
            moved: false,
            pending_attrs: Vec::new(),
        }
    }

    fn new_reference(target: String, root: InodeRef) -> Self {
        Self {
            path: target.clone(),
            root,
            source: MountSource::Reference(target),
            moved: false,
            pending_attrs: Vec::new(),
        }
    }

    pub fn root(&self) -> &InodeRef {
        &self.root
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn is_moved(&self) -> bool {
        self.moved
    }
}

impl Drop for MountFd {
    fn drop(&mut self) {
        if !self.moved
            && let MountSource::Hidden(path) = &self.source
        {
            vfs::remove_detached_mount(path);
        }
    }
}

/// Decoded operation for [`fd_fsconfig`].
pub enum FsConfigCommand<'a> {
    SetFlag { key: &'a str },
    SetString { key: &'a str, value: &'a str },
    SetBinary { key: &'a str },
    SetPath { key: &'a str, value: &'a str },
    SetFd { key: &'a str },
    Create,
    CreateExclusive,
    Reconfigure,
}

/// Create a filesystem-context descriptor for `fs_name`.
///
/// `"tmpfs"` is handled natively; other filesystem types are delegated to the
/// installed ABI [`FsContextHook`]. Unknown types return `ENODEV`.
pub fn fd_fsopen(slot: usize, fs_name: &str, cloexec: bool) -> KernelResult<u64> {
    permissions::require_mount_authorization()?;
    let (kind, mount_name) = if fs_name == "tmpfs" {
        (FsKind::Tmpfs, "tmpfs")
    } else {
        let hook = (*FS_CONTEXT_HOOK.lock())
            .as_ref()
            .copied()
            .ok_or(KernelError::DeviceNotFound)?;
        match (hook.support)(fs_name) {
            FsContextSupport::Supported => {
                let mount_name = (hook.mount_name)(fs_name).ok_or(KernelError::InvalidArgument)?;
                (FsKind::External(String::from(fs_name)), mount_name)
            }
            FsContextSupport::Unsupported => return Err(KernelError::NotSupported),
            FsContextSupport::Unknown => return Err(KernelError::DeviceNotFound),
        }
    };
    fd_insert(
        slot,
        FdObject::FsContext(FsContext::new(kind, mount_name)),
        cloexec,
    )
}

/// Validate that `fd` is an open filesystem-context descriptor.
pub fn fd_fs_check_context(slot: usize, fd: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::FsContext(_) => Ok(()),
        _ => Err(KernelError::InvalidArgument),
    }
}

fn validate_external_option(fstype: &str, option: FsContextOption<'_>) -> KernelResult<()> {
    let hook = (*FS_CONTEXT_HOOK.lock())
        .as_ref()
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    (hook.validate)(fstype, option)
}

fn apply_tmpfs_option(context: &mut FsContext, option: FsContextOption<'_>) -> KernelResult<()> {
    let hook = (*FS_CONTEXT_HOOK.lock())
        .as_ref()
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    let mut options = context.tmpfs_options;
    let mut flags = context.flags;
    (hook.tmpfs_option)(option, &mut options, &mut flags)?;
    context.tmpfs_options = options;
    context.flags = flags;
    Ok(())
}

fn apply_external_flag(flags: &mut MountFlags, key: &str) -> KernelResult<()> {
    let hook = (*FS_CONTEXT_HOOK.lock())
        .as_ref()
        .copied()
        .ok_or(KernelError::InvalidArgument)?;
    let mut updated = *flags;
    (hook.apply_flag)(key, &mut updated)?;
    *flags = updated;
    Ok(())
}

/// Apply one configuration operation to `fd`.
pub fn fd_fsconfig(slot: usize, fd: u64, command: FsConfigCommand<'_>) -> KernelResult<()> {
    permissions::require_mount_authorization()?;
    let object = fd_object(slot, fd)?;
    let mut reconfigure: Option<(MountFlags, Vec<(String, MountFlags)>)> = None;
    {
        let mut entry = object.lock();
        let FdObject::FsContext(context) = &mut *entry else {
            return Err(KernelError::InvalidArgument);
        };
        match command {
            FsConfigCommand::SetFlag { key } => match &context.kind {
                FsKind::Tmpfs => {
                    apply_tmpfs_option(context, FsContextOption::Flag(key))?;
                }
                FsKind::External(fstype) => {
                    let fstype = fstype.clone();
                    validate_external_option(&fstype, FsContextOption::Flag(key))?;
                    apply_external_flag(&mut context.flags, key)?;
                }
            },
            FsConfigCommand::SetString { key, value } => {
                if value.len() > 4096 {
                    return Err(KernelError::InvalidArgument);
                }
                match &context.kind {
                    FsKind::Tmpfs => {
                        apply_tmpfs_option(context, FsContextOption::String(key, value))?;
                    }
                    FsKind::External(fstype) => {
                        validate_external_option(fstype, FsContextOption::String(key, value))?
                    }
                }
            }
            FsConfigCommand::SetBinary { key } => match &context.kind {
                FsKind::Tmpfs => {
                    apply_tmpfs_option(context, FsContextOption::Binary(key))?;
                }
                FsKind::External(fstype) => {
                    validate_external_option(fstype, FsContextOption::Binary(key))?
                }
            },
            FsConfigCommand::SetPath { key, value } => {
                if value.len() > 4096 {
                    return Err(KernelError::InvalidArgument);
                }
                match &context.kind {
                    FsKind::Tmpfs => {
                        apply_tmpfs_option(context, FsContextOption::Path(key, value))?;
                    }
                    FsKind::External(fstype) => {
                        validate_external_option(fstype, FsContextOption::Path(key, value))?
                    }
                }
            }
            FsConfigCommand::SetFd { key } => match &context.kind {
                FsKind::Tmpfs => {
                    apply_tmpfs_option(context, FsContextOption::Fd(key))?;
                }
                FsKind::External(fstype) => {
                    validate_external_option(fstype, FsContextOption::Fd(key))?
                }
            },
            FsConfigCommand::Create => {
                if !context.ready {
                    let root = context.realize()?;
                    context.root = Some(root);
                    context.ready = true;
                } else {
                    // A repeated `CMD_CREATE` also re-applies the pending
                    // flags, which doubles as the fallback path for
                    // callers using the compressed legacy command number.
                    context.reapply_options()?;
                    reconfigure = Some((context.flags, context.mounts.clone()));
                }
            }
            FsConfigCommand::CreateExclusive => {
                if context.ready {
                    return Err(KernelError::InvalidArgument);
                }
                let root = context.realize()?;
                context.root = Some(root);
                context.ready = true;
            }
            FsConfigCommand::Reconfigure => {
                if !context.ready {
                    return Err(KernelError::InvalidArgument);
                }
                context.reapply_options()?;
                reconfigure = Some((context.flags, context.mounts.clone()));
            }
        }
    }
    if let Some((flags, mounts)) = reconfigure {
        for (path, attrs) in mounts {
            match vfs::set_mount_flags(&path, flags | attrs) {
                Ok(()) | Err(KernelError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Build a detached mount descriptor from a realized filesystem context.
///
/// `ms_flags` carries neutral mount-attribute bits; invalid combinations are
/// rejected with `EINVAL`. The detached mount is attached to the internal
/// hidden target and owned by the returned descriptor until `move_mount(2)`
/// consumes it.
pub fn fd_fsmount(slot: usize, fs_fd: u64, cloexec: bool, ms_flags: u32) -> KernelResult<u64> {
    permissions::require_mount_authorization()?;
    let object = fd_object(slot, fs_fd)?;
    let (root, base_flags, mount_name) = {
        let entry = object.lock();
        let FdObject::FsContext(context) = &*entry else {
            return Err(KernelError::InvalidArgument);
        };
        if !context.ready {
            return Err(KernelError::InvalidArgument);
        }
        let Some(root) = context.root.as_ref() else {
            return Err(KernelError::InvalidArgument);
        };
        (Arc::clone(root), context.flags, context.mount_name)
    };
    let attrs = vfs::mount_flags_from_attr(ms_flags)?;
    let flags = base_flags | attrs;
    let hidden = vfs::attach_detached_mount(Arc::clone(&root), flags, mount_name)?;
    let mount = MountFd::new_hidden(hidden.clone(), root);
    let fd = match fd_insert(slot, FdObject::Mount(mount), cloexec) {
        Ok(fd) => fd,
        Err(error) => {
            vfs::remove_detached_mount(&hidden);
            return Err(error);
        }
    };
    // Record the hidden mount in the context so a later reconfigure updates
    // its flags. The context object is still alive through `object`.
    {
        let mut entry = object.lock();
        if let FdObject::FsContext(context) = &mut *entry {
            context.mounts.push((hidden, attrs));
        }
    }
    Ok(fd)
}

/// Install a detached tree from `open_tree(OPEN_TREE_CLONE)` as a mount fd.
pub fn fd_open_tree_detached(
    slot: usize,
    tree: DetachedMountTree,
    cloexec: bool,
) -> KernelResult<u64> {
    let root = tree.root_inode().ok_or(KernelError::NotFound)?;
    fd_insert(
        slot,
        FdObject::Mount(MountFd::new_tree(tree, root)),
        cloexec,
    )
}

/// Install a reference mount fd from `open_tree` without `OPEN_TREE_CLONE`.
pub fn fd_open_tree_reference(
    slot: usize,
    mount: MountPoint,
    target: String,
    cloexec: bool,
) -> KernelResult<u64> {
    let root = Arc::clone(mount.root());
    fd_insert(
        slot,
        FdObject::Mount(MountFd::new_reference(target, root)),
        cloexec,
    )
}

/// Whether `fd` is a mount descriptor, open or moved.
pub fn fd_is_mount_object(slot: usize, fd: u64) -> KernelResult<bool> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    Ok(matches!(&*entry, FdObject::Mount(_)))
}

/// Apply `mount_setattr(2)` attributes through a mount descriptor.
///
/// Hidden single mounts and moved mounts update their namespace entry
/// immediately; detached trees from `open_tree(OPEN_TREE_CLONE)` queue the
/// validated update and apply it once `move_mount` attaches the tree.
pub fn fd_mount_setattr(
    slot: usize,
    fd: u64,
    attr_set: u32,
    attr_clr: u32,
    recursive: bool,
) -> KernelResult<()> {
    permissions::require_mount_authorization()?;
    kernel_fs::mount::MountAttrUpdate::new(attr_set, attr_clr).validate()?;
    let object = fd_object(slot, fd)?;
    let target = {
        let mut entry = object.lock();
        match &mut *entry {
            FdObject::Mount(mount) if mount.is_moved() => Some(String::from(mount.path())),
            FdObject::Mount(mount) => match &mount.source {
                MountSource::Hidden(path) => Some(path.clone()),
                MountSource::Reference(path) => Some(path.clone()),
                MountSource::Tree(_) => {
                    mount.pending_attrs.push((attr_set, attr_clr, recursive));
                    None
                }
            },
            _ => return Err(KernelError::InvalidArgument),
        }
    };
    match target {
        Some(path) => vfs::set_mount_attrs(&path, attr_set, attr_clr, recursive),
        None => Ok(()),
    }
}

/// Path of an unmoved/attached mount descriptor, used as the source of
/// `move_mount(2)` and by the syscall layer to validate the descriptor early.
///
/// A descriptor that was already moved returns `EINVAL`; a closed descriptor
/// returns `EBADF` and a non-mount descriptor returns `EINVAL`.
pub fn fd_mount_fd_path(slot: usize, fd: u64) -> KernelResult<String> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Mount(mount) if !mount.is_moved() => Ok(String::from(mount.path())),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Attach the mount behind `mount_fd` to `target` and consume the descriptor.
///
/// The VFS validates that `target` exists and is a directory before anything
/// moves. On success the mount is marked moved so a second call fails with
/// `EINVAL`; on error the mount remains detached for a retry.
pub fn fd_move_mount_to(slot: usize, mount_fd: u64, target: &str) -> KernelResult<()> {
    permissions::require_mount_authorization()?;
    let object = fd_object(slot, mount_fd)?;
    enum Source {
        Hidden(String),
        Tree(DetachedMountTree),
        Reference(String),
    }
    let source = {
        let entry = object.lock();
        match &*entry {
            FdObject::Mount(mount) if !mount.is_moved() => match &mount.source {
                MountSource::Hidden(path) => Source::Hidden(path.clone()),
                MountSource::Tree(tree) => Source::Tree(tree.clone()),
                MountSource::Reference(path) => Source::Reference(path.clone()),
            },
            _ => return Err(KernelError::InvalidArgument),
        }
    };
    match source {
        Source::Hidden(path) => vfs::move_detached_mount(&path, target)?,
        Source::Tree(tree) => vfs::attach_detached_tree(&tree, target)?,
        Source::Reference(path) => {
            if path == target {
                return Err(KernelError::InvalidArgument);
            }
            vfs::move_mount_path(&path, target)?;
        }
    }
    let pending = {
        let mut entry = object.lock();
        if let FdObject::Mount(mount) = &mut *entry {
            mount.moved = true;
            mount.path = String::from(target);
            core::mem::take(&mut mount.pending_attrs)
        } else {
            Vec::new()
        }
    };
    for (attr_set, attr_clr, recursive) in pending {
        crate::vfs::set_mount_attrs(target, attr_set, attr_clr, recursive)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
