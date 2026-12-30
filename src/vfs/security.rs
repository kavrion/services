//! Kernel-side managed extended attributes and namespace magic entries.
//!
//! Filesystem drivers such as tmpfs only accept user-namespace xattrs, so ABI
//! personalities can persist validated privilege payloads in a kernel side
//! table keyed by inode identity and attribute name. The table is opaque
//! storage: naming and format validation belong to the ABI adapter. Namespace
//! magic entries provide the procfs namespace descriptors used by namespace
//! entry operations.

use alloc::string::String;
use alloc::vec::Vec;

use kavrion_abi::types::Ino;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::vfs::Inode;

use crate::process::uts::UtsNamespaceRef;
use crate::vfs::namespace::NamespaceRef;
use crate::vfs::path::identity_for_inode;
use crate::vfs::permissions;
use crate::vfs::state::Metadata;

/// Maximum number of inodes/names with stored managed attributes.
const MANAGED_XATTR_SLOTS: usize = 64;

struct ManagedXattr {
    key: (u64, u64),
    name: String,
    value: Vec<u8>,
}

static MANAGED_XATTRS: SpinLock<Vec<ManagedXattr>> = SpinLock::new(Vec::new());

fn inode_key(inode: &dyn Inode, path: Option<&str>) -> (u64, u64) {
    identity_for_inode(inode, path).key
}

fn copy_value(value: &[u8]) -> KernelResult<Vec<u8>> {
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| KernelError::NoMemory)?;
    owned.extend_from_slice(value);
    Ok(owned)
}

fn copy_name(name: &str) -> KernelResult<String> {
    let mut owned = String::new();
    owned
        .try_reserve_exact(name.len())
        .map_err(|_| KernelError::NoMemory)?;
    owned.push_str(name);
    Ok(owned)
}

/// Read a stored managed attribute value for `inode`.
pub fn stored_managed_xattr(inode: &dyn Inode, path: Option<&str>, name: &str) -> Option<Vec<u8>> {
    let key = inode_key(inode, path);
    let entries = MANAGED_XATTRS.lock();
    entries
        .iter()
        .find(|entry| entry.key == key && entry.name == name)
        .map(|entry| entry.value.clone())
}

/// Store a managed attribute value for `inode`.
///
/// Callers must already hold the required capability; this helper validates
/// the neutral `CREATE`/`REPLACE` attribute flags and bounds the side table.
pub fn store_managed_xattr(
    inode: &dyn Inode,
    path: Option<&str>,
    name: &str,
    value: &[u8],
    flags: u32,
) -> KernelResult<()> {
    let key = inode_key(inode, path);
    let mut entries = MANAGED_XATTRS.lock();
    let existing = entries
        .iter()
        .position(|entry| entry.key == key && entry.name == name);
    if existing.is_some() && flags & kavrion_abi::flags::xattr::CREATE != 0 {
        return Err(KernelError::AlreadyExists);
    }
    if existing.is_none() && flags & kavrion_abi::flags::xattr::REPLACE != 0 {
        return Err(KernelError::NoData);
    }
    let owned_value = copy_value(value)?;
    if let Some(index) = existing {
        entries[index].value = owned_value;
        return Ok(());
    }
    let owned_name = copy_name(name)?;
    let entry = ManagedXattr {
        key,
        name: owned_name,
        value: owned_value,
    };
    if entries.len() < MANAGED_XATTR_SLOTS {
        entries.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
        entries.push(entry);
        return Ok(());
    }
    // Replace the oldest/highest slot deterministically: managed attributes
    // are rare and bounded; the table is keyed so eviction only loses a value.
    entries[MANAGED_XATTR_SLOTS - 1] = entry;
    Ok(())
}

/// Remove the stored managed attribute value for `inode`.
pub fn remove_managed_xattr(inode: &dyn Inode, path: Option<&str>, name: &str) -> KernelResult<()> {
    let key = inode_key(inode, path);
    let mut entries = MANAGED_XATTRS.lock();
    let Some(index) = entries
        .iter()
        .position(|entry| entry.key == key && entry.name == name)
    else {
        return Err(KernelError::NoData);
    };
    entries.remove(index);
    Ok(())
}

/// Append `name` to an attribute listing when a managed value is present.
pub fn extend_managed_xattr_list(
    inode: &dyn Inode,
    path: Option<&str>,
    name: &str,
    names: &mut Vec<String>,
) {
    if stored_managed_xattr(inode, path, name).is_some() && !names.iter().any(|entry| entry == name)
    {
        names.push(String::from(name));
    }
}

/// Read the attribute value from an inode or the kernel side table.
pub fn read_managed_xattr(inode: &dyn Inode, path: Option<&str>, name: &str) -> Option<Vec<u8>> {
    if let Ok(value) = inode.get_xattr(name) {
        return Some(value.to_vec());
    }
    stored_managed_xattr(inode, path, name)
}

/// Unified namespace descriptor target: mount or UTS namespace.
#[derive(Clone)]
pub enum NamespaceTarget {
    Mount(NamespaceRef),
    Uts(UtsNamespaceRef),
}

impl NamespaceTarget {
    pub fn id(&self) -> u64 {
        match self {
            Self::Mount(reference) => reference.id(),
            Self::Uts(reference) => reference.id(),
        }
    }
}

/// Resolved ABI magic path: namespace target plus readlink payload.
#[derive(Clone)]
pub struct MagicPathResolution {
    pub target: NamespaceTarget,
    pub link: Vec<u8>,
}

/// Hook resolving an ABI-specific magic path to a namespace target and its
/// formatted readlink payload. Returning `None` leaves the path unresolved.
pub type MagicPathHook = fn(&str) -> Option<KernelResult<MagicPathResolution>>;

static MAGIC_PATH_HOOK: SpinLock<Option<MagicPathHook>> = SpinLock::new(None);

/// Install the ABI magic-path parser and formatter.
pub fn set_magic_path_hook(hook: MagicPathHook) {
    *MAGIC_PATH_HOOK.lock() = Some(hook);
}

/// Remove the ABI magic-path parser, restoring the neutral default where no
/// magic paths are recognized.
pub fn clear_magic_path_hook() {
    *MAGIC_PATH_HOOK.lock() = None;
}

fn resolve_magic_path(path: &str) -> Option<KernelResult<MagicPathResolution>> {
    let hook = (*MAGIC_PATH_HOOK.lock())?;
    hook(path)
}

/// Resolve a magic path to its namespace target.
pub fn namespace_magic_ref(path: &str) -> Option<KernelResult<NamespaceTarget>> {
    resolve_magic_path(path).map(|result| result.map(|resolved| resolved.target))
}

/// Metadata reported for a magic path entry.
pub fn namespace_magic_meta(path: &str) -> Option<KernelResult<Metadata>> {
    resolve_magic_path(path).map(|result| {
        result.map(|resolved| {
            let target = resolved.target.id();
            Metadata {
                dev: u64::MAX,
                ino: target,
                mode: kernel_fs::vfs::S_IFLNK | 0o777,
                size: resolved.link.len() as u64,
                nlink: 1,
                ..Metadata::default()
            }
        })
    })
}

/// Target bytes returned by `readlink` for a magic path entry.
pub fn namespace_magic_link(path: &str) -> Option<KernelResult<Vec<u8>>> {
    resolve_magic_path(path).map(|result| result.map(|resolved| resolved.link))
}

/// Require the set-file-capabilities capability before changing managed
/// privilege attributes.
pub fn require_setfcap() -> KernelResult<()> {
    permissions::require_cap(kavrion_abi::caps::SETFCAP)
}

/// Marker used by tests that need an inode number.
#[allow(dead_code)]
fn _ino_marker(_: Ino) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn generic_magic(path: &str) -> Option<KernelResult<MagicPathResolution>> {
        if path != "/virtual/magic" {
            return None;
        }
        let target = NamespaceTarget::Mount(crate::vfs::namespace::NamespaceRef::Initial);
        Some(Ok(MagicPathResolution {
            target,
            link: b"generic-target".to_vec(),
        }))
    }

    #[test]
    fn magic_path_hook_is_generic_and_clearable() {
        clear_magic_path_hook();
        assert!(namespace_magic_ref("/virtual/magic").is_none());
        assert!(namespace_magic_meta("/virtual/magic").is_none());
        assert!(namespace_magic_link("/virtual/magic").is_none());

        set_magic_path_hook(generic_magic);
        assert!(namespace_magic_ref("/virtual/magic").is_some());
        let meta = namespace_magic_meta("/virtual/magic")
            .expect("generic magic metadata")
            .expect("resolved metadata");
        assert_eq!(meta.mode & kernel_fs::vfs::S_IFMT, kernel_fs::vfs::S_IFLNK);
        assert_eq!(meta.size, b"generic-target".len() as u64);
        assert_eq!(
            namespace_magic_link("/virtual/magic")
                .expect("generic magic link")
                .expect("resolved link"),
            b"generic-target"
        );
        assert!(namespace_magic_ref("/virtual/other").is_none());
        clear_magic_path_hook();
    }
}
