//! Kernel-side managed extended attributes and namespace magic entries.
//!
//! Filesystem drivers such as tmpfs only accept user-namespace xattrs, so ABI
//! personalities can persist validated privilege payloads in a kernel side
//! table keyed by inode identity and attribute name. The table is opaque
//! storage: naming and format validation belong to the ABI adapter. Namespace
//! magic entries provide the procfs namespace descriptors used by namespace
//! entry operations.

use alloc::format;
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

    fn kind_name(&self) -> &'static str {
        match self {
            Self::Mount(_) => "mnt",
            Self::Uts(_) => "uts",
        }
    }
}

/// Target decoded from a `/proc/.../ns/<kind>` magic path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceMagic {
    Current,
    Pid(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NamespaceKind {
    Mount,
    Uts,
}

fn parse_proc_ns(path: &str) -> Option<(NamespaceMagic, NamespaceKind)> {
    let position = path.rfind("/proc/")?;
    let rest = &path[position + 6..];
    let mut parts = rest.split('/');
    let pid = parts.next()?;
    if parts.next()? != "ns" {
        return None;
    }
    let kind = match parts.next()? {
        "mnt" => NamespaceKind::Mount,
        "uts" => NamespaceKind::Uts,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    let magic = if pid == "self" || pid == "thread-self" {
        NamespaceMagic::Current
    } else {
        let pid = pid.parse::<u64>().ok()?;
        if pid == 0 {
            return None;
        }
        NamespaceMagic::Pid(pid)
    };
    Some((magic, kind))
}

/// Resolve a `/proc/.../ns/{mnt,uts}` magic path to a namespace reference.
pub fn namespace_magic_ref(path: &str) -> Option<KernelResult<NamespaceTarget>> {
    let (magic, kind) = parse_proc_ns(path)?;
    Some(match magic {
        NamespaceMagic::Current => Ok(match kind {
            NamespaceKind::Mount => NamespaceTarget::Mount(crate::vfs::current_reference()),
            NamespaceKind::Uts => NamespaceTarget::Uts(crate::process::uts::current_reference()),
        }),
        NamespaceMagic::Pid(pid) => {
            let Some(info) = crate::process::process_info(pid) else {
                return Some(Err(KernelError::NotFound));
            };
            Ok(match kind {
                NamespaceKind::Mount => {
                    NamespaceTarget::Mount(crate::vfs::reference_for_slot(info.slot))
                }
                NamespaceKind::Uts => {
                    NamespaceTarget::Uts(crate::process::uts::reference_for_slot(info.slot))
                }
            })
        }
    })
}

/// Metadata reported for `/proc/.../ns/{mnt,uts}` magic entries.
pub fn namespace_magic_meta(path: &str) -> Option<KernelResult<Metadata>> {
    let reference = namespace_magic_ref(path)?;
    Some(reference.map(|reference| {
        let target = format!("{}:[{}]", reference.kind_name(), reference.id());
        Metadata {
            dev: u64::MAX,
            ino: reference.id(),
            mode: kernel_fs::vfs::S_IFLNK | 0o777,
            size: target.len() as u64,
            nlink: 1,
            ..Metadata::default()
        }
    }))
}

/// Target string returned by `readlink` for `/proc/.../ns/{mnt,uts}`.
pub fn namespace_magic_link(path: &str) -> Option<KernelResult<Vec<u8>>> {
    let reference = namespace_magic_ref(path)?;
    Some(
        reference.map(|reference| {
            format!("{}:[{}]", reference.kind_name(), reference.id()).into_bytes()
        }),
    )
}

/// Require the set-file-capabilities capability before changing managed
/// privilege attributes.
pub fn require_setfcap() -> KernelResult<()> {
    permissions::require_cap(kavrion_abi::caps::SETFCAP)
}

/// Marker used by tests that need an inode number.
#[allow(dead_code)]
fn _ino_marker(_: Ino) {}
