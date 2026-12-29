//! Namespace descriptors (`/proc/.../ns/{mnt,uts}`) for namespace entry.

use kernel_core::{KernelError, KernelResult};

use crate::vfs::NamespaceTarget;

use super::table::{FdObject, fd_object};

/// Neutral namespace kind selector for namespace descriptor entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceKind {
    /// Accept any supported namespace type.
    Any,
    /// Mount namespace.
    Mount,
    /// UTS namespace.
    Uts,
}

/// A namespace descriptor opened from `/proc/.../ns/{mnt,uts}`.
pub struct NamespaceFd {
    target: NamespaceTarget,
}

impl NamespaceFd {
    pub fn new(target: NamespaceTarget) -> Self {
        Self { target }
    }

    pub fn target(&self) -> NamespaceTarget {
        self.target.clone()
    }

    /// Namespace id reported by `fstat`/`readlink`.
    pub fn id(&self) -> u64 {
        self.target.id()
    }

    fn accepts(&self, kind: NamespaceKind) -> bool {
        matches!(
            (&self.target, kind),
            (_, NamespaceKind::Any)
                | (NamespaceTarget::Mount(_), NamespaceKind::Mount)
                | (NamespaceTarget::Uts(_), NamespaceKind::Uts)
        )
    }
}

/// Enter the namespace referenced by a namespace descriptor.
///
/// `kind` selects a mount or UTS namespace or accepts any supported type;
/// mismatched kinds and unsupported namespace types return `InvalidArgument`.
/// A descriptor that is not a namespace fd (or is closed) is rejected rather
/// than silently accepted.
pub fn fd_setns(slot: usize, fd: u64, kind: NamespaceKind) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let target = {
        let entry = object.lock();
        match &*entry {
            FdObject::Namespace(namespace) if namespace.accepts(kind) => namespace.target(),
            _ => return Err(KernelError::InvalidArgument),
        }
    };
    match target {
        NamespaceTarget::Mount(reference) => crate::vfs::setns_current(&reference),
        NamespaceTarget::Uts(reference) => crate::process::uts::setns_current(&reference),
    }
}
