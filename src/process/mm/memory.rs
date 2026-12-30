//! Neutral memory protection and mapping flags.
//!
//! These types describe what a mapping asks for without encoding any
//! userspace ABI's numeric flag values. Compatibility personalities translate
//! their own syscall arguments into these semantic values before calling the
//! neutral memory services.

use kernel_core::{KernelError, KernelResult};

/// Page access protection for a user mapping.
///
/// The internal bit positions are an implementation detail; callers construct
/// values from the named constants, [`Protection::from_bits`], or bitwise
/// operations.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Protection(u32);

impl Protection {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    /// Every defined access permission.
    pub const ALL: Self = Self(Self::READ.0 | Self::WRITE.0 | Self::EXEC.0);

    /// Raw permission bits used by internal VMA storage and page-table helpers.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Build a protection value, rejecting bits outside [`Self::ALL`].
    pub fn from_bits(bits: impl ProtectionBits) -> Option<Self> {
        let bits = u32::try_from(bits.protection_bits()).ok()?;
        if bits & !Self::ALL.0 != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Build a protection value, ignoring bits outside [`Self::ALL`].
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Validate that this value contains only defined permission bits.
    pub const fn validate(self) -> KernelResult<Self> {
        if self.0 & !Self::ALL.0 != 0 {
            Err(KernelError::InvalidArgument)
        } else {
            Ok(self)
        }
    }

    /// Whether every permission in `other` is also present in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Union of two protection values.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Intersection of two protection values.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether no access permission is granted.
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    /// Whether read access is granted.
    pub const fn readable(self) -> bool {
        self.contains(Self::READ)
    }

    /// Whether write access is granted.
    pub const fn writable(self) -> bool {
        self.contains(Self::WRITE)
    }

    /// Whether execute access is granted.
    pub const fn executable(self) -> bool {
        self.contains(Self::EXEC)
    }

    /// Whether both write and execute are requested.
    pub const fn write_execute(self) -> bool {
        self.contains(Self::WRITE.union(Self::EXEC))
    }
}

/// Integer inputs accepted by [`Protection::from_bits`].
pub trait ProtectionBits {
    fn protection_bits(self) -> u64;
}

macro_rules! unsigned_protection_bits {
    ($($ty:ty),* $(,)?) => {
        $(impl ProtectionBits for $ty {
            fn protection_bits(self) -> u64 {
                u64::from(self)
            }
        })*
    };
}

unsigned_protection_bits!(u8, u16, u32, u64);

impl ProtectionBits for i32 {
    fn protection_bits(self) -> u64 {
        if self < 0 { u64::MAX } else { self as u64 }
    }
}

impl ProtectionBits for i64 {
    fn protection_bits(self) -> u64 {
        if self < 0 { u64::MAX } else { self as u64 }
    }
}

impl core::ops::BitOr for Protection {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for Protection {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.union(rhs);
    }
}

impl core::ops::BitAnd for Protection {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self {
        self.intersection(rhs)
    }
}

impl From<u8> for Protection {
    fn from(bits: u8) -> Self {
        Self::from_bits_truncate(u32::from(bits))
    }
}

/// Compatibility conversion used by the private device-mapping helpers.
#[doc(hidden)]
pub trait IntoProtection {
    fn into_protection(self) -> Protection;
}

impl IntoProtection for Protection {
    fn into_protection(self) -> Protection {
        self
    }
}

impl IntoProtection for u8 {
    fn into_protection(self) -> Protection {
        Protection::from(self)
    }
}

impl IntoProtection for u32 {
    fn into_protection(self) -> Protection {
        Protection::from_bits_truncate(self)
    }
}

impl IntoProtection for u64 {
    fn into_protection(self) -> Protection {
        Protection::from_bits_truncate(self as u32)
    }
}

/// Semantic flags for creating a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MapFlags {
    /// Back the mapping with anonymous zero-filled memory instead of a file.
    pub anonymous: bool,
    /// Share page-cache changes with other mappings (writable file mappings).
    pub shared: bool,
    /// Keep changes private to this mapping (copy-on-write for file mappings).
    pub private: bool,
    /// Place the mapping at the exact requested address.
    pub fixed: bool,
    /// Materialize pages lazily on first access rather than up front.
    pub lazy: bool,
}

impl MapFlags {
    pub const NONE: Self = Self {
        anonymous: false,
        shared: false,
        private: false,
        fixed: false,
        lazy: false,
    };
    pub const ANONYMOUS: Self = Self {
        anonymous: true,
        ..Self::NONE
    };
    pub const SHARED: Self = Self {
        shared: true,
        ..Self::NONE
    };
    pub const PRIVATE: Self = Self {
        private: true,
        ..Self::NONE
    };
    pub const FIXED: Self = Self {
        fixed: true,
        ..Self::NONE
    };
    pub const LAZY: Self = Self {
        lazy: true,
        ..Self::NONE
    };
    /// Anonymous private mapping at a chosen address.
    pub const ANONYMOUS_PRIVATE: Self = Self {
        anonymous: true,
        private: true,
        ..Self::NONE
    };

    /// Construct a flag set from its semantic components.
    pub const fn new(
        anonymous: bool,
        shared: bool,
        private: bool,
        fixed: bool,
        lazy: bool,
    ) -> Self {
        Self {
            anonymous,
            shared,
            private,
            fixed,
            lazy,
        }
    }

    /// Anonymous private mapping.
    pub const fn anonymous_private() -> Self {
        Self::ANONYMOUS_PRIVATE
    }

    /// File-backed shared mapping.
    pub const fn file_shared() -> Self {
        Self {
            anonymous: false,
            shared: true,
            private: false,
            fixed: false,
            lazy: false,
        }
    }

    /// File-backed private mapping.
    pub const fn file_private() -> Self {
        Self {
            anonymous: false,
            shared: false,
            private: true,
            fixed: false,
            lazy: false,
        }
    }

    pub const fn is_anonymous(self) -> bool {
        self.anonymous
    }

    pub const fn is_shared(self) -> bool {
        self.shared
    }

    pub const fn is_private(self) -> bool {
        self.private
    }

    pub const fn is_fixed(self) -> bool {
        self.fixed
    }

    pub const fn is_lazy(self) -> bool {
        self.lazy
    }

    pub const fn with_fixed(mut self, fixed: bool) -> Self {
        self.fixed = fixed;
        self
    }

    pub const fn with_lazy(mut self, lazy: bool) -> Self {
        self.lazy = lazy;
        self
    }

    /// Validate neutral mapping invariants.
    ///
    /// A mapping must choose exactly one of shared or private, and anonymous
    /// mappings are private.
    pub const fn validate(self) -> KernelResult<Self> {
        if self.shared == self.private {
            return Err(KernelError::InvalidArgument);
        }
        if self.anonymous && !self.private {
            return Err(KernelError::InvalidArgument);
        }
        Ok(self)
    }
}

impl core::ops::BitOr for MapFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self {
            anonymous: self.anonymous || rhs.anonymous,
            shared: self.shared || rhs.shared,
            private: self.private || rhs.private,
            fixed: self.fixed || rhs.fixed,
            lazy: self.lazy || rhs.lazy,
        }
    }
}

impl core::ops::BitOrAssign for MapFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = *self | rhs;
    }
}

/// Legacy numeric map-flag decoding for host tests written against the old
/// service API. Production callers use the semantic fields above.
#[cfg(test)]
impl From<u8> for MapFlags {
    fn from(bits: u8) -> Self {
        Self {
            anonymous: bits & 0x20 != 0,
            shared: bits & 0x01 != 0,
            private: bits & 0x02 != 0,
            fixed: bits & 0x10 != 0,
            lazy: false,
        }
    }
}

/// Semantic flags for remapping an existing mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RemapFlags {
    /// Allow moving the mapping when it cannot grow in place.
    pub may_move: bool,
    /// Move to the exact new address, replacing any destination mapping.
    pub fixed: bool,
    /// Keep the source mapping backed and copy only private anonymous pages.
    pub dont_unmap: bool,
}

impl RemapFlags {
    pub const NONE: Self = Self {
        may_move: false,
        fixed: false,
        dont_unmap: false,
    };
    pub const MAY_MOVE: Self = Self {
        may_move: true,
        ..Self::NONE
    };
    pub const FIXED: Self = Self {
        fixed: true,
        ..Self::NONE
    };
    pub const DONT_UNMAP: Self = Self {
        dont_unmap: true,
        ..Self::NONE
    };

    pub const fn new(may_move: bool, fixed: bool, dont_unmap: bool) -> Self {
        Self {
            may_move,
            fixed,
            dont_unmap,
        }
    }

    pub const fn with_may_move(mut self, may_move: bool) -> Self {
        self.may_move = may_move;
        self
    }

    pub const fn with_fixed(mut self, fixed: bool) -> Self {
        self.fixed = fixed;
        self
    }

    pub const fn with_dont_unmap(mut self, dont_unmap: bool) -> Self {
        self.dont_unmap = dont_unmap;
        self
    }

    pub const fn no_unmap(self) -> bool {
        self.dont_unmap
    }

    /// Validate neutral remap invariants.
    ///
    /// A fixed destination requires permission to move, and keeping the
    /// source mapped is only meaningful for a non-fixed movable remap.
    pub const fn validate(self) -> KernelResult<Self> {
        if self.fixed && !self.may_move {
            return Err(KernelError::InvalidArgument);
        }
        if self.dont_unmap && (self.fixed || !self.may_move) {
            return Err(KernelError::InvalidArgument);
        }
        Ok(self)
    }
}

impl core::ops::BitOr for RemapFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self {
            may_move: self.may_move || rhs.may_move,
            fixed: self.fixed || rhs.fixed,
            dont_unmap: self.dont_unmap || rhs.dont_unmap,
        }
    }
}

impl core::ops::BitOrAssign for RemapFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = *self | rhs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_bits_and_sets_are_neutral() {
        assert_eq!(Protection::default(), Protection::NONE);
        assert_eq!(Protection::NONE.validate(), Ok(Protection::NONE));
        assert_eq!(Protection::ALL.validate(), Ok(Protection::ALL));
        assert!(Protection::from_bits(Protection::ALL.bits()).is_some());
        assert_eq!(Protection::from_bits(Protection::ALL.bits() | 0x8), None);
        let rw = Protection::READ | Protection::WRITE;
        assert!(rw.contains(Protection::READ));
        assert!(!rw.contains(Protection::EXEC));
        assert_eq!(rw.intersection(Protection::WRITE), Protection::WRITE);
        assert_eq!(rw.union(Protection::EXEC), Protection::ALL);
        assert!(!rw.write_execute());
        assert!((rw | Protection::EXEC).write_execute());
        assert!(Protection::NONE.is_none());
        assert!(Protection::READ.readable());
        assert!(Protection::WRITE.writable());
        assert!(Protection::EXEC.executable());
        assert_eq!(
            Protection::from(Protection::READ.bits() as u8),
            Protection::READ
        );
    }

    #[test]
    fn map_flags_validate_sharing_and_anonymous_invariants() {
        assert_eq!(MapFlags::NONE.validate(), Err(KernelError::InvalidArgument));
        let anon = MapFlags::ANONYMOUS_PRIVATE;
        assert_eq!(anon.validate(), Ok(anon));
        assert_eq!(
            MapFlags::ANONYMOUS | MapFlags::SHARED,
            MapFlags {
                anonymous: true,
                shared: true,
                private: false,
                fixed: false,
                lazy: false,
            }
        );
        assert_eq!(
            (MapFlags::ANONYMOUS | MapFlags::SHARED).validate(),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            (MapFlags::SHARED | MapFlags::PRIVATE).validate(),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            MapFlags::file_shared().with_fixed(true).validate(),
            Ok(MapFlags {
                anonymous: false,
                shared: true,
                private: false,
                fixed: true,
                lazy: false,
            })
        );
        assert_eq!(
            MapFlags::file_private().with_lazy(true).validate(),
            Ok(MapFlags {
                anonymous: false,
                shared: false,
                private: true,
                fixed: false,
                lazy: true,
            })
        );
    }

    #[test]
    fn remap_flags_validate_fixed_and_dont_unmap_constraints() {
        assert_eq!(RemapFlags::NONE.validate(), Ok(RemapFlags::NONE));
        assert_eq!(RemapFlags::MAY_MOVE.validate(), Ok(RemapFlags::MAY_MOVE));
        assert_eq!(
            RemapFlags::FIXED.validate(),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            (RemapFlags::MAY_MOVE | RemapFlags::FIXED).validate(),
            Ok(RemapFlags {
                may_move: true,
                fixed: true,
                dont_unmap: false,
            })
        );
        assert_eq!(
            RemapFlags::DONT_UNMAP.validate(),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            (RemapFlags::FIXED | RemapFlags::DONT_UNMAP).validate(),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            (RemapFlags::MAY_MOVE | RemapFlags::DONT_UNMAP).validate(),
            Ok(RemapFlags {
                may_move: true,
                fixed: false,
                dont_unmap: true,
            })
        );
        assert!((RemapFlags::MAY_MOVE | RemapFlags::DONT_UNMAP).no_unmap());
    }
}
