//! Neutral descriptor readiness and epoll interest masks.
//!
//! Kernel services model poll readiness with semantic flags ([`Readiness`])
//! and epoll registration interest with semantic flags ([`Interest`]). The
//! shared readiness type lives in `kernel-fs::char` because `CharDevice::poll`
//! is defined there. ABI personalities own the wire `pollfd`/`epoll_event`
//! layouts and translate their bits at the syscall boundary.

pub use kernel_fs::char::Readiness;

/// Semantic epoll registration interest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interest(u32);

impl Interest {
    /// No interest flags.
    pub const NONE: Self = Self(0);
    /// Readable events.
    pub const READABLE: Self = Self(1 << 0);
    /// Writable events.
    pub const WRITABLE: Self = Self(1 << 1);
    /// Priority or out-of-band events.
    pub const PRIORITY: Self = Self(1 << 2);
    /// Error events.
    pub const ERROR: Self = Self(1 << 3);
    /// Hangup or peer-closed events.
    pub const HANGUP: Self = Self(1 << 4);
    /// Edge-triggered delivery.
    pub const EDGE_TRIGGERED: Self = Self(1 << 16);
    /// One-shot delivery until re-armed.
    pub const ONESHOT: Self = Self(1 << 17);

    /// Raw neutral bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Construct an interest mask from neutral bits.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Whether every flag in `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any flag in `other` is present.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Combine two interest masks.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Remove the flags in `other`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Whether no interest flag is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Readiness snapshot requested by this interest mask.
    pub const fn request_readiness(self) -> Readiness {
        let mut request = Readiness::NONE;
        if self.0 & Self::READABLE.0 != 0 {
            request = request.union(Readiness::READABLE);
        }
        if self.0 & Self::WRITABLE.0 != 0 {
            request = request.union(Readiness::WRITABLE);
        }
        if self.0 & Self::PRIORITY.0 != 0 {
            request = request.union(Readiness::PRIORITY);
        }
        request
    }
}

impl core::ops::BitOr for Interest {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for Interest {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.union(rhs);
    }
}

/// Neutral epoll control operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpollOp {
    /// Register a new descriptor.
    Add,
    /// Remove a registered descriptor.
    Delete,
    /// Replace the interest of a registered descriptor.
    Modify,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_readiness_uses_its_own_bits() {
        assert_eq!(Readiness::NONE.bits(), 0);
        assert_eq!(Readiness::READABLE.bits(), 1);
        assert_eq!(Readiness::WRITABLE.bits(), 2);
        assert_eq!(Readiness::ERROR.bits(), 4);
        assert_eq!(Readiness::HANGUP.bits(), 8);
        assert_eq!(Readiness::INVALID.bits(), 16);
        assert_eq!(Readiness::PRIORITY.bits(), 32);
        assert!(Readiness::default().is_empty());
        let both = Readiness::READABLE.union(Readiness::WRITABLE);
        assert!(both.contains(Readiness::READABLE));
        assert!(both.contains(Readiness::WRITABLE));
        assert!(both.intersects(Readiness::WRITABLE));
        assert!(!both.contains(Readiness::ERROR));
        assert_eq!(both.intersect(Readiness::READABLE), Readiness::READABLE);
        assert_eq!(both.without(Readiness::READABLE), Readiness::WRITABLE);
    }

    #[test]
    fn interest_masks_map_to_semantic_requests_and_flags() {
        let interest = Interest::READABLE
            .union(Interest::WRITABLE)
            .union(Interest::EDGE_TRIGGERED);
        assert!(interest.contains(Interest::READABLE));
        assert!(interest.contains(Interest::EDGE_TRIGGERED));
        assert!(!interest.contains(Interest::ONESHOT));
        assert_eq!(
            interest.request_readiness(),
            Readiness::READABLE.union(Readiness::WRITABLE)
        );
        assert_eq!(
            interest.without(Interest::READABLE),
            Interest::WRITABLE.union(Interest::EDGE_TRIGGERED)
        );
        assert!(Interest::NONE.is_empty());
        assert_eq!(
            Interest::from_bits(Interest::ONESHOT.bits()).bits(),
            Interest::ONESHOT.bits()
        );
        let _ = EpollOp::Add;
    }
}
