//! Neutral privilege-transition policy flags.
//!
//! The service only needs semantic switches that influence capability
//! recomputation and authority checks. ABI personalities map their own wire
//! layouts (for example privilege-policy bits and keep-capability requests)
//! onto these flags and back, so no wire bit numbering leaks into the neutral
//! model.

/// Bit flags describing how identity changes affect capability sets.
///
/// The numeric positions are internal to the service; callers must use the
/// associated constants instead of raw shifts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrivilegePolicy {
    bits: u32,
}

impl PrivilegePolicy {
    /// No policy flags.
    pub const NONE: Self = Self { bits: 0 };

    /// Identity zero no longer bypasses capability checks.
    pub const NO_ROOT_BYPASS: u32 = 1 << 0;
    /// Identity changes do not recompute capability sets.
    pub const FREEZE_ID_FIXUP: u32 = 1 << 1;
    /// Capabilities survive an identity change to a nonzero UID.
    pub const RETAIN_CAPS_ON_ID_CHANGE: u32 = 1 << 2;
    /// Raising capabilities into the ambient set is forbidden.
    pub const FORBID_AMBIENT_RAISE: u32 = 1 << 3;
    /// [`Self::NO_ROOT_BYPASS`] cannot be cleared.
    pub const NO_ROOT_BYPASS_LOCKED: u32 = 1 << 4;
    /// [`Self::FREEZE_ID_FIXUP`] cannot be cleared.
    pub const FREEZE_ID_FIXUP_LOCKED: u32 = 1 << 5;
    /// [`Self::RETAIN_CAPS_ON_ID_CHANGE`] cannot be cleared.
    pub const RETAIN_CAPS_ON_ID_CHANGE_LOCKED: u32 = 1 << 6;
    /// [`Self::FORBID_AMBIENT_RAISE`] cannot be cleared.
    pub const FORBID_AMBIENT_RAISE_LOCKED: u32 = 1 << 7;
    /// One-shot request to retain capabilities across the next identity change.
    pub const KEEP_CAPS: u32 = 1 << 8;

    /// All defined flag bits.
    pub const ALL: u32 = Self::NO_ROOT_BYPASS
        | Self::FREEZE_ID_FIXUP
        | Self::RETAIN_CAPS_ON_ID_CHANGE
        | Self::FORBID_AMBIENT_RAISE
        | Self::NO_ROOT_BYPASS_LOCKED
        | Self::FREEZE_ID_FIXUP_LOCKED
        | Self::RETAIN_CAPS_ON_ID_CHANGE_LOCKED
        | Self::FORBID_AMBIENT_RAISE_LOCKED
        | Self::KEEP_CAPS;

    /// Build a policy from raw flag bits, ignoring unknown bits.
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            bits: bits & Self::ALL,
        }
    }

    /// Raw flag bits.
    pub const fn bits(self) -> u32 {
        self.bits
    }

    /// Whether every bit in `flag` is set.
    pub const fn contains(self, flag: u32) -> bool {
        self.bits & flag == flag
    }

    /// Insert `flag` bits.
    pub const fn insert(&mut self, flag: u32) {
        self.bits |= flag & Self::ALL;
    }

    /// Remove `flag` bits.
    pub const fn remove(&mut self, flag: u32) {
        self.bits &= !flag;
    }

    /// Set or clear `flag`.
    pub const fn set(&mut self, flag: u32, enabled: bool) {
        if enabled {
            self.insert(flag);
        } else {
            self.remove(flag);
        }
    }

    /// Whether identity zero bypasses capability checks.
    pub const fn identity_bypasses_caps(self) -> bool {
        !self.contains(Self::NO_ROOT_BYPASS)
    }

    /// Whether an identity change must leave capability sets untouched.
    pub const fn freezes_id_fixup(self) -> bool {
        self.contains(Self::FREEZE_ID_FIXUP)
    }

    /// Whether capabilities are retained across an identity transition.
    pub const fn retains_caps_on_id_change(self) -> bool {
        self.contains(Self::KEEP_CAPS) || self.contains(Self::RETAIN_CAPS_ON_ID_CHANGE)
    }

    /// Clear the one-shot flags after a successful exec.
    pub const fn clear_exec_flags(&mut self) {
        self.remove(Self::KEEP_CAPS);
        self.remove(Self::RETAIN_CAPS_ON_ID_CHANGE);
    }
}
