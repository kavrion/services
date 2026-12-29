//! Neutral process credentials and capability sets.
//!
//! Each process slot owns one [`Credentials`] value: the classic real,
//! effective and saved IDs (plus separate filesystem IDs), the supplementary
//! groups and the five capability sets. The type is `Copy` and allocation-free
//! so `fork` can clone it without touching the heap.
//!
//! The accessors mirror the locking and error style of `process::table` and
//! `process::session`: the `*_in` helpers operate on a `ProcessTable` the
//! caller already locked, while the public wrappers take `PROCESSES` and
//! report `WouldBlock` before the table exists or `ESRCH` for an unknown PID.
//!
//! Documented model choices:
//!
//! - Supplementary groups are capped at [`MAX_GROUPS`] (32); the fixed array
//!   keeps `Credentials` `Copy` and allocation-free. A `setgroups` request
//!   above this limit fails with `EINVAL` instead of truncating.
//! - Credentials are stored per slot rather than shared by a thread group:
//!   `fork` and thread creation inherit a snapshot from the caller and later
//!   updates only touch the selected slot.
//! - Capability bits above [`LAST_CAP`] are not modelled. The bit helpers
//!   ignore them instead of shifting out of range.
//! - Post-exec recomputation without file privilege metadata keeps ambient and
//!   inheritable, collapses permitted/effective to ambient, and keeps a full
//!   bounding set for an identity that retains the authority shortcut.
//! - The capability fixup of a UID change treats any transition of `uid` or
//!   `euid` away from zero as leaving the special identity and drops ambient
//!   whenever `euid` or `fsuid` leaves zero.
//!
//! Privilege-transition switches live in [`PrivilegePolicy`], a neutral
//! semantic flag set. ABI personalities map their own wire bit layouts onto
//! these flags in their adapter.

use core::sync::atomic::Ordering;

use kavrion_abi::caps::{LAST_CAP, SETGID, SETUID};
use kernel_core::{KernelError, KernelResult};

use super::table::{INIT_OK, PROCESSES, ProcessTable, current_process, current_process_mut};

mod policy;
pub use policy::PrivilegePolicy;

/// Maximum number of supplementary groups stored per process.
///
/// The fixed list keeps [`Credentials`] a fixed-size `Copy` value. A
/// `setgroups` request above this limit must fail with `EINVAL` instead of
/// truncating.
pub const MAX_GROUPS: usize = 32;

/// The five capability sets, one bit per capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilitySets {
    /// Capabilities checked when a privileged operation runs.
    pub effective: u64,
    /// Capabilities the process may raise into the effective set.
    pub permitted: u64,
    /// Capabilities preserved across execution for file privilege metadata.
    pub inheritable: u64,
    /// Capabilities kept when a non-privileged program executes.
    pub ambient: u64,
    /// Capabilities the process may ever gain through execution.
    pub bounding: u64,
}

impl CapabilitySets {
    /// Mask with every known capability bit, `(1 << (LAST_CAP + 1)) - 1`.
    pub const ALL_KNOWN: u64 = (1u64 << (LAST_CAP + 1)) - 1;

    /// No capability in any set.
    pub const fn empty() -> Self {
        Self {
            effective: 0,
            permitted: 0,
            inheritable: 0,
            ambient: 0,
            bounding: 0,
        }
    }

    /// Newly created PID 1: every known capability, ambient and inheritable
    /// empty, matching a conventional root process.
    pub const fn root() -> Self {
        Self {
            effective: Self::ALL_KNOWN,
            permitted: Self::ALL_KNOWN,
            inheritable: 0,
            ambient: 0,
            bounding: Self::ALL_KNOWN,
        }
    }

    /// Whether the effective set has `cap`.
    pub const fn has_effective(&self, cap: u32) -> bool {
        match cap_bit(cap) {
            Some(bit) => self.effective & bit != 0,
            None => false,
        }
    }

    /// Whether the permitted set has `cap`.
    pub const fn has_permitted(&self, cap: u32) -> bool {
        match cap_bit(cap) {
            Some(bit) => self.permitted & bit != 0,
            None => false,
        }
    }

    /// Whether the inheritable set has `cap`.
    pub const fn has_inheritable(&self, cap: u32) -> bool {
        match cap_bit(cap) {
            Some(bit) => self.inheritable & bit != 0,
            None => false,
        }
    }

    /// Whether the ambient set has `cap`.
    pub const fn has_ambient(&self, cap: u32) -> bool {
        match cap_bit(cap) {
            Some(bit) => self.ambient & bit != 0,
            None => false,
        }
    }

    /// Whether the bounding set allows `cap`.
    pub const fn has_bounding(&self, cap: u32) -> bool {
        match cap_bit(cap) {
            Some(bit) => self.bounding & bit != 0,
            None => false,
        }
    }

    /// Add `cap` to the effective set; unknown numbers are ignored.
    pub const fn raise_effective(&mut self, cap: u32) {
        if let Some(bit) = cap_bit(cap) {
            self.effective |= bit;
        }
    }

    /// Remove `cap` from the effective set; unknown numbers are ignored.
    pub const fn drop_effective(&mut self, cap: u32) {
        if let Some(bit) = cap_bit(cap) {
            self.effective &= !bit;
        }
    }

    /// Add `cap` to the permitted set; unknown numbers are ignored.
    pub const fn raise_permitted(&mut self, cap: u32) {
        if let Some(bit) = cap_bit(cap) {
            self.permitted |= bit;
        }
    }

    /// Remove `cap` from the permitted set; unknown numbers are ignored.
    pub const fn drop_permitted(&mut self, cap: u32) {
        if let Some(bit) = cap_bit(cap) {
            self.permitted &= !bit;
        }
    }
}

/// Bit mask for `cap`, or `None` when it is above [`LAST_CAP`].
const fn cap_bit(cap: u32) -> Option<u64> {
    if cap > LAST_CAP {
        None
    } else {
        Some(1u64 << cap)
    }
}

/// Identity and capability state of one process slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credentials {
    /// Real user ID.
    pub uid: u32,
    /// Effective user ID, used for permission checks.
    pub euid: u32,
    /// Saved set-user-ID, restored by identity transitions.
    pub suid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Saved set-group-ID.
    pub sgid: u32,
    /// Filesystem user ID used by VFS permission checks.
    pub fsuid: u32,
    /// Filesystem group ID used by VFS permission checks.
    pub fsgid: u32,
    /// Supplementary groups; only the first [`Self::ngroups`] entries are valid.
    pub groups: [u32; MAX_GROUPS],
    /// Number of valid entries in [`Self::groups`].
    pub ngroups: u8,
    /// Effective, permitted, inheritable, ambient and bounding sets.
    pub caps: CapabilitySets,
    /// Semantic privilege-transition policy flags.
    pub policy: PrivilegePolicy,
}

impl Credentials {
    /// Credentials of a conventional root process: all IDs zero, all known
    /// capabilities in the bounding, permitted and effective sets, no
    /// supplementary groups and no policy flags.
    pub const fn root() -> Self {
        Self {
            uid: 0,
            euid: 0,
            suid: 0,
            gid: 0,
            egid: 0,
            sgid: 0,
            fsuid: 0,
            fsgid: 0,
            groups: [0; MAX_GROUPS],
            ngroups: 0,
            caps: CapabilitySets::root(),
            policy: PrivilegePolicy::NONE,
        }
    }

    /// Least-privileged credentials used when a fail-closed check cannot read
    /// the running process: nobody IDs, no effective/permitted capabilities.
    pub const fn nobody() -> Self {
        Self {
            uid: 65534,
            euid: 65534,
            suid: 65534,
            gid: 65534,
            egid: 65534,
            sgid: 65534,
            fsuid: 65534,
            fsgid: 65534,
            groups: [0; MAX_GROUPS],
            ngroups: 0,
            caps: CapabilitySets {
                effective: 0,
                permitted: 0,
                inheritable: 0,
                ambient: 0,
                bounding: CapabilitySets::ALL_KNOWN,
            },
            policy: PrivilegePolicy::NONE,
        }
    }

    /// Supplementary groups actually stored, never more than [`MAX_GROUPS`].
    pub fn groups(&self) -> &[u32] {
        let count = usize::from(self.ngroups).min(MAX_GROUPS);
        &self.groups[..count]
    }

    /// Replace the supplementary groups.
    ///
    /// Returns `EINVAL` when the list does not fit; the previous value is left
    /// untouched in that case.
    pub fn set_groups(&mut self, groups: &[u32]) -> KernelResult<()> {
        if groups.len() > MAX_GROUPS {
            return Err(KernelError::InvalidArgument);
        }
        self.groups = [0; MAX_GROUPS];
        self.groups[..groups.len()].copy_from_slice(groups);
        self.ngroups = groups.len() as u8;
        Ok(())
    }

    /// Whether `flag` is set in [`Self::policy`].
    pub const fn has_policy(&self, flag: u32) -> bool {
        self.policy.contains(flag)
    }

    /// Capability check against the effective set.
    ///
    /// An effective UID of zero grants every capability unless the
    /// [`PrivilegePolicy::NO_ROOT_BYPASS`] flag is set. Unknown capability
    /// numbers are false.
    pub const fn has_cap_effective(&self, cap: u32) -> bool {
        if cap > LAST_CAP {
            return false;
        }
        if self.euid == 0 && self.policy.identity_bypasses_caps() {
            return true;
        }
        self.caps.has_effective(cap)
    }

    /// Capability check against the permitted set with the same identity
    /// shortcut as [`Self::has_cap_effective`].
    pub const fn has_cap_permitted(&self, cap: u32) -> bool {
        if cap > LAST_CAP {
            return false;
        }
        if self.euid == 0 && self.policy.identity_bypasses_caps() {
            return true;
        }
        self.caps.has_permitted(cap)
    }

    /// Apply an identity change that sets the real, effective and saved UID.
    ///
    /// With `SETUID` (or the identity shortcut) the real, effective and saved
    /// IDs move together. Without it only the effective ID may change, and
    /// only to one of the current real/effective/saved IDs.
    pub fn apply_setuid(&mut self, uid: u32) -> KernelResult<()> {
        if uid == u32::MAX {
            return Err(KernelError::InvalidArgument);
        }
        let old = *self;
        if old.has_cap_effective(SETUID) {
            self.uid = uid;
            self.euid = uid;
            self.suid = uid;
        } else if uid == old.uid || uid == old.euid || uid == old.suid {
            self.euid = uid;
        } else {
            return Err(KernelError::NotPermitted);
        }
        self.fsuid = self.euid;
        self.fixup_caps_after_uid_change(&old);
        Ok(())
    }

    /// Apply a group-ID change with the `SETGID` rules.
    pub fn apply_setgid(&mut self, gid: u32) -> KernelResult<()> {
        if gid == u32::MAX {
            return Err(KernelError::InvalidArgument);
        }
        let old = *self;
        if old.has_cap_effective(SETGID) {
            self.gid = gid;
            self.egid = gid;
            self.sgid = gid;
        } else if gid == old.gid || gid == old.egid || gid == old.sgid {
            self.egid = gid;
        } else {
            return Err(KernelError::NotPermitted);
        }
        self.fsgid = self.egid;
        self.fixup_caps_after_uid_change(&old);
        Ok(())
    }

    /// Apply a split real/effective UID change; `None` means "leave unchanged".
    pub fn apply_setreuid(&mut self, ruid: Option<u32>, euid: Option<u32>) -> KernelResult<()> {
        let old = *self;
        let privileged = old.has_cap_effective(SETUID);
        if let Some(id) = ruid
            && !privileged
            && id != old.uid
            && id != old.euid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = euid
            && !privileged
            && id != old.uid
            && id != old.euid
            && id != old.suid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = ruid {
            self.uid = id;
        }
        if let Some(id) = euid {
            self.euid = id;
        }
        if ruid.is_some() || euid.is_some_and(|id| id != old.uid) {
            self.suid = self.euid;
        }
        self.fsuid = self.euid;
        self.fixup_caps_after_uid_change(&old);
        Ok(())
    }

    /// Apply a split real/effective GID change; `None` means "leave unchanged".
    pub fn apply_setregid(&mut self, rgid: Option<u32>, egid: Option<u32>) -> KernelResult<()> {
        let old = *self;
        let privileged = old.has_cap_effective(SETGID);
        if let Some(id) = rgid
            && !privileged
            && id != old.gid
            && id != old.egid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = egid
            && !privileged
            && id != old.gid
            && id != old.egid
            && id != old.sgid
        {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = rgid {
            self.gid = id;
        }
        if let Some(id) = egid {
            self.egid = id;
        }
        if rgid.is_some() || egid.is_some_and(|id| id != old.gid) {
            self.sgid = self.egid;
        }
        self.fsgid = self.egid;
        self.fixup_caps_after_uid_change(&old);
        Ok(())
    }

    /// Apply a full real/effective/saved UID change; `None` means "leave unchanged".
    pub fn apply_setresuid(
        &mut self,
        ruid: Option<u32>,
        euid: Option<u32>,
        suid: Option<u32>,
    ) -> KernelResult<()> {
        let old = *self;
        if ruid.is_none() && euid.is_none() && suid.is_none() {
            return Ok(());
        }
        let privileged = old.has_cap_effective(SETUID);
        let outside = |id: Option<u32>| {
            id.is_some_and(|id| id != old.uid && id != old.euid && id != old.suid)
        };
        if !privileged && (outside(ruid) || outside(euid) || outside(suid)) {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = ruid {
            self.uid = id;
        }
        if let Some(id) = euid {
            self.euid = id;
        }
        if let Some(id) = suid {
            self.suid = id;
        }
        self.fsuid = self.euid;
        self.fixup_caps_after_uid_change(&old);
        Ok(())
    }

    /// Apply a full real/effective/saved GID change; `None` means "leave unchanged".
    pub fn apply_setresgid(
        &mut self,
        rgid: Option<u32>,
        egid: Option<u32>,
        sgid: Option<u32>,
    ) -> KernelResult<()> {
        let old = *self;
        if rgid.is_none() && egid.is_none() && sgid.is_none() {
            return Ok(());
        }
        let privileged = old.has_cap_effective(SETGID);
        let outside = |id: Option<u32>| {
            id.is_some_and(|id| id != old.gid && id != old.egid && id != old.sgid)
        };
        if !privileged && (outside(rgid) || outside(egid) || outside(sgid)) {
            return Err(KernelError::NotPermitted);
        }
        if let Some(id) = rgid {
            self.gid = id;
        }
        if let Some(id) = egid {
            self.egid = id;
        }
        if let Some(id) = sgid {
            self.sgid = id;
        }
        self.fsgid = self.egid;
        self.fixup_caps_after_uid_change(&old);
        Ok(())
    }

    /// Apply a filesystem UID change and return the previous filesystem UID.
    ///
    /// Never fails: a value outside the allowed set (or the `u32::MAX`
    /// sentinel) is ignored.
    pub fn apply_setfsuid(&mut self, uid: u32) -> u32 {
        let old_fsuid = self.fsuid;
        if uid == u32::MAX {
            return old_fsuid;
        }
        let allowed = uid == self.uid
            || uid == self.euid
            || uid == self.suid
            || uid == self.fsuid
            || self.has_cap_effective(SETUID);
        if allowed && uid != self.fsuid {
            self.fsuid = uid;
            self.fixup_caps_after_fsuid_change(old_fsuid);
        }
        old_fsuid
    }

    /// Apply a filesystem GID change and return the previous filesystem GID.
    ///
    /// Never fails, with the same rules as [`Self::apply_setfsuid`].
    pub fn apply_setfsgid(&mut self, gid: u32) -> u32 {
        let old_fsgid = self.fsgid;
        if gid == u32::MAX {
            return old_fsgid;
        }
        let allowed = gid == self.gid
            || gid == self.egid
            || gid == self.sgid
            || gid == self.fsgid
            || self.has_cap_effective(SETGID);
        if allowed && gid != self.fsgid {
            self.fsgid = gid;
        }
        old_fsgid
    }

    /// Recompute capability sets after a successful execution without file
    /// privilege metadata.
    ///
    /// Ambient and inheritable survive, permitted/effective collapse to
    /// ambient, and an effective UID of zero keeps the whole bounding set
    /// (plus ambient) so the special identity remains functional. One-shot
    /// keep-caps flags are cleared on exec.
    pub fn after_exec(&mut self) {
        let ambient = self.caps.ambient;
        if (self.uid == 0 || self.euid == 0) && self.policy.identity_bypasses_caps() {
            self.caps.permitted =
                (self.caps.bounding | self.caps.inheritable | ambient) & CapabilitySets::ALL_KNOWN;
            self.caps.effective = if self.euid == 0 {
                self.caps.permitted
            } else {
                ambient
            };
        } else {
            self.caps.permitted = ambient;
            self.caps.effective = ambient;
        }
        self.policy.clear_exec_flags();
    }

    /// Recompute capability sets after a UID/GID transition.
    fn fixup_caps_after_uid_change(&mut self, old: &Credentials) {
        if self.policy.freezes_id_fixup() {
            return;
        }
        let keep = self.policy.retains_caps_on_id_change();
        let left_root = (old.uid == 0 && self.uid != 0) || (old.euid == 0 && self.euid != 0);
        if left_root && !keep {
            self.caps.permitted = 0;
            self.caps.effective = 0;
        }
        if old.euid == 0 && self.euid != 0 {
            self.caps.effective = 0;
        } else if old.euid != 0 && self.euid == 0 {
            self.caps.effective = self.caps.permitted;
        }
        if (old.euid == 0 && self.euid != 0) || (old.fsuid == 0 && self.fsuid != 0) {
            self.caps.ambient = 0;
        }
    }

    /// Drop ambient when `fsuid` leaves zero.
    ///
    /// Only ambient state is cleared on this transition, the conservative
    /// behaviour for the programs the rule protects.
    fn fixup_caps_after_fsuid_change(&mut self, old_fsuid: u32) {
        if self.policy.freezes_id_fixup() {
            return;
        }
        if old_fsuid == 0 && self.fsuid != 0 {
            self.caps.ambient = 0;
        }
    }
}

/// Credentials of the running slot, with a fail-closed fallback.
///
/// VFS permission checks use this helper because many call sites cannot
/// propagate an error. When the process table contains at least one process
/// but the current slot cannot be read, the result is [`Credentials::nobody`]
/// so a failed lookup can never grant root or effective capabilities. Only the
/// completely empty bootstrap table (early boot before any process exists, or
/// a host fixture that did not install one) keeps the historical root identity
/// needed by VFS initialization.
pub fn current_credentials_or_root() -> Credentials {
    let table = PROCESSES.lock();
    match credentials_in(&table) {
        Ok(creds) => creds,
        Err(_) => fallback_credentials(&table),
    }
}

/// Fallback identity after a failed credential lookup: never root once any
/// process exists in the table.
fn fallback_credentials(table: &ProcessTable) -> Credentials {
    if !INIT_OK.load(Ordering::Acquire) && table.slots.iter().all(Option::is_none) {
        Credentials::root()
    } else {
        Credentials::nobody()
    }
}

/// Credentials of the running slot.
///
/// Returns `WouldBlock` (`EAGAIN`) before the process table is initialized.
pub fn current_credentials() -> KernelResult<Credentials> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let table = PROCESSES.lock();
    credentials_in(&table)
}

/// Replace the credentials of the running slot.
///
/// Only the calling slot changes; see the thread-group divergence in the
/// module documentation. Returns `WouldBlock` before initialization and
/// `EINVAL` when the group count does not fit.
pub fn set_current_credentials(creds: Credentials) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::WouldBlock);
    }
    let mut table = PROCESSES.lock();
    set_credentials_in(&mut table, creds)
}

/// Credentials of the process whose PID (or TID) is `pid`.
///
/// Returns `ESRCH` when no slot has that PID. The lookup reads the slot table
/// directly so host fixtures with installed fake processes work before the
/// kernel's `INIT_OK` flag is set. PID 0 is not special here; callers resolve
/// "self" first.
pub fn credentials_of(pid: u64) -> KernelResult<Credentials> {
    let table = PROCESSES.lock();
    credentials_of_in(&table, pid)
}

/// Replace the credentials of the process whose PID (or TID) is `pid`.
///
/// Returns `ESRCH` for an unknown PID, `WouldBlock` before initialization and
/// `EINVAL` when the group count does not fit.
pub fn set_credentials_of(pid: u64, creds: Credentials) -> KernelResult<()> {
    if !INIT_OK.load(Ordering::Acquire) {
        return Err(KernelError::NoSuchProcess);
    }
    let mut table = PROCESSES.lock();
    set_credentials_of_in(&mut table, pid, creds)
}

/// Real user ID of the running slot.
pub fn current_uid() -> KernelResult<u32> {
    current_credentials().map(|creds| creds.uid)
}

/// Effective user ID of the running slot.
pub fn current_euid() -> KernelResult<u32> {
    current_credentials().map(|creds| creds.euid)
}

/// Real group ID of the running slot.
pub fn current_gid() -> KernelResult<u32> {
    current_credentials().map(|creds| creds.gid)
}

/// Effective group ID of the running slot.
pub fn current_egid() -> KernelResult<u32> {
    current_credentials().map(|creds| creds.egid)
}

/// Filesystem user ID of the running slot.
pub fn current_fsuid() -> KernelResult<u32> {
    current_credentials().map(|creds| creds.fsuid)
}

/// Filesystem group ID of the running slot.
pub fn current_fsgid() -> KernelResult<u32> {
    current_credentials().map(|creds| creds.fsgid)
}

pub fn credentials_in(table: &ProcessTable) -> KernelResult<Credentials> {
    current_process(table)
        .map(|process| process.cred)
        .ok_or(KernelError::WouldBlock)
}

pub fn set_credentials_in(table: &mut ProcessTable, creds: Credentials) -> KernelResult<()> {
    validate(&creds)?;
    let process = current_process_mut(table).ok_or(KernelError::WouldBlock)?;
    process.cred = creds;
    Ok(())
}

pub fn credentials_of_in(table: &ProcessTable, pid: u64) -> KernelResult<Credentials> {
    table
        .slots
        .iter()
        .flatten()
        .find(|process| process.pid == pid)
        .map(|process| process.cred)
        .ok_or(KernelError::NoSuchProcess)
}

pub fn set_credentials_of_in(
    table: &mut ProcessTable,
    pid: u64,
    creds: Credentials,
) -> KernelResult<()> {
    validate(&creds)?;
    let process = table
        .slots
        .iter_mut()
        .flatten()
        .find(|process| process.pid == pid)
        .ok_or(KernelError::NoSuchProcess)?;
    process.cred = creds;
    Ok(())
}

fn validate(creds: &Credentials) -> KernelResult<()> {
    if usize::from(creds.ngroups) > MAX_GROUPS {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
