//! Neutral per-process resource limits and per-PID overrides.
//!
//! The service models each limit as [`ResourceLimit { current, maximum }`] and
//! identifies the controlled quantity with the ABI-neutral [`Resource`] enum.
//! ABI-specific resource numbers, userspace limit-pair encoding and syscall
//! argument decoding belong to the ABI personality layer; this module never
//! stores a numeric resource identifier.
//!
//! The process table keeps the primary thread-group limits; this bounded side
//! table records overrides made through the ABI limit syscalls so other PIDs
//! and early lookups share one source of truth.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::MAX_PROCESSES;

/// Sentinel value used for an absent limit (`u64::MAX`).
pub const UNLIMITED: u64 = u64::MAX;

/// ABI-neutral resource controlled by a process resource limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Resource {
    Cpu,
    FileSize,
    Data,
    Stack,
    Core,
    Rss,
    NProcesses,
    NoFile,
    MemLock,
    AddressSpace,
    Locks,
    SigPending,
    MsgQueue,
    Nice,
    RtPriority,
    RtTime,
}

impl Resource {
    /// Number of modelled resources.
    pub const COUNT: usize = 16;
    /// Every modelled resource in stable internal storage order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Cpu,
        Self::FileSize,
        Self::Data,
        Self::Stack,
        Self::Core,
        Self::Rss,
        Self::NProcesses,
        Self::NoFile,
        Self::MemLock,
        Self::AddressSpace,
        Self::Locks,
        Self::SigPending,
        Self::MsgQueue,
        Self::Nice,
        Self::RtPriority,
        Self::RtTime,
    ];

    /// Internal storage index for the process limit array.
    ///
    /// This ordinal is private to kernel-services; ABI personalities map
    /// their own contract numbers to enum variants instead of sharing it.
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Cpu => 0,
            Self::FileSize => 1,
            Self::Data => 2,
            Self::Stack => 3,
            Self::Core => 4,
            Self::Rss => 5,
            Self::NProcesses => 6,
            Self::NoFile => 7,
            Self::MemLock => 8,
            Self::AddressSpace => 9,
            Self::Locks => 10,
            Self::SigPending => 11,
            Self::MsgQueue => 12,
            Self::Nice => 13,
            Self::RtPriority => 14,
            Self::RtTime => 15,
        }
    }
}

/// Pair of soft (`current`) and hard (`maximum`) limits for one [`Resource`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceLimit {
    /// Effective limit enforced for new allocations and operations.
    pub current: u64,
    /// Ceiling the current limit may be raised to without privilege.
    pub maximum: u64,
}

impl ResourceLimit {
    /// An unlimited soft and hard limit.
    pub const INFINITE: Self = Self {
        current: UNLIMITED,
        maximum: UNLIMITED,
    };

    /// Construct a limit pair without validating the ordering.
    pub const fn new(current: u64, maximum: u64) -> Self {
        Self { current, maximum }
    }

    /// Whether the soft limit does not exceed the hard limit.
    pub const fn is_valid(self) -> bool {
        self.current <= self.maximum
    }

    /// Combine two limits by keeping the stricter soft and hard values.
    pub const fn stricter(self, other: Self) -> Self {
        Self {
            current: if self.current < other.current {
                self.current
            } else {
                other.current
            },
            maximum: if self.maximum < other.maximum {
                self.maximum
            } else {
                other.maximum
            },
        }
    }
}

const fn default_limit_for(resource: Resource) -> ResourceLimit {
    match resource {
        Resource::Stack => ResourceLimit::new(8 * 1024 * 1024, 8 * 1024 * 1024),
        Resource::Core => ResourceLimit::new(0, 0),
        Resource::NoFile => ResourceLimit::new(crate::fd::FD_MAX as u64, crate::fd::FD_MAX as u64),
        Resource::MemLock => ResourceLimit::new(64 * 1024, 64 * 1024),
        _ => ResourceLimit::INFINITE,
    }
}

/// Default per-process resource limits in [`Resource::ALL`] order.
pub const DEFAULT_LIMITS: [ResourceLimit; Resource::COUNT] = [
    default_limit_for(Resource::Cpu),
    default_limit_for(Resource::FileSize),
    default_limit_for(Resource::Data),
    default_limit_for(Resource::Stack),
    default_limit_for(Resource::Core),
    default_limit_for(Resource::Rss),
    default_limit_for(Resource::NProcesses),
    default_limit_for(Resource::NoFile),
    default_limit_for(Resource::MemLock),
    default_limit_for(Resource::AddressSpace),
    default_limit_for(Resource::Locks),
    default_limit_for(Resource::SigPending),
    default_limit_for(Resource::MsgQueue),
    default_limit_for(Resource::Nice),
    default_limit_for(Resource::RtPriority),
    default_limit_for(Resource::RtTime),
];

/// Default limit value of `resource`.
pub const fn default_limit(resource: Resource) -> ResourceLimit {
    DEFAULT_LIMITS[resource.index()]
}

const EMPTY_LIMITS: [ResourceLimit; Resource::COUNT] = [ResourceLimit {
    current: 0,
    maximum: 0,
}; Resource::COUNT];

#[derive(Clone, Copy)]
struct LimitEntry {
    pid: u64,
    limits: [ResourceLimit; Resource::COUNT],
}

const EMPTY_LIMIT_ENTRY: LimitEntry = LimitEntry {
    pid: 0,
    limits: EMPTY_LIMITS,
};

const LIMIT_HASH_SIZE: usize = MAX_PROCESSES * 2;
const LIMIT_HASH_EMPTY: u16 = 0;
const LIMIT_HASH_TOMBSTONE: u16 = u16::MAX;

struct LimitTable {
    entries: [LimitEntry; MAX_PROCESSES],
    index: [u16; LIMIT_HASH_SIZE],
    active: usize,
}

impl LimitTable {
    const EMPTY: Self = Self {
        entries: [EMPTY_LIMIT_ENTRY; MAX_PROCESSES],
        index: [LIMIT_HASH_EMPTY; LIMIT_HASH_SIZE],
        active: 0,
    };

    fn hash_slot(pid: u64) -> usize {
        let mut hash = pid.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        hash ^= hash >> 32;
        (hash as usize) & (LIMIT_HASH_SIZE - 1)
    }

    fn find_slot(&self, pid: u64) -> Option<usize> {
        let mut probe = Self::hash_slot(pid);
        for _ in 0..LIMIT_HASH_SIZE {
            match self.index[probe] {
                LIMIT_HASH_EMPTY => return None,
                LIMIT_HASH_TOMBSTONE => {}
                raw => {
                    let slot = usize::from(raw - 1);
                    if slot < MAX_PROCESSES && self.entries[slot].pid == pid {
                        return Some(slot);
                    }
                }
            }
            probe = (probe + 1) & (LIMIT_HASH_SIZE - 1);
        }
        None
    }

    fn hash_insert(&mut self, pid: u64, slot: usize) {
        let mut probe = Self::hash_slot(pid);
        let mut tombstone = None;
        for _ in 0..LIMIT_HASH_SIZE {
            match self.index[probe] {
                LIMIT_HASH_EMPTY => {
                    let target = tombstone.unwrap_or(probe);
                    self.index[target] = slot as u16 + 1;
                    return;
                }
                LIMIT_HASH_TOMBSTONE => tombstone = tombstone.or(Some(probe)),
                raw => {
                    let existing = usize::from(raw - 1);
                    if existing < MAX_PROCESSES && self.entries[existing].pid == pid {
                        self.index[probe] = slot as u16 + 1;
                        return;
                    }
                }
            }
            probe = (probe + 1) & (LIMIT_HASH_SIZE - 1);
        }
        if let Some(target) = tombstone {
            self.index[target] = slot as u16 + 1;
        }
    }

    fn hash_remove(&mut self, pid: u64) {
        let mut probe = Self::hash_slot(pid);
        for _ in 0..LIMIT_HASH_SIZE {
            match self.index[probe] {
                LIMIT_HASH_EMPTY => return,
                LIMIT_HASH_TOMBSTONE => {}
                raw => {
                    let slot = usize::from(raw - 1);
                    if slot < MAX_PROCESSES && self.entries[slot].pid == pid {
                        self.index[probe] = LIMIT_HASH_TOMBSTONE;
                        return;
                    }
                }
            }
            probe = (probe + 1) & (LIMIT_HASH_SIZE - 1);
        }
    }

    fn publish(&self, resource: Option<usize>) {
        if let Some(index) = resource {
            LIMITS_RESOURCE_MASK.fetch_or(1u32 << index, Ordering::Release);
        }
        LIMITS_ACTIVE.store(self.active, Ordering::Release);
    }

    fn install(&mut self, slot: usize, pid: u64, index: usize, limit: ResourceLimit) {
        if self.entries[slot].pid != 0 {
            self.hash_remove(self.entries[slot].pid);
        } else {
            self.active += 1;
        }
        self.entries[slot] = LimitEntry {
            pid,
            limits: default_limits(),
        };
        self.entries[slot].limits[index] = limit;
        self.hash_insert(pid, slot);
    }

    fn update(&mut self, slot: usize, index: usize, limit: ResourceLimit) {
        self.entries[slot].limits[index] = limit;
    }
}

static LIMITS: SpinLock<LimitTable> = SpinLock::new(LimitTable::EMPTY);
static LIMITS_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static LIMITS_RESOURCE_MASK: AtomicU32 = AtomicU32::new(0);

fn default_limits() -> [ResourceLimit; Resource::COUNT] {
    DEFAULT_LIMITS
}

/// Return the stored limit for `pid`, or the default when no override exists.
pub fn limit_of_pid(pid: u64, resource: Resource) -> KernelResult<ResourceLimit> {
    let index = resource.index();
    let default = DEFAULT_LIMITS[index];
    if LIMITS_ACTIVE.load(Ordering::Acquire) == 0
        || LIMITS_RESOURCE_MASK.load(Ordering::Acquire) & (1u32 << index) == 0
    {
        return Ok(default);
    }
    let table = LIMITS.lock();
    Ok(table
        .find_slot(pid)
        .map_or(default, |slot| table.entries[slot].limits[index]))
}

/// Store a limit override for `pid`.
pub fn store_limit_of_pid(pid: u64, resource: Resource, limit: ResourceLimit) -> KernelResult<()> {
    if !limit.is_valid() {
        return Err(KernelError::InvalidArgument);
    }
    if pid == 0 {
        return Ok(());
    }
    let index = resource.index();
    let mut table = LIMITS.lock();
    if let Some(slot) = table.find_slot(pid) {
        table.update(slot, index, limit);
        table.publish(Some(index));
        return Ok(());
    }
    if let Some(slot) = table.entries.iter().position(|entry| entry.pid == 0) {
        table.install(slot, pid, index, limit);
        table.publish(Some(index));
        return Ok(());
    }
    drop(table);
    let snapshot = crate::process::process_snapshot();
    let mut table = LIMITS.lock();
    if let Some(slot) = table.find_slot(pid) {
        table.update(slot, index, limit);
        table.publish(Some(index));
        return Ok(());
    }
    if let Some(slot) = table.entries.iter().position(|entry| entry.pid == 0) {
        table.install(slot, pid, index, limit);
        table.publish(Some(index));
        return Ok(());
    }
    if let Some(slot) = table.entries.iter().position(|entry| {
        entry.pid != 0
            && !snapshot
                .iter()
                .flatten()
                .any(|process| process.pid == entry.pid)
    }) {
        table.install(slot, pid, index, limit);
        table.publish(Some(index));
        return Ok(());
    }
    let fallback = usize::try_from(pid % MAX_PROCESSES as u64).unwrap_or(0);
    table.install(fallback, pid, index, limit);
    table.publish(Some(index));
    Ok(())
}

#[cfg(test)]
fn remove_limit_of_pid(pid: u64) {
    let mut table = LIMITS.lock();
    for slot in 0..MAX_PROCESSES {
        if table.entries[slot].pid == pid {
            table.hash_remove(pid);
            table.entries[slot] = EMPTY_LIMIT_ENTRY;
            table.active = table.active.saturating_sub(1);
        }
    }
    if table.active == 0 {
        LIMITS_RESOURCE_MASK.store(0, Ordering::Release);
    }
    LIMITS_ACTIVE.store(table.active, Ordering::Release);
}

#[cfg(test)]
fn reset_limits_for_test() {
    let mut table = LIMITS.lock();
    *table = LimitTable::EMPTY;
    LIMITS_RESOURCE_MASK.store(0, Ordering::Release);
    LIMITS_ACTIVE.store(0, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    #[ignore = "manual performance benchmark"]
    fn perf_limit_of_pid_100k_no_overrides() {
        reset_limits_for_test();
        let mut samples = [0u128; 3];
        let mut checksum = 0u64;
        for sample in &mut samples {
            let start = Instant::now();
            let mut sink = 0u64;
            for index in 0..100_000u64 {
                let pid = 1 + (index & 63);
                let limit = limit_of_pid(pid, Resource::NoFile).unwrap();
                sink = sink.wrapping_add(limit.current);
            }
            *sample = start.elapsed().as_nanos();
            checksum = checksum.wrapping_add(sink);
        }
        samples.sort_unstable();
        assert_ne!(checksum, 0);
        println!(
            "perf_limit_of_pid_100k_no_overrides median_ns={} samples={:?}",
            samples[1], samples
        );
        reset_limits_for_test();
    }

    #[test]
    fn override_update_and_removal_restore_the_fast_path() {
        reset_limits_for_test();
        let pid = 4242;
        let default = DEFAULT_LIMITS[Resource::NoFile.index()];
        assert_eq!(limit_of_pid(pid, Resource::NoFile), Ok(default));
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), 0);
        assert_eq!(
            store_limit_of_pid(pid, Resource::NoFile, ResourceLimit::new(9, 4)),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), 0);

        let lowered = ResourceLimit::new(64, 128);
        store_limit_of_pid(pid, Resource::NoFile, lowered).unwrap();
        assert_eq!(limit_of_pid(pid, Resource::NoFile), Ok(lowered));
        assert_eq!(
            limit_of_pid(pid, Resource::Stack),
            Ok(DEFAULT_LIMITS[Resource::Stack.index()])
        );
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), 1);
        assert_ne!(
            LIMITS_RESOURCE_MASK.load(Ordering::Acquire) & (1 << Resource::NoFile.index()),
            0
        );

        let updated = ResourceLimit::new(32, 64);
        store_limit_of_pid(pid, Resource::NoFile, updated).unwrap();
        assert_eq!(limit_of_pid(pid, Resource::NoFile), Ok(updated));
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), 1);

        remove_limit_of_pid(pid);
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), 0);
        assert_eq!(LIMITS_RESOURCE_MASK.load(Ordering::Acquire), 0);
        assert_eq!(limit_of_pid(pid, Resource::NoFile), Ok(default));
        reset_limits_for_test();
    }

    #[test]
    fn full_table_evicts_an_entry_and_preserves_override_lookup() {
        reset_limits_for_test();
        let base = 100_000u64;
        let limit = ResourceLimit::new(48, 96);
        for offset in 0..MAX_PROCESSES as u64 {
            store_limit_of_pid(base + offset, Resource::NoFile, limit).unwrap();
        }
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), MAX_PROCESSES);
        let overflow_pid = base + MAX_PROCESSES as u64 + 7;
        let overflow = ResourceLimit::new(77, 88);
        store_limit_of_pid(overflow_pid, Resource::NoFile, overflow).unwrap();
        assert_eq!(limit_of_pid(overflow_pid, Resource::NoFile), Ok(overflow));
        assert_eq!(LIMITS_ACTIVE.load(Ordering::Acquire), MAX_PROCESSES);
        let mut surviving = 0usize;
        for offset in 0..MAX_PROCESSES as u64 {
            if limit_of_pid(base + offset, Resource::NoFile) == Ok(limit) {
                surviving += 1;
            }
        }
        assert_eq!(surviving, MAX_PROCESSES - 1);
        reset_limits_for_test();
    }
}
