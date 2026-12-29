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

static LIMITS: SpinLock<[LimitEntry; MAX_PROCESSES]> =
    SpinLock::new([EMPTY_LIMIT_ENTRY; MAX_PROCESSES]);

fn default_limits() -> [ResourceLimit; Resource::COUNT] {
    DEFAULT_LIMITS
}

/// Return the stored limit for `pid`, or the default when no override exists.
pub fn limit_of_pid(pid: u64, resource: Resource) -> KernelResult<ResourceLimit> {
    let index = resource.index();
    let default = DEFAULT_LIMITS[index];
    let entries = LIMITS.lock();
    Ok(entries
        .iter()
        .find(|entry| entry.pid == pid)
        .map_or(default, |entry| entry.limits[index]))
}

/// Store a limit override for `pid`.
pub fn store_limit_of_pid(pid: u64, resource: Resource, limit: ResourceLimit) -> KernelResult<()> {
    if !limit.is_valid() {
        return Err(KernelError::InvalidArgument);
    }
    let index = resource.index();
    let mut entries = LIMITS.lock();
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
        entry.limits[index] = limit;
        return Ok(());
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = LimitEntry {
            pid,
            limits: default_limits(),
        };
        entry.limits[index] = limit;
        return Ok(());
    }
    drop(entries);
    let snapshot = crate::process::process_snapshot();
    let mut entries = LIMITS.lock();
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
        entry.limits[index] = limit;
        return Ok(());
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = LimitEntry {
            pid,
            limits: default_limits(),
        };
        entry.limits[index] = limit;
        return Ok(());
    }
    if let Some(entry) = entries.iter_mut().find(|entry| {
        entry.pid != 0
            && !snapshot
                .iter()
                .flatten()
                .any(|process| process.pid == entry.pid)
    }) {
        *entry = LimitEntry {
            pid,
            limits: default_limits(),
        };
        entry.limits[index] = limit;
        return Ok(());
    }
    let fallback = usize::try_from(pid % MAX_PROCESSES as u64).unwrap_or(0);
    entries[fallback] = LimitEntry {
        pid,
        limits: default_limits(),
    };
    entries[fallback].limits[index] = limit;
    Ok(())
}
