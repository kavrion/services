//! Per-PID resource limit overrides used by enforcement and prlimit.
//!
//! The process table keeps the primary per-process limits; this bounded side
//! table records overrides made through `prlimit64` so other PIDs and early
//! lookups share one source of truth.

use kavrion_abi::types::Rlimit;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::MAX_PROCESSES;
use super::table::{DEFAULT_RLIMITS, RLIMIT_COUNT};

const EMPTY_LIMITS: [Rlimit; RLIMIT_COUNT] = [Rlimit {
    rlim_cur: 0,
    rlim_max: 0,
}; RLIMIT_COUNT];

#[derive(Clone, Copy)]
struct LimitEntry {
    pid: u64,
    limits: [Rlimit; RLIMIT_COUNT],
}

const EMPTY_LIMIT_ENTRY: LimitEntry = LimitEntry {
    pid: 0,
    limits: EMPTY_LIMITS,
};

static LIMITS: SpinLock<[LimitEntry; MAX_PROCESSES]> =
    SpinLock::new([EMPTY_LIMIT_ENTRY; MAX_PROCESSES]);

fn default_limits() -> [Rlimit; RLIMIT_COUNT] {
    DEFAULT_RLIMITS
}

/// Return the stored limit for `pid`, or the default when no override exists.
pub fn limit_of_pid(pid: u64, resource: u64) -> KernelResult<Rlimit> {
    let index = usize::try_from(resource).map_err(|_| KernelError::InvalidArgument)?;
    if index >= RLIMIT_COUNT {
        return Err(KernelError::InvalidArgument);
    }
    let default = DEFAULT_RLIMITS[index];
    let entries = LIMITS.lock();
    Ok(entries
        .iter()
        .find(|entry| entry.pid == pid)
        .map_or(default, |entry| entry.limits[index]))
}

/// Store a limit override for `pid`.
pub fn store_limit_of_pid(pid: u64, resource: u64, limit: Rlimit) -> KernelResult<()> {
    let index = usize::try_from(resource).map_err(|_| KernelError::InvalidArgument)?;
    if index >= RLIMIT_COUNT {
        return Err(KernelError::InvalidArgument);
    }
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
    let snapshot = crate::process::process_snapshot();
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
