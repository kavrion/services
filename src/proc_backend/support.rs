//! Neutral task-name and thread-group metadata helpers.

use alloc::vec::Vec;
use kernel_core::sync::SpinLock;

use crate::process;

/// Neutral upper bound for one stored task name.
pub const TASK_NAME_MAX: usize = 64;
/// Maximum tracked thread-group memberships.
const THREAD_GROUP_SLOTS: usize = 256;

/// Task command names keyed by task id.
static TASK_NAMES: SpinLock<Vec<(u64, Vec<u8>)>> = SpinLock::new(Vec::new());
/// Thread-group membership recorded when a sibling is created: `(tid, tgid)`.
static THREAD_GROUPS: SpinLock<Vec<(u64, u64)>> = SpinLock::new(Vec::new());

/// Store a task command name from kernel syscall glue.
pub fn set_task_comm(pid: u64, name: &[u8]) -> kernel_core::KernelResult<()> {
    if name.contains(&0) {
        return Err(kernel_core::KernelError::InvalidArgument);
    }
    let len = name.len().min(TASK_NAME_MAX);
    let stored = name[..len].to_vec();
    let mut table = TASK_NAMES.lock();
    if let Some(entry) = table.iter_mut().find(|(tracked, _)| *tracked == pid) {
        entry.1 = stored;
    } else {
        if table.len() >= 256 {
            table.remove(0);
        }
        table.push((pid, stored));
    }
    Ok(())
}

/// Store the calling task's command name.
pub fn set_current_comm(name: &[u8]) -> kernel_core::KernelResult<()> {
    set_task_comm(process::current_pid(), name)
}

/// Return the stored command name of `pid`, if any.
pub fn task_comm(pid: u64) -> Option<Vec<u8>> {
    TASK_NAMES
        .lock()
        .iter()
        .find(|(tracked, _)| *tracked == pid)
        .map(|(_, name)| name.clone())
}

/// Return the stored command name of the calling task.
pub fn current_comm() -> Vec<u8> {
    task_comm(process::current_pid()).unwrap_or_default()
}

pub(super) fn record_thread_group(tid: u64, tgid: u64) {
    let mut groups = THREAD_GROUPS.lock();
    if !groups.iter().any(|(tracked, _)| *tracked == tid) {
        if groups.len() >= THREAD_GROUP_SLOTS {
            groups.remove(0);
        }
        groups.push((tid, tgid));
    }
}

/// Snapshot of the recorded `(tid, tgid)` thread-group memberships.
pub fn thread_group_pairs() -> Vec<(u64, u64)> {
    THREAD_GROUPS.lock().clone()
}

/// Drop thread-group entries rejected by `keep`.
pub fn retain_thread_groups(keep: impl Fn(u64) -> bool) {
    THREAD_GROUPS.lock().retain(|(tid, _)| keep(*tid));
}
