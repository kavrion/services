//! Bounded per-PID neutral priority levels and inheritance across fork/clone.

use kernel_core::sync::SpinLock;

use crate::sched::{DEFAULT_PRIORITY_LEVEL, PRIORITY_LEVELS};

const PRIORITY_SLOTS: usize = crate::process::MAX_PROCESSES;
const EMPTY_PRIORITY: PriorityEntry = PriorityEntry {
    pid: 0,
    priority: DEFAULT_PRIORITY_LEVEL,
};

#[derive(Clone, Copy)]
struct PriorityEntry {
    pid: u64,
    priority: u8,
}

static PRIORITIES: SpinLock<[PriorityEntry; PRIORITY_SLOTS]> =
    SpinLock::new([EMPTY_PRIORITY; PRIORITY_SLOTS]);

/// Stored neutral priority level of `pid`, or the default level when absent.
pub fn priority_for_pid(pid: u64) -> u8 {
    PRIORITIES
        .lock()
        .iter()
        .find(|entry| entry.pid == pid)
        .map_or(DEFAULT_PRIORITY_LEVEL, |entry| entry.priority)
}

/// Store a neutral priority level for `pid` in the bounded side table.
pub fn set_priority_for_pid(pid: u64, priority: u8) {
    if pid == 0 {
        return;
    }
    let priority = priority.min(PRIORITY_LEVELS - 1);
    let snapshot = crate::process::process_snapshot();
    let mut entries = PRIORITIES.lock();
    if priority == DEFAULT_PRIORITY_LEVEL {
        for entry in entries.iter_mut() {
            if entry.pid == pid {
                *entry = EMPTY_PRIORITY;
            }
        }
        return;
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
        entry.priority = priority;
        return;
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = PriorityEntry { pid, priority };
        return;
    }
    for entry in entries.iter_mut() {
        let live = snapshot
            .iter()
            .flatten()
            .any(|process| process.pid == entry.pid);
        if entry.pid != 0 && !live {
            *entry = EMPTY_PRIORITY;
        }
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = PriorityEntry { pid, priority };
        return;
    }
    let index = usize::try_from(pid % PRIORITY_SLOTS as u64).unwrap_or(0);
    entries[index] = PriorityEntry { pid, priority };
}

/// Inherit the parent's neutral priority level and I/O priority for a new PID.
pub fn inherit_priority(parent_pid: u64, child_pid: u64) {
    let priority = priority_for_pid(parent_pid);
    set_priority_for_pid(child_pid, priority);
    let ioprio = crate::process::ProcessInfo::ioprio_of(parent_pid);
    if ioprio != 0 {
        crate::process::ProcessInfo::set_ioprio_of(child_pid, ioprio);
    }
}
