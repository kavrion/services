//! Bounded per-PID nice values and priority inheritance across fork/clone.

use kernel_core::sync::SpinLock;

const PRIORITY_SLOTS: usize = crate::process::MAX_PROCESSES;
const EMPTY_PRIORITY: PriorityEntry = PriorityEntry { pid: 0, nice: 0 };

#[derive(Clone, Copy)]
struct PriorityEntry {
    pid: u64,
    nice: i8,
}

static PRIORITIES: SpinLock<[PriorityEntry; PRIORITY_SLOTS]> =
    SpinLock::new([EMPTY_PRIORITY; PRIORITY_SLOTS]);

/// Stored nice value of `pid`, or zero when the PID has no entry.
pub fn nice_for_pid(pid: u64) -> i8 {
    PRIORITIES
        .lock()
        .iter()
        .find(|entry| entry.pid == pid)
        .map_or(0, |entry| entry.nice)
}

/// Store a nice value for `pid` in the bounded side table.
pub fn set_nice_for_pid(pid: u64, nice: i8) {
    if pid == 0 {
        return;
    }
    let snapshot = crate::process::process_snapshot();
    let mut entries = PRIORITIES.lock();
    if nice == 0 {
        for entry in entries.iter_mut() {
            if entry.pid == pid {
                *entry = EMPTY_PRIORITY;
            }
        }
        return;
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == pid) {
        entry.nice = nice;
        return;
    }
    if let Some(entry) = entries.iter_mut().find(|entry| entry.pid == 0) {
        *entry = PriorityEntry { pid, nice };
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
        *entry = PriorityEntry { pid, nice };
        return;
    }
    let index = usize::try_from(pid % PRIORITY_SLOTS as u64).unwrap_or(0);
    entries[index] = PriorityEntry { pid, nice };
}

/// Inherit the parent's stored nice value and I/O priority for a new PID.
pub fn inherit_priority(parent_pid: u64, child_pid: u64) {
    let nice = nice_for_pid(parent_pid);
    set_nice_for_pid(child_pid, nice);
    let ioprio = crate::process::ProcessInfo::ioprio_of(parent_pid);
    if ioprio != 0 {
        crate::process::ProcessInfo::set_ioprio_of(child_pid, ioprio);
    }
}
