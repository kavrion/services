//! Process exit, blocking wait/reaping, pending-wait completion and child
//! notification.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_core::arch::TaskFrame;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::{CHILD, CHILD_BIT, IGNORE_ACTION, SigAction};

use super::MAX_PROCESSES;
use super::pending::{Pending, PendingOutcome, clear_pending, pending, set_pending};
use super::result::complete_slot_result;
use super::signal::{action_for_slot, pending_deliverable};
use super::table::{PROCESSES, Process, ProcessExitStatus, ProcessTable, current_process};
use super::waitid::waitid_pid;

/// Neutral options controlling how `wait4` reports child state changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wait4Options {
    /// Return immediately when matching live children exist.
    pub no_hang: bool,
    /// Report stopped children without reaping them.
    pub report_stopped: bool,
    /// Report continued children without reaping them.
    pub report_continued: bool,
}

/// ABI hook that serializes one neutral wait status into `status_ptr` in `root`.
///
/// The hook validates the user buffer and returns `false` when the write fails.
pub type WaitStatusWriter = fn(root: Frame, status_ptr: u64, status: ProcessExitStatus) -> bool;

static WAIT_STATUS_WRITER: SpinLock<Option<WaitStatusWriter>> = SpinLock::new(None);

/// Install the ABI writer used to serialize `wait4` statuses.
pub fn set_wait_status_writer(writer: WaitStatusWriter) {
    *WAIT_STATUS_WRITER.lock() = Some(writer);
}

/// Whether an ABI wait-status writer hook is currently installed.
pub fn wait_status_writer_registered() -> bool {
    WAIT_STATUS_WRITER.lock().is_some()
}

/// Serialize and write a neutral wait status through the ABI hook.
///
/// A null `status_ptr` needs no encoding and succeeds without a hook.
/// Returns `false` when no hook is installed or the hook rejects the copy.
pub fn write_wait_status(root: Frame, status_ptr: u64, status: ProcessExitStatus) -> bool {
    if status_ptr == 0 {
        return true;
    }
    let writer = *WAIT_STATUS_WRITER.lock();
    let Some(writer) = writer else {
        return false;
    };
    writer(root, status_ptr, status)
}

/// Roots reaped by the scheduling completion path.
///
/// The completion path runs with `PROCESSES` held; the root is inactive but
/// destroying it there would put page-table work inside the scheduler. The
/// next syscall/timer hook drains this small queue outside the process lock.
static DEFERRED_REAP: SpinLock<[Option<Frame>; MAX_PROCESSES]> =
    SpinLock::new([None; MAX_PROCESSES]);

/// Set whenever [`DEFERRED_REAP`] has at least one queued root, so the
/// scheduling hooks can skip the queue copy on the common empty path.
static DEFERRED_REAP_PENDING: AtomicBool = AtomicBool::new(false);

/// Result of one `wait4` attempt against the process table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// A matching zombie was reaped; `status` is the neutral exit status.
    Reaped { pid: u64, status: ProcessExitStatus },
    /// A stop/continue event was reported; the child is not reaped.
    Reported { pid: u64, status: ProcessExitStatus },
    /// Live matching children exist and a non-blocking wait was requested.
    Running,
    /// The process is now `Blocked` with a [`Pending::Wait`] entry.
    Blocked,
}

/// Wake `process` for a pending child event when it can be delivered.
///
/// Only a `Blocked` process with a real handler and an unblocked child event
/// becomes `Runnable`; every other combination keeps its state and only leaves
/// the pending bit set. This preserves the ash `sigsuspend` wake-up contract.
pub fn wake_for_sigchld(process: &mut Process, action: SigAction) -> bool {
    if process.state == TaskState::Blocked
        && action.handler > IGNORE_ACTION
        && process.sig_blocked & CHILD_BIT == 0
    {
        process.state = TaskState::Runnable;
        true
    } else {
        false
    }
}

/// Whether the parent `ppid` asked the kernel not to leave child zombies.
///
/// Children are auto-reaped when the parent explicitly sets the child event to
/// ignore or includes `action::NO_CHILD_WAIT` in its action. The default child
/// disposition also ignores delivery, but unlike an explicit ignore it keeps
/// zombies for `wait4`.
pub fn parent_auto_reaps(table: &ProcessTable, ppid: u64) -> bool {
    if ppid == 0 {
        return false;
    }
    let Some(index) = table.slots.iter().position(|slot| {
        slot.as_ref()
            .is_some_and(|process| process.tgid == ppid && process.state != TaskState::Zombie)
    }) else {
        return false;
    };
    let action = action_for_slot(index, CHILD);
    action.handler == IGNORE_ACTION || action.flags & crate::signals::action::NO_CHILD_WAIT != 0
}

/// Mark the child event pending on the parent thread group and wake its waiters.
///
/// The signal is queued on one live thread (the leader when possible) so the
/// handler runs once; a thread group leader that is already a zombie does not
/// swallow it. Besides the signal, any thread blocked in `wait4` is woken when
/// its [`Pending::Wait`] matches the exited child (exact PID, `-1`, or process
/// group). The zombie is never reaped here; `wait4`/completion do that.
pub fn note_child_exit(table: &mut ProcessTable, ppid: u64, child_pid: u64, child_pgid: u64) {
    super::pending::wake_vfork_waiters_locked(table, child_pid);
    notify_parent(table, ppid, child_pid, child_pgid);
    super::pending::wake_poll_waiters_locked(table);
}

/// Notify the parent that a child stopped (default stop action or job control).
pub fn note_child_stop(table: &mut ProcessTable, ppid: u64, child_pid: u64, child_pgid: u64) {
    notify_parent(table, ppid, child_pid, child_pgid);
}

/// Notify the parent that a stopped child continued.
pub fn note_child_continue(table: &mut ProcessTable, ppid: u64, child_pid: u64, child_pgid: u64) {
    notify_parent(table, ppid, child_pid, child_pgid);
}

/// Queue the child event on the parent and wake matching `wait4` callers.
fn notify_parent(table: &mut ProcessTable, ppid: u64, child_pid: u64, child_pgid: u64) {
    let mut signal_slot = None;
    for (index, slot) in table.slots.iter().enumerate() {
        let Some(process) = slot.as_ref() else {
            continue;
        };
        if process.tgid != ppid || process.state == TaskState::Zombie {
            continue;
        }
        if !process.is_thread {
            signal_slot = Some(index);
            break;
        }
        if signal_slot.is_none() {
            signal_slot = Some(index);
        }
    }
    if let Some(index) = signal_slot {
        if let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) {
            process.sig_pending |= CHILD_BIT;
            let action = action_for_slot(index, CHILD);
            let woke = wake_for_sigchld(process, action);
            if !woke
                && process.state == TaskState::Blocked
                && super::pending::signal_wait_matches(index, CHILD_BIT)
            {
                // `rt_sigtimedwait`/`sigwaitinfo` callers block the child event
                // and sleep in `Pending::SignalWait`; the normal handler wake
                // path does not apply to them.
                process.state = TaskState::Runnable;
            }
        }
        // A parent waiting through a signalfd (systemd's signal dispatcher, for
        // example) only sees the readiness cache updated by this notification.
        // Pending completion runs with `PROCESSES` held, where the signalfd
        // poll cannot lock the process table again and falls back to that
        // cache; without this update the child wake-up is lost and the zombie
        // stays unreaped.
        let signalfd_slot = super::table::resource_slot_for(table, index);
        crate::fd::notify_signalfd_signal(signalfd_slot, CHILD);
        super::pending::wake_signalfd_waiters(table);
    }

    for index in 0..MAX_PROCESSES {
        let Some(process) = table.slots.get_mut(index).and_then(|slot| slot.as_mut()) else {
            continue;
        };
        if process.tgid != ppid {
            continue;
        }
        if process.state == TaskState::Blocked
            && pending_wait_matches(index, process.pgid, child_pid, child_pgid)
        {
            process.state = TaskState::Runnable;
        }
    }
}

/// True when the pending `wait4` of `slot` accepts this exited child.
fn pending_wait_matches(slot: usize, parent_pgid: u64, child_pid: u64, child_pgid: u64) -> bool {
    match pending(slot) {
        Some(Pending::Wait { pid, .. }) => {
            wait_pid_matches(pid, parent_pgid, child_pid, child_pgid)
        }
        Some(Pending::WaitId { idtype, id, .. }) => waitid_pid(idtype, id)
            .is_ok_and(|pid| wait_pid_matches(pid, parent_pgid, child_pid, child_pgid)),
        _ => false,
    }
}

/// Whether a `wait4` PID filter accepts a child.
///
/// `pid > 0` matches that PID, `-1` any child, `0` the caller's process group
/// and `pid < -1` the group `-pid`. An unknown group simply matches nothing
/// and ends as `ECHILD`.
pub fn wait_pid_matches(pid: i64, parent_pgid: u64, child_pid: u64, child_pgid: u64) -> bool {
    match pid {
        -1 => true,
        0 => child_pgid == parent_pgid,
        value if value > 0 => child_pid == value as u64,
        value => child_pgid == value.unsigned_abs(),
    }
}

/// `wait4(pid, status, options, rusage)`: reaps or blocks. `rusage` is ignored.
///
/// `status_ptr` is validated against the user window before any child is
/// reaped. A matching zombie returns its PID and the neutral exit status is
/// passed to the ABI status writer. With live children, [`Wait4Options::no_hang`]
/// returns 0 and without it the current process becomes `Blocked` with a
/// [`Pending::Wait`] entry and 0 is returned; the scheduler hook switches away
/// and finishes the syscall later. No matching children is `ECHILD`.
pub fn wait4(pid: i64, status_ptr: u64, options: Wait4Options) -> KernelResult<i64> {
    if !wait_status_writable(status_ptr) {
        return Err(KernelError::Fault);
    }
    if status_ptr != 0 && !wait_status_writer_registered() {
        return Err(KernelError::NotSupported);
    }
    let mut table = PROCESSES.lock();
    let mut reaped = None;
    let outcome = wait_in(&mut table, pid, status_ptr, options, &mut reaped);
    let root = table
        .slots
        .get(table.current)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    drop(table);
    let result = match outcome {
        Ok(WaitOutcome::Reaped { pid, status } | WaitOutcome::Reported { pid, status }) => {
            if write_wait_status(root, status_ptr, status) {
                Ok(pid as i64)
            } else {
                Err(KernelError::Fault)
            }
        }
        Ok(WaitOutcome::Running | WaitOutcome::Blocked) => Ok(0),
        Err(error) => Err(error),
    };
    release_reaped(reaped);
    result
}

/// Release the address space and VMA table of a reaped zombie.
///
/// The zombie root is never installed in CR3 while its parent is running, so
/// it can be destroyed as soon as the slot is freed. The process lock must be
/// released first; this keeps the lock order for the frame allocator honest.
pub fn release_reaped(reaped: Option<Frame>) {
    if let Some(root) = reaped {
        super::mm::destroy_address_space_cow(root);
    }
}

/// Queue a root reaped under the process lock for destruction by the next
/// scheduling hook.
pub fn defer_reaped(reaped: Option<Frame>) {
    let Some(root) = reaped else {
        return;
    };
    let mut queue = DEFERRED_REAP.lock();
    if let Some(slot) = queue.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(root);
        DEFERRED_REAP_PENDING.store(true, Ordering::Release);
    } else {
        // The queue is bounded by the process count and drained on the next
        // hook; an overflow would leak, never corrupt.
        drop(queue);
        release_reaped(Some(root));
    }
}

/// Destroy roots queued by [`defer_reaped`]. Must be called without
/// `PROCESSES`; the scheduling hooks do this at entry.
pub fn drain_deferred_reap() {
    if !DEFERRED_REAP_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    loop {
        let root = {
            let mut queue = DEFERRED_REAP.lock();
            let mut found = None;
            for slot in queue.iter_mut() {
                if let Some(root) = slot.take() {
                    found = Some(root);
                    break;
                }
            }
            found
        };
        let Some(root) = root else {
            break;
        };
        release_reaped(Some(root));
    }
}

/// One table-level `wait4` attempt.
pub fn wait_in(
    table: &mut ProcessTable,
    pid: i64,
    status_ptr: u64,
    options: Wait4Options,
    reaped: &mut Option<Frame>,
) -> KernelResult<WaitOutcome> {
    let slot = table.current;
    let parent = current_process(table).map_or(0, |process| process.tgid);
    let parent_pgid = current_process(table).map_or(parent, |process| process.pgid);

    if let Some((child, status)) = wait_child_root(&mut table.slots, parent, pid, reaped)? {
        return Ok(WaitOutcome::Reaped { pid: child, status });
    }
    if let Some((child, status)) =
        wait_child_event(&mut table.slots, parent, parent_pgid, pid, options)
    {
        return Ok(WaitOutcome::Reported { pid: child, status });
    }
    if options.no_hang {
        return Ok(WaitOutcome::Running);
    }

    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    if !set_pending(
        slot,
        Pending::Wait {
            status_ptr,
            pid,
            options,
        },
    ) {
        return Err(KernelError::WouldBlock);
    }
    process.state = TaskState::Blocked;
    Ok(WaitOutcome::Blocked)
}

/// Finish a [`Pending::Wait`] for `slot` against the live user frame.
///
/// The caller activated the slot address space. A matching zombie is reaped,
/// its neutral status is written to `status_ptr` through the ABI hook (null
/// means no copy) and `frame.rax` is set to the child PID. A deliverable
/// signal cancels the wait with `-EINTR`; an unmatched live child means the
/// wake-up was spurious and the caller must keep the process blocked and pick
/// another task. `ECHILD` completes the syscall with that error instead of
/// blocking forever.
pub fn complete_wait(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    status_ptr: u64,
    pid: i64,
    options: Wait4Options,
) -> PendingOutcome {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return PendingOutcome::Ready;
    };
    let parent = process.tgid;
    let parent_pgid = process.pgid;
    let root = process.root;
    if !status_writable_for(root, status_ptr) {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if status_ptr != 0 && !wait_status_writer_registered() {
        complete_slot_result(table, slot, frame, Err(KernelError::NotSupported));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }

    if let Some((child, status)) =
        wait_child_event(&mut table.slots, parent, parent_pgid, pid, options)
    {
        if write_wait_status(root, status_ptr, status) {
            complete_slot_result(table, slot, frame, Ok(child));
        } else {
            complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        }
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }

    let mut reaped = None;
    match wait_child_root(&mut table.slots, parent, pid, &mut reaped) {
        Ok(Some((child, status))) => {
            if write_wait_status(root, status_ptr, status) {
                complete_slot_result(table, slot, frame, Ok(child));
            } else {
                complete_slot_result(table, slot, frame, Err(KernelError::Fault));
            }
            set_slot_state(table, slot, TaskState::Running);
            defer_reaped(reaped);
            PendingOutcome::Ready
        }
        Ok(None) => {
            if cancel_wait_for_signal(table, slot, frame) {
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(_) => {
            if cancel_wait_for_signal(table, slot, frame) {
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            complete_slot_result(table, slot, frame, Err(KernelError::NoChildren));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Turn a deliverable event into `-EINTR` for the blocked syscall.
///
/// `KILL` always qualifies, and an ignored event does not interrupt the wait.
/// Handler restart flags are not supported yet: the handler returns to user
/// mode with `rax = -EINTR`.
pub fn cancel_wait_for_signal(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
) -> bool {
    if !pending_deliverable(table, slot) {
        return false;
    }
    complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
    true
}

pub fn set_slot_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.state = state;
    }
}

/// Validate the four-byte user status buffer.
///
/// A null pointer is accepted (the caller does not want the status). Only the
/// user-window range is checked here; the kernel does not probe the PTE.
fn wait_status_writable(status_ptr: u64) -> bool {
    status_ptr == 0 || crate::user_mem::validate_user_write(status_ptr, 4)
}

/// Validate the status buffer against an explicit address-space root.
///
/// Used by the completion path, which already holds `PROCESSES` and therefore
/// must not ask the generic wrappers to resolve the current root again.
fn status_writable_for(root: Frame, status_ptr: u64) -> bool {
    status_ptr == 0 || crate::user_mem::validate_user_write_for(root, status_ptr, 4)
}

/// Report a pending stop or continue event without reaping the child.
///
/// A stop event is reported once per stop (`stop_reported`); a continue event
/// once per resume (`continue_pending`). `report_stopped` gates stop events
/// and `report_continued` gates continue events.
pub fn wait_child_event(
    slots: &mut [Option<Process>],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    options: Wait4Options,
) -> Option<(u64, ProcessExitStatus)> {
    for process in slots.iter_mut().flatten() {
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if options.report_stopped && process.state == TaskState::Stopped && !process.stop_reported {
            process.stop_reported = true;
            return Some((
                process.pid,
                ProcessExitStatus::Stopped {
                    signal: process.stop_signal,
                },
            ));
        }
        if options.report_continued && process.continue_pending {
            process.continue_pending = false;
            return Some((process.pid, ProcessExitStatus::Continued));
        }
    }
    None
}

/// Reap a child of the current process.
///
/// `pid == -1` matches any child, a positive `pid` matches that child, `0`
/// matches the caller's process group and negative values below `-1` match the
/// process group `-pid`. A zombie is reaped and returned; live children return
/// `Ok(None)`; no matching children return `ECHILD`.
#[cfg(test)]
pub fn wait_child(
    slots: &mut [Option<Process>],
    parent: u64,
    pid: i64,
) -> KernelResult<Option<(u64, ProcessExitStatus)>> {
    wait_child_root(slots, parent, pid, &mut None)
}

/// Reap a child and report the freed slot and its address-space root.
///
/// The pure table helper derives the parent pgrp from its slot so the pgrp
/// filters work without a second table walk by the caller. The root is left
/// untouched; the caller decides when it is safe to destroy it.
pub fn wait_child_root(
    slots: &mut [Option<Process>],
    parent: u64,
    pid: i64,
    reaped_root: &mut Option<Frame>,
) -> KernelResult<Option<(u64, ProcessExitStatus)>> {
    let parent_pgid = slots
        .iter()
        .flatten()
        .find(|process| process.pid == parent)
        .map_or(parent, |process| process.pgid);
    wait_child_with_pgid(slots, parent, parent_pgid, pid, reaped_root)
}

pub fn wait_child_with_pgid(
    slots: &mut [Option<Process>],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    reaped_root: &mut Option<Frame>,
) -> KernelResult<Option<(u64, ProcessExitStatus)>> {
    let mut live = false;
    for index in 0..slots.len() {
        let Some(process) = slots[index].as_ref() else {
            continue;
        };
        // Threads are not children and must never be reaped by `wait4`.
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if process.state == TaskState::Zombie {
            // The leader can be a zombie while its threads still run. Reaping
            // it at that point would free the shared root under them.
            let tgid = process.tgid;
            let group_alive = slots.iter().enumerate().any(|(other, slot)| {
                other != index
                    && slot.as_ref().is_some_and(|process| {
                        process.tgid == tgid && process.state != TaskState::Zombie
                    })
            });
            if group_alive {
                live = true;
                continue;
            }
            let reaped = (process.pid, process.exit_status);
            let session_leader = process.pid == process.sid;
            // `exit_group` detaches and queues the root for destruction after
            // the scheduler switches away; a zero root means it is already
            // owned by that queue.
            if process.root.start().get() != 0 {
                *reaped_root = Some(process.root);
            }
            slots[index] = None;
            super::table::release_kernel_stack(index);
            crate::vfs::namespace_forget(index);
            super::uts::forget(index);
            crate::process::policy_reset_slot(index);
            if session_leader {
                super::tty::clear_slot(index);
            }
            // A reaped slot starts with no pending operation or high-region
            // VMAs; a zombie cannot have one, but the slot may be reused as
            // soon as the caller returns.
            clear_pending(index);
            super::vma::reset_slot(index);
            return Ok(Some(reaped));
        }
        live = true;
    }

    if live {
        Ok(None)
    } else {
        Err(KernelError::NoChildren)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod hook_tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    static WRITTEN_PTR: AtomicU64 = AtomicU64::new(0);

    fn test_wait_status_writer(_root: Frame, status_ptr: u64, _status: ProcessExitStatus) -> bool {
        WRITTEN_PTR.store(status_ptr, Ordering::Relaxed);
        status_ptr == 4
    }

    #[test]
    fn wait_status_writer_set_clear_and_fallback() {
        let previous = *WAIT_STATUS_WRITER.lock();
        *WAIT_STATUS_WRITER.lock() = None;
        let status = ProcessExitStatus::exited(7);

        assert!(!wait_status_writer_registered());
        assert!(write_wait_status(Frame::default(), 0, status));
        assert!(!write_wait_status(Frame::default(), 4, status));

        set_wait_status_writer(test_wait_status_writer);
        assert!(wait_status_writer_registered());
        assert!(write_wait_status(Frame::default(), 4, status));
        assert_eq!(WRITTEN_PTR.load(Ordering::Relaxed), 4);
        assert!(!write_wait_status(Frame::default(), 8, status));
        assert_eq!(WRITTEN_PTR.load(Ordering::Relaxed), 8);

        *WAIT_STATUS_WRITER.lock() = None;
        assert!(!wait_status_writer_registered());
        assert!(!write_wait_status(Frame::default(), 4, status));
        assert_eq!(WRITTEN_PTR.load(Ordering::Relaxed), 8);

        *WAIT_STATUS_WRITER.lock() = previous;
    }
}
