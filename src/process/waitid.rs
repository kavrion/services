//! `waitid`: siginfo-style child reporting without changing `wait4`.
//!
//! The service works with neutral selectors, option flags and child events.
//! The active ABI personality installs a [`WaitIdWriter`] hook that serializes
//! the event into its userspace record layout; without a hook the call reports
//! `NotSupported`.

use kernel_core::arch::TaskFrame;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::signals::CONTINUE;

use super::pending::{Pending, PendingOutcome, clear_pending, set_pending};
use super::result::complete_slot_result;
use super::table::{PROCESSES, Process, ProcessExitStatus, ProcessTable};
use super::wait::{
    cancel_wait_for_signal, defer_reaped, release_reaped, set_slot_state, wait_pid_matches,
};

/// Neutral `waitid` selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitSelector {
    /// Any child of the caller.
    All,
    /// The child with the numeric PID in `id`.
    Pid,
    /// Children in process group `id` (the caller's group when `id == 0`).
    Pgid,
    /// The child referenced by the pidfd in `id`.
    Pidfd,
}

/// Neutral `waitid` reporting options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitOptions {
    /// Return immediately when live children exist instead of blocking.
    pub no_wait: bool,
    /// Report without consuming the child state change.
    pub nowait: bool,
    /// Report exited or killed children.
    pub report_exited: bool,
    /// Report stopped children.
    pub report_stopped: bool,
    /// Report continued children.
    pub report_continued: bool,
}

/// Neutral kind of child state-change event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitEventKind {
    /// Child exited normally.
    Exited,
    /// Child was killed by a signal.
    Killed,
    /// Child was killed by a signal and dumped core.
    Dumped,
    /// Child stopped.
    Stopped,
    /// Child continued after a stop.
    Continued,
}

/// One neutral child state-change event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitEvent {
    pub pid: u64,
    pub kind: WaitEventKind,
    pub status: i32,
}

/// ABI hook that writes one `waitid` result into `infop` in `root`.
///
/// `event == None` is the no-wait empty result. The hook validates and writes
/// the user buffer and returns `false` when the write fails.
pub type WaitIdWriter = fn(root: Frame, infop: u64, event: Option<WaitEvent>) -> bool;

static WAITID_WRITER: SpinLock<Option<WaitIdWriter>> = SpinLock::new(None);

/// Install the ABI writer used to serialize `waitid` results.
///
/// Boot composition installs the writer once; replacing it updates subsequent
/// calls.
pub fn set_waitid_writer(writer: WaitIdWriter) {
    *WAITID_WRITER.lock() = Some(writer);
}

/// Whether an ABI writer hook is currently installed.
pub fn waitid_writer_registered() -> bool {
    WAITID_WRITER.lock().is_some()
}

/// Serialize and write a neutral `waitid` result through the ABI hook.
///
/// Returns `false` when no hook is installed or the hook rejects the copy.
pub fn write_waitid_event(root: Frame, infop: u64, event: Option<WaitEvent>) -> bool {
    let writer = *WAITID_WRITER.lock();
    let Some(writer) = writer else {
        return false;
    };
    writer(root, infop, event)
}

/// Result of one `waitid` attempt against the process table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitIdOutcome {
    /// A matching child changed state; the event describes it.
    Event(WaitEvent),
    /// Live matching children exist and no-wait was requested.
    Running,
    /// The process is now `Blocked` with a [`Pending::WaitId`] entry.
    Blocked,
}

/// Normalize a neutral selector into the `wait4` PID filter.
///
/// Pidfd selectors are resolved by [`resolve_waitid_selector`] before this
/// point, so an unresolved one is rejected as an invalid argument.
pub fn waitid_pid(selector: WaitSelector, id: i64) -> KernelResult<i64> {
    match selector {
        WaitSelector::All => Ok(-1),
        WaitSelector::Pid => {
            if id > 0 {
                Ok(id)
            } else {
                Err(KernelError::InvalidArgument)
            }
        }
        WaitSelector::Pgid => {
            if id < 0 {
                return Err(KernelError::InvalidArgument);
            }
            Ok(if id == 0 { 0 } else { -id })
        }
        WaitSelector::Pidfd => Err(KernelError::InvalidArgument),
    }
}

/// Resolve a pidfd selector to the numeric PID used by the shared scan.
///
/// The descriptor lookup happens before `PROCESSES` is taken, so the
/// `FD_TABLES -> PROCESSES` order of the generic descriptor paths is never
/// inverted. The normalized selector is what a blocked `waitid` stores in
/// [`Pending::WaitId`], so completion never resolves the descriptor again.
fn resolve_waitid_selector(selector: WaitSelector, id: i64) -> KernelResult<(WaitSelector, i64)> {
    if selector != WaitSelector::Pidfd {
        return Ok((selector, id));
    }
    let fd = u64::try_from(id).map_err(|_| KernelError::BadHandle)?;
    let pid = crate::fd::fd_pidfd_pid(fd)?;
    let pid = i64::try_from(pid).map_err(|_| KernelError::NoSuchProcess)?;
    Ok((WaitSelector::Pid, pid))
}

/// Non-blocking pidfd readiness probe.
///
/// `Some(true)` means the PID is a zombie or no longer exists, `Some(false)`
/// means it is alive and `None` means the process table is already held by the
/// current CPU (pending completion); the caller then keeps the previous
/// readiness instead of spinning on `PROCESSES`.
pub fn pidfd_exited(pid: u64) -> Option<bool> {
    let table = PROCESSES.try_lock()?;
    Some(
        match table
            .slots
            .iter()
            .flatten()
            .find(|process| process.pid == pid)
        {
            Some(process) => process.state == TaskState::Zombie,
            None => true,
        },
    )
}

/// Derive a neutral child event from a stored process exit status.
fn wait_event_for(pid: u64, status: ProcessExitStatus) -> WaitEvent {
    let (kind, value) = match status {
        ProcessExitStatus::Exited { code } => (WaitEventKind::Exited, code),
        ProcessExitStatus::Signaled { signal, core } => {
            let kind = if core {
                WaitEventKind::Dumped
            } else {
                WaitEventKind::Killed
            };
            (kind, signal as i32)
        }
        ProcessExitStatus::Stopped { signal } => (WaitEventKind::Stopped, signal as i32),
        ProcessExitStatus::Continued => (WaitEventKind::Continued, CONTINUE as i32),
    };
    WaitEvent {
        pid,
        kind,
        status: value,
    }
}

/// Reap (or only report) a matching zombie, returning `(event, has_child)`.
fn waitid_exited(
    slots: &mut [Option<Process>],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    options: WaitOptions,
    reaped_root: &mut Option<Frame>,
) -> (Option<WaitEvent>, bool) {
    let mut live = false;
    for index in 0..slots.len() {
        let Some(process) = slots[index].as_ref() else {
            continue;
        };
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        live = true;
        if process.state != TaskState::Zombie {
            continue;
        }
        let tgid = process.tgid;
        let group_alive = slots.iter().enumerate().any(|(other, slot)| {
            other != index
                && slot.as_ref().is_some_and(|process| {
                    process.tgid == tgid && process.state != TaskState::Zombie
                })
        });
        if group_alive || !options.report_exited {
            continue;
        }
        let event = wait_event_for(process.pid, process.exit_status);
        if !options.nowait {
            let session_leader = process.pid == process.sid;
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
            clear_pending(index);
            super::vma::reset_slot(index);
        }
        return (Some(event), true);
    }
    (None, live)
}

/// Report a pending stop or continue event without reaping.
fn waitid_child_event(
    slots: &mut [Option<Process>],
    parent: u64,
    parent_pgid: u64,
    pid: i64,
    options: WaitOptions,
) -> Option<WaitEvent> {
    let nowait = options.nowait;
    for process in slots.iter_mut().flatten() {
        if process.is_thread
            || process.ppid != parent
            || !wait_pid_matches(pid, parent_pgid, process.pid, process.pgid)
        {
            continue;
        }
        if options.report_stopped && process.state == TaskState::Stopped && !process.stop_reported {
            if !nowait {
                process.stop_reported = true;
            }
            return Some(WaitEvent {
                pid: process.pid,
                kind: WaitEventKind::Stopped,
                status: process.stop_signal as i32,
            });
        }
        if options.report_continued && process.continue_pending {
            if !nowait {
                process.continue_pending = false;
            }
            return Some(WaitEvent {
                pid: process.pid,
                kind: WaitEventKind::Continued,
                status: CONTINUE as i32,
            });
        }
    }
    None
}

/// One `waitid` attempt for `slot`.
fn waitid_scan_in(
    table: &mut ProcessTable,
    slot: usize,
    infop: u64,
    selector: WaitSelector,
    id: i64,
    options: WaitOptions,
    reaped: &mut Option<Frame>,
) -> KernelResult<WaitIdOutcome> {
    let pid = waitid_pid(selector, id)?;
    let (parent, parent_pgid) = match table.slots.get(slot).and_then(|slot| slot.as_ref()) {
        Some(process) => (process.tgid, process.pgid),
        None => (0, 0),
    };
    let (event, has_child) =
        waitid_exited(&mut table.slots, parent, parent_pgid, pid, options, reaped);
    if let Some(event) = event {
        return Ok(WaitIdOutcome::Event(event));
    }
    if let Some(event) = waitid_child_event(&mut table.slots, parent, parent_pgid, pid, options) {
        return Ok(WaitIdOutcome::Event(event));
    }
    if !has_child {
        return Err(KernelError::NoChildren);
    }
    if options.no_wait {
        return Ok(WaitIdOutcome::Running);
    }
    if !set_pending(
        slot,
        Pending::WaitId {
            infop,
            idtype: selector,
            id,
            options,
        },
    ) {
        return Err(KernelError::WouldBlock);
    }
    let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) else {
        return Err(KernelError::WouldBlock);
    };
    process.state = TaskState::Blocked;
    Ok(WaitIdOutcome::Blocked)
}

/// `waitid`: reports a neutral child event through the installed ABI hook.
///
/// A selector may name all children, one PID, a process group or a pidfd. A
/// pidfd selector is resolved to its target PID before the process table is
/// locked and then reuses the PID child scan. The user record is written only
/// after a matching child was found (or no-wait returned no event). A blocking
/// call stores [`Pending::WaitId`] and returns 0; the scheduler completion
/// writes the record with the parent address space active.
pub fn waitid(
    selector: WaitSelector,
    id: i64,
    infop: u64,
    options: WaitOptions,
) -> KernelResult<i64> {
    if infop == 0 {
        return Err(KernelError::Fault);
    }
    let (selector, id) = resolve_waitid_selector(selector, id)?;
    if !waitid_writer_registered() {
        return Err(KernelError::NotSupported);
    }
    let mut table = PROCESSES.lock();
    let slot = table.current;
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let mut reaped = None;
    let outcome = waitid_scan_in(&mut table, slot, infop, selector, id, options, &mut reaped);
    drop(table);
    release_reaped(reaped);
    match outcome? {
        WaitIdOutcome::Event(event) => {
            if write_waitid_event(root, infop, Some(event)) {
                Ok(0)
            } else {
                Err(KernelError::Fault)
            }
        }
        WaitIdOutcome::Running => {
            if write_waitid_event(root, infop, None) {
                Ok(0)
            } else {
                Err(KernelError::Fault)
            }
        }
        WaitIdOutcome::Blocked => Ok(0),
    }
}

/// Finish a [`Pending::WaitId`] against the live user frame.
pub fn complete_waitid(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    infop: u64,
    selector: WaitSelector,
    id: i64,
    options: WaitOptions,
) -> PendingOutcome {
    let Some(process) = table.slots.get(slot).and_then(|slot| slot.as_ref()) else {
        return PendingOutcome::Ready;
    };
    let root = process.root;
    if infop == 0 {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if !waitid_writer_registered() {
        complete_slot_result(table, slot, frame, Err(KernelError::NotSupported));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let mut reaped = None;
    let outcome = waitid_scan_in(table, slot, infop, selector, id, options, &mut reaped);
    defer_reaped(reaped);
    match outcome {
        Ok(WaitIdOutcome::Event(event)) => {
            if write_waitid_event(root, infop, Some(event)) {
                complete_slot_result(table, slot, frame, Ok(0));
            } else {
                complete_slot_result(table, slot, frame, Err(KernelError::Fault));
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(WaitIdOutcome::Running) => {
            if write_waitid_event(root, infop, None) {
                complete_slot_result(table, slot, frame, Ok(0));
            } else {
                complete_slot_result(table, slot, frame, Err(KernelError::Fault));
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(WaitIdOutcome::Blocked) => {
            if cancel_wait_for_signal(table, slot, frame) {
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Run one `waitid` scan against the live test process table.
#[cfg(any(test, feature = "test-support"))]
pub fn waitid_test(
    selector: WaitSelector,
    id: i64,
    infop: u64,
    options: WaitOptions,
) -> KernelResult<WaitIdOutcome> {
    let (selector, id) = resolve_waitid_selector(selector, id)?;
    let mut table = PROCESSES.lock();
    let slot = table.current;
    let mut reaped = None;
    let outcome = waitid_scan_in(&mut table, slot, infop, selector, id, options, &mut reaped);
    drop(table);
    // Host tests use synthetic frame numbers; destroying them would touch
    // unmapped page tables. Production `waitid` releases the root itself.
    let _ = reaped;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    static WRITTEN_PTR: AtomicU64 = AtomicU64::new(0);

    fn test_waitid_writer(_root: Frame, infop: u64, _event: Option<WaitEvent>) -> bool {
        WRITTEN_PTR.store(infop, Ordering::Relaxed);
        infop == 4
    }

    #[test]
    fn waitid_writer_set_clear_and_fallback() {
        let previous = *WAITID_WRITER.lock();
        *WAITID_WRITER.lock() = None;

        assert!(!waitid_writer_registered());
        assert!(!write_waitid_event(Frame::default(), 4, None));

        set_waitid_writer(test_waitid_writer);
        assert!(waitid_writer_registered());
        assert!(write_waitid_event(Frame::default(), 4, None));
        assert_eq!(WRITTEN_PTR.load(Ordering::Relaxed), 4);
        assert!(!write_waitid_event(
            Frame::default(),
            8,
            Some(WaitEvent {
                pid: 9,
                kind: WaitEventKind::Exited,
                status: 0,
            })
        ));
        assert_eq!(WRITTEN_PTR.load(Ordering::Relaxed), 8);

        *WAITID_WRITER.lock() = None;
        assert!(!waitid_writer_registered());
        assert!(!write_waitid_event(Frame::default(), 4, None));
        assert_eq!(WRITTEN_PTR.load(Ordering::Relaxed), 8);

        *WAITID_WRITER.lock() = previous;
    }
}
