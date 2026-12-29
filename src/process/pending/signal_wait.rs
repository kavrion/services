//! `rt_sigtimedwait` completion and neutral signal-wait info payloads.
//!
//! The service consumes a pending signal, attaches its neutral payload and
//! delegates user-record serialization to the ABI personality through a
//! [`SignalWaitWriter`] hook; without a hook the call reports `NotSupported`.

use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_core::KernelError;
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::mem::Frame;
use kernel_core::task::TaskState;

use crate::fd::QueuedSiginfo;
use crate::process::complete_slot_result;
use crate::process::signal::{pending_deliverable, take_pending_signal_in};
use crate::process::table::ProcessTable;
use crate::signals::SIGNAL_CODE_USER;

use super::PendingOutcome;

/// Neutral payload describing one consumed pending signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalWaitInfo {
    pub signal: u64,
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub value: u64,
}

/// ABI hook that writes one `rt_sigtimedwait` info record into `info_ptr` in
/// `root`. `None` represents the no-info case.
pub type SignalWaitWriter = fn(root: Frame, info_ptr: u64, info: Option<SignalWaitInfo>) -> bool;

static SIGNAL_WAIT_WRITER: AtomicUsize = AtomicUsize::new(0);

/// Install the ABI writer used to serialize signal-wait info records.
pub fn set_signal_wait_writer(writer: SignalWaitWriter) {
    SIGNAL_WAIT_WRITER.store(writer as usize, Ordering::Release);
}

/// Whether an ABI signal-wait writer hook is currently installed.
pub fn signal_wait_writer_registered() -> bool {
    SIGNAL_WAIT_WRITER.load(Ordering::Acquire) != 0
}

/// Serialize and write a neutral signal-wait payload through the ABI hook.
///
/// A null `info_ptr` needs no encoding and succeeds without a hook.
/// Returns `false` when no hook is installed or the hook rejects the copy.
pub fn write_signal_wait_info(root: Frame, info_ptr: u64, info: Option<SignalWaitInfo>) -> bool {
    if info_ptr == 0 {
        return true;
    }
    let raw = SIGNAL_WAIT_WRITER.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: only `set_signal_wait_writer` writes this atomic and it always
    // stores a function pointer with the `SignalWaitWriter` signature.
    let writer: SignalWaitWriter = unsafe { core::mem::transmute(raw) };
    writer(root, info_ptr, info)
}

/// Build the neutral payload for a consumed pending signal.
///
/// Signals queued through `rt_sigqueueinfo` keep their code/pid/uid/value;
/// plain `kill`/`tgkill` report `SIGNAL_CODE_USER` with zero sender fields
/// because the pending bitmap does not retain the sender.
pub fn signal_wait_info(signal: u64, queued: Option<QueuedSiginfo>) -> SignalWaitInfo {
    match queued {
        Some(info) => SignalWaitInfo {
            signal,
            code: info.code,
            pid: info.pid,
            uid: info.uid,
            value: info.value,
        },
        None => SignalWaitInfo {
            signal,
            code: SIGNAL_CODE_USER,
            pid: 0,
            uid: 0,
            value: 0,
        },
    }
}

/// Finish a woken `rt_sigtimedwait` in the target address space.
///
/// Precedence matches Linux and the other pending paths: a selected pending
/// signal is consumed and returned even if another signal is pending; an
/// unblocked deliverable signal outside the set interrupts with `-EINTR`; an
/// expired timeout returns `-EAGAIN`; otherwise a spurious wake re-blocks.
pub fn complete_signal_wait(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    mask: u64,
    info_ptr: u64,
    deadline_ns: Option<u64>,
) -> PendingOutcome {
    if info_ptr != 0 && !signal_wait_writer_registered() {
        complete_slot_result(table, slot, frame, Err(KernelError::NotSupported));
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if let Some(signal) = take_pending_signal_in(table, slot, mask) {
        let queued = crate::fd::take_queued_siginfo(slot, signal);
        let result = if info_ptr == 0 {
            Ok(signal)
        } else {
            let root = table
                .slots
                .get(slot)
                .and_then(|slot| slot.as_ref())
                .map_or(Frame::default(), |process| process.root);
            let info = signal_wait_info(signal, queued);
            if write_signal_wait_info(root, info_ptr, Some(info)) {
                Ok(signal)
            } else {
                Err(KernelError::Fault)
            }
        };
        match result {
            Ok(signal) => complete_slot_result(table, slot, frame, Ok(signal)),
            Err(error) => complete_slot_result(table, slot, frame, Err(error)),
        }
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if deadline_ns.is_some_and(|deadline| monotonic_nanos() >= deadline) {
        complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
        set_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    set_state(table, slot, TaskState::Blocked);
    PendingOutcome::Blocked
}

fn set_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.state = state;
    }
}
