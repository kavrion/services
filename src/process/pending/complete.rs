//! Completion of blocked syscalls against the live user context.
//!
//! The scheduler calls [`complete_pending`] after activating the target
//! address space, so user-memory reads/writes happen in the right CR3. A
//! spurious wake-up restores the pending entry and leaves the process
//! `Blocked`; signals cancel the syscall with `-EINTR`.

use alloc::sync::Arc;

use kernel_core::arch::{TaskFrame, monotonic_nanos, ticks};
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;
use kernel_core::{KernelError, KernelResult};

use crate::fd::{EpollState, Eventfd, Inotify};
use crate::pty::{PtyPair, PtySide};
use crate::signals::PIPE;

use super::{Pending, PendingOutcome, set_pending, take_pending};
use crate::process::complete_slot_result;
use crate::process::signal::{pending_deliverable, restore_wait_sigmask_locked, send_signal_in};
use crate::process::table::ProcessTable;

/// Neutral peer address returned by a completed blocking accept/recvfrom.
pub enum PendingPeerAddress<'a> {
    /// Local-socket peer address, if named.
    Unix(Option<&'a kernel_net::unix::UnixAddr>),
    /// IPv4 peer address and port.
    Inet(crate::net::Ipv4Addr, u16),
}

/// ABI hook that serializes a peer address into the caller's user buffers.
pub type PendingAddressWriter =
    fn(root: Frame, addr: u64, addrlen_ptr: u64, peer: PendingPeerAddress<'_>) -> KernelResult<()>;

static PENDING_ADDRESS_WRITER: SpinLock<Option<PendingAddressWriter>> = SpinLock::new(None);

/// Install the ABI address writer used by blocked socket completion.
pub fn set_pending_address_writer(writer: PendingAddressWriter) {
    *PENDING_ADDRESS_WRITER.lock() = Some(writer);
}

/// Remove the ABI address writer.
pub fn clear_pending_address_writer() {
    *PENDING_ADDRESS_WRITER.lock() = None;
}

/// Whether an ABI pending-address writer is installed.
pub fn pending_address_writer_registered() -> bool {
    PENDING_ADDRESS_WRITER.lock().is_some()
}

fn write_pending_address(
    root: Frame,
    addr: u64,
    addrlen_ptr: u64,
    peer: PendingPeerAddress<'_>,
) -> KernelResult<()> {
    if addr == 0 {
        return Ok(());
    }
    match *PENDING_ADDRESS_WRITER.lock() {
        Some(writer) => writer(root, addr, addrlen_ptr, peer),
        None => Err(KernelError::NotSupported),
    }
}

/// Finish the pending operation of `slot` against the live user frame.
///
/// The caller must hold the process table and must already have activated the
/// target address space (`activate_target`). On [`PendingOutcome::Blocked`] the
/// same operation is restored so a later wake-up can retry it; the process
/// state is left [`TaskState::Blocked`](kernel_core::task::TaskState::Blocked).
pub fn complete_pending(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
) -> PendingOutcome {
    let Some(pending) = take_pending(slot) else {
        return PendingOutcome::Ready;
    };
    let previous = super::enter_completion();
    let outcome = match pending.clone() {
        Pending::Wait {
            status_ptr,
            pid,
            options,
        } => crate::process::wait::complete_wait(table, slot, frame, status_ptr, pid, options),
        Pending::Vfork { child, released } => complete_vfork(table, slot, frame, child, released),
        Pending::ConsoleRead { ptr, len } => complete_console_read(table, slot, frame, ptr, len),
        Pending::Futex {
            deadline_ns, woken, ..
        } => complete_futex(table, slot, frame, deadline_ns, woken),
        Pending::SignalWait {
            mask,
            info_ptr,
            deadline_ns,
        } => super::complete_signal_wait(table, slot, frame, mask, info_ptr, deadline_ns),
        Pending::PipeRead { end, ptr, len } => {
            complete_pipe_read(table, slot, frame, &end, ptr, len)
        }
        Pending::PipeWrite { end, ptr, len } => {
            complete_pipe_write(table, slot, frame, &end, ptr, len)
        }
        Pending::EventfdRead { eventfd, ptr, len } => {
            complete_eventfd_read(table, slot, frame, &eventfd, ptr, len)
        }
        Pending::WaitId {
            infop,
            idtype,
            id,
            options,
        } => {
            crate::process::waitid::complete_waitid(table, slot, frame, infop, idtype, id, options)
        }
        Pending::SignalfdRead { signalfd, ptr, len } => {
            complete_signalfd_read(table, slot, frame, &signalfd, ptr, len)
        }
        Pending::InotifyRead { inotify, ptr, len } => {
            complete_inotify_read(table, slot, frame, &inotify, ptr, len)
        }
        Pending::TimerfdRead { timerfd, ptr, len } => {
            complete_timerfd_read(table, slot, frame, &timerfd, ptr, len)
        }
        Pending::PtyRead {
            pair,
            side,
            ptr,
            len,
        } => complete_pty_read(table, slot, frame, &pair, side, ptr, len),
        Pending::PtyWrite {
            pair,
            side,
            ptr,
            len,
        } => complete_pty_write(table, slot, frame, &pair, side, ptr, len),
        Pending::NetRead {
            socket,
            ptr,
            len,
            from,
        } => complete_net_read(table, slot, frame, &socket, ptr, len, from),
        Pending::NetAccept {
            socket,
            addr,
            addrlen_ptr,
            cloexec,
            nonblock,
        } => complete_net_accept(
            table,
            slot,
            frame,
            &socket,
            (addr, addrlen_ptr),
            cloexec,
            nonblock,
        ),
        Pending::Poll {
            fds_ptr,
            nfds,
            deadline,
        } => complete_poll(table, slot, frame, fds_ptr, nfds, deadline),
        Pending::Epoll {
            state,
            events_ptr,
            maxevents,
            deadline,
        } => complete_epoll(table, slot, frame, &state, events_ptr, maxevents, deadline),
        Pending::Select { state } => complete_select(table, slot, frame, &state),
        Pending::Flock {
            key,
            owner,
            exclusive,
        } => complete_flock(table, slot, frame, key, owner, exclusive),
        Pending::RecordLock {
            key,
            owner,
            pid,
            exclusive,
            start,
            end,
        } => complete_record_lock(table, slot, frame, key, owner, pid, exclusive, start, end),
        Pending::MsgRecv {
            queue,
            msgp,
            msgsz,
            selector,
            flags,
        } => complete_msg_recv(table, slot, frame, (queue, msgp, msgsz, selector, flags)),
        Pending::SemOp { set, ops } => complete_semop(table, slot, frame, set, &ops),
    };
    let outcome = if outcome == PendingOutcome::Blocked && !set_pending(slot, pending) {
        // The slot vanished while blocked; nothing can wait for it anymore.
        PendingOutcome::Ready
    } else {
        outcome
    };
    super::leave_completion(previous);
    outcome
}

/// Retry a blocked console read in the target address space.
fn complete_console_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let outcome = crate::console_io::console_try_read(buffer.as_mut_slice());
    match outcome {
        crate::console_io::ConsoleReadOutcome::Read(read) => {
            if let Err(error) = buffer.commit() {
                complete_slot_result(table, slot, frame, Err(error));
            } else {
                complete_slot_result(table, slot, frame, Ok(read as u64));
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        crate::console_io::ConsoleReadOutcome::WouldBlock => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        crate::console_io::ConsoleReadOutcome::Signal(signal) => {
            let pgrp = crate::console::console_pgrp();
            let mut delivered = false;
            if pgrp > 0 && send_signal_in(table, -i64::from(pgrp), signal).is_ok() {
                delivered = true;
            }
            if !delivered
                && let Some(pid) = table
                    .slots
                    .get(slot)
                    .and_then(|slot| slot.as_ref())
                    .map(|process| process.tgid)
                && let Ok(pid) = i64::try_from(pid)
            {
                let _ = send_signal_in(table, pid, signal);
            }
            complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

fn complete_msg_recv(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    args: (i32, u64, u64, i64, crate::sysvipc::MessageReceiveFlags),
) -> PendingOutcome {
    let (queue, msgp, msgsz, selector, flags) = args;
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let (root, caller) = table.slots.get(slot).and_then(|slot| slot.as_ref()).map_or(
        (Frame::default(), crate::sysvipc::Caller::default()),
        |process| {
            (
                process.root,
                crate::sysvipc::Caller {
                    uid: process.cred.euid,
                    gid: process.cred.egid,
                    pid: i32::try_from(process.tgid).unwrap_or(i32::MAX),
                },
            )
        },
    );
    match crate::sysvipc::try_message_receive(queue, msgp, msgsz, selector, flags, root, caller) {
        Ok(crate::sysvipc::MessageReceiveOutcome::Received(length)) => {
            complete_slot_result(table, slot, frame, Ok(length as u64));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(crate::sysvipc::MessageReceiveOutcome::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

fn complete_semop(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    set: i32,
    ops: &[crate::sysvipc::SemaphoreOp],
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let pid = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(0, |process| i32::try_from(process.tgid).unwrap_or(i32::MAX));
    match crate::sysvipc::try_semaphore_ops(set, ops, pid) {
        Ok(crate::sysvipc::SemaphoreOpOutcome::Applied) => {
            super::wake_sem_waiters_locked(table, set);
            complete_slot_result(table, slot, frame, Ok(0));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(crate::sysvipc::SemaphoreOpOutcome::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken `flock` request.
fn complete_flock(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    key: kernel_fs::vfs::CacheId,
    owner: u64,
    exclusive: bool,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    match crate::fd::flock_try_lock(key, owner, exclusive) {
        Ok(()) => {
            complete_slot_result(table, slot, frame, Ok(0));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken `fcntl` record-lock request.
#[allow(clippy::too_many_arguments)]
fn complete_record_lock(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    key: kernel_fs::vfs::CacheId,
    owner: u64,
    pid: i32,
    exclusive: bool,
    start: u64,
    end: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    match crate::fd::record_try_lock(key, owner, pid, exclusive, start, end) {
        Ok(()) => {
            complete_slot_result(table, slot, frame, Ok(0));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken private futex wait.
///
/// A deliverable event (`KILL` included) cancels the call with `-EINTR`
/// exactly like `wait4` and pipes; otherwise the syscall returns 0. The word is
/// not re-read: a successful wake is authoritative, so userspace must loop.
fn complete_vfork(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    child: u64,
    released: bool,
) -> PendingOutcome {
    if !released {
        let _ = set_pending(
            slot,
            Pending::Vfork {
                child,
                released: false,
            },
        );
        set_slot_state(table, slot, TaskState::Blocked);
        return PendingOutcome::Blocked;
    }
    complete_slot_result(table, slot, frame, Ok(child));
    set_slot_state(table, slot, TaskState::Running);
    PendingOutcome::Ready
}

fn complete_futex(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    deadline_ns: Option<u64>,
    woken: bool,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if woken {
        complete_slot_result(table, slot, frame, Ok(0));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    if deadline_ns.is_some_and(|deadline| monotonic_nanos() >= deadline) {
        complete_slot_result(table, slot, frame, Err(KernelError::Timeout));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    set_slot_state(table, slot, TaskState::Blocked);
    PendingOutcome::Blocked
}

/// Retry a blocked pipe read in the target address space.
fn complete_pipe_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    end: &crate::fd::PipeReadEnd,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    // A deliverable event (KILL included) cancels the syscall with EINTR
    // before the scheduler hands control to the handler or terminates.
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        complete_slot_result(table, slot, frame, Ok(0));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };

    let result = end.read_without_wake(buffer.as_mut_slice());
    match result {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                complete_slot_result(table, slot, frame, Err(error));
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            if read > 0 {
                super::wake_pipe_waiters_locked(
                    table,
                    end.pipe_arc(),
                    crate::process::PipeWaiter::Write,
                );
            }
            complete_slot_result(table, slot, frame, Ok(read as u64));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if end.nonblock() {
                complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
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

/// Retry a blocked pipe write in the target address space.
fn complete_pipe_write(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    end: &crate::fd::PipeWriteEnd,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        complete_slot_result(table, slot, frame, Ok(0));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(bytes) = crate::user_mem::user_slice_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };

    match end.write_without_wake(bytes.as_slice()) {
        Ok(written) => {
            if written > 0 {
                super::wake_pipe_waiters_locked(
                    table,
                    end.pipe_arc(),
                    crate::process::PipeWaiter::Read,
                );
            }
            complete_slot_result(table, slot, frame, Ok(written as u64));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::BrokenPipe) => {
            raise_broken_pipe(table, slot);
            complete_slot_result(table, slot, frame, Err(KernelError::BrokenPipe));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if end.nonblock() {
                complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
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

/// Retry a blocked eventfd read in the target address space.
fn complete_eventfd_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    eventfd: &Arc<Eventfd>,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < 8 {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };

    let result = eventfd.read_without_wake(buffer.as_mut_slice());
    match result {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                complete_slot_result(table, slot, frame, Err(error));
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            // Draining the counter can make the descriptor writable again.
            super::wake_eventfd_waiters_locked(table, eventfd);
            complete_slot_result(table, slot, frame, Ok(read as u64));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if eventfd.nonblock() {
                complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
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

/// Retry a blocked signalfd read in the target address space.
fn complete_signalfd_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    signalfd: &crate::fd::Signalfd,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let Some(size) = crate::fd::signalfd_record_size() else {
        complete_slot_result(table, slot, frame, Err(KernelError::NotSupported));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < size {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let mask = signalfd.mask();
    match crate::process::signal::take_pending_signal_in(table, slot, mask) {
        Some(signal) => {
            let ready = crate::process::signal::pending_signal_in(table, slot, mask).is_some();
            signalfd.set_ready(ready);
            let queued = crate::fd::take_queued_siginfo(slot, signal);
            let event = crate::fd::signalfd_event(signal, queued);
            if crate::fd::encode_signalfd_event(&event, &mut buffer[..size]) {
                if let Err(error) = buffer.commit() {
                    complete_slot_result(table, slot, frame, Err(error));
                } else {
                    complete_slot_result(table, slot, frame, Ok(size as u64));
                }
            } else {
                complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        None => {
            if signalfd.nonblock() {
                complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            } else {
                set_slot_state(table, slot, TaskState::Blocked);
                PendingOutcome::Blocked
            }
        }
    }
}

/// Retry a blocked inotify read in the target address space.
fn complete_inotify_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    inotify: &Arc<Inotify>,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let Some(minimum) = crate::fd::inotify_min_record_size() else {
        complete_slot_result(table, slot, frame, Err(KernelError::NotSupported));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < minimum {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let result = inotify.read(buffer.as_mut_slice());
    match result {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                complete_slot_result(table, slot, frame, Err(error));
            } else {
                complete_slot_result(table, slot, frame, Ok(read as u64));
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if inotify.nonblock() {
                complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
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

/// Retry a blocked timerfd read in the target address space.
fn complete_timerfd_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    timerfd: &Arc<crate::fd::Timerfd>,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len < 8 {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let result = timerfd.read_without_wake(buffer.as_mut_slice());
    match result {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                complete_slot_result(table, slot, frame, Err(error));
            } else {
                complete_slot_result(table, slot, frame, Ok(read as u64));
            }
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            if timerfd.nonblock() {
                complete_slot_result(table, slot, frame, Err(KernelError::WouldBlock));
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

/// Retry a blocked PTY read in the target address space.
fn complete_pty_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    pair: &Arc<PtyPair>,
    side: PtySide,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        complete_slot_result(table, slot, frame, Ok(0));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(mut buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let result = match side {
        PtySide::Master => pair.read_master(buffer.as_mut_slice()),
        PtySide::Slave => pair.read_slave(buffer.as_mut_slice()),
    };
    match result {
        Ok(read) => {
            if let Err(error) = buffer.commit() {
                complete_slot_result(table, slot, frame, Err(error));
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            complete_slot_result(table, slot, frame, Ok(read as u64));
            set_slot_state(table, slot, TaskState::Running);
            super::wake_pty_waiters_locked(table, pair);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked PTY write in the target address space.
fn complete_pty_write(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    pair: &Arc<PtyPair>,
    side: PtySide,
    ptr: u64,
    len: u64,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    if len == 0 {
        complete_slot_result(table, slot, frame, Ok(0));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let Some(bytes) = crate::user_mem::user_slice_for(root, ptr, len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::Fault));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let result = match side {
        PtySide::Master => pair.write_master(bytes.as_slice()),
        PtySide::Slave => pair.write_slave(bytes.as_slice()),
    };
    match result {
        Ok(written) => {
            complete_slot_result(table, slot, frame, Ok(written as u64));
            set_slot_state(table, slot, TaskState::Running);
            super::wake_pty_waiters_locked(table, pair);
            PendingOutcome::Ready
        }
        Err(KernelError::WouldBlock) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Finish a woken socket read in the target address space.
///
/// The completion runs with `PROCESSES` held, so the socket helpers only
/// consume data already queued by the drain that woke the process. A
/// `WouldBlock` means the wake was spurious (activity on another socket) and
/// the task blocks again. `from` writes the UDP source address and its
/// `socklen_t` before returning the byte count.
fn complete_net_read(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    socket: &Arc<crate::net::NetSocket>,
    ptr: u64,
    len: u64,
    from: Option<(u64, u64)>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(len) = usize::try_from(len) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let mut empty = [];
    let mut user_buffer = if len == 0 {
        None
    } else {
        let Some(buffer) = crate::user_mem::user_slice_mut_for(root, ptr, len) else {
            complete_slot_result(table, slot, frame, Err(KernelError::Fault));
            set_slot_state(table, slot, TaskState::Running);
            return PendingOutcome::Ready;
        };
        Some(buffer)
    };
    let buffer: &mut [u8] = match user_buffer.as_mut() {
        Some(buffer) => buffer.as_mut_slice(),
        None => &mut empty,
    };

    let received = match from {
        Some((addr, addrlen_ptr)) => match socket.recv_from(buffer) {
            Ok(Some((src, src_port, read))) => {
                if let Err(error) = write_pending_address(
                    root,
                    addr,
                    addrlen_ptr,
                    PendingPeerAddress::Inet(src, src_port),
                ) {
                    complete_slot_result(table, slot, frame, Err(error));
                    set_slot_state(table, slot, TaskState::Running);
                    return PendingOutcome::Ready;
                }
                read
            }
            Ok(None) => {
                set_slot_state(table, slot, TaskState::Blocked);
                return PendingOutcome::Blocked;
            }
            Err(error) => {
                complete_slot_result(table, slot, frame, Err(error));
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
        },
        None => match socket.read(buffer) {
            Ok(read) => read,
            Err(KernelError::WouldBlock) => {
                set_slot_state(table, slot, TaskState::Blocked);
                return PendingOutcome::Blocked;
            }
            Err(error) => {
                complete_slot_result(table, slot, frame, Err(error));
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
        },
    };
    if let Some(buffer) = user_buffer
        && let Err(error) = buffer.commit()
    {
        complete_slot_result(table, slot, frame, Err(error));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    complete_slot_result(table, slot, frame, Ok(received as u64));
    set_slot_state(table, slot, TaskState::Running);
    PendingOutcome::Ready
}

/// Finish a woken `accept(2)` in the target address space.
///
/// The completion runs with `PROCESSES` held and skips the NIC drain. It pops
/// one established connection, validates the optional `sockaddr_in` pointers
/// again, installs the new descriptor with the validated `accept4` flags and
/// returns its number. An empty queue is a spurious wake and blocks again.
fn complete_net_accept(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    socket: &Arc<crate::net::NetSocket>,
    out: (u64, u64),
    cloexec: bool,
    nonblock: bool,
) -> PendingOutcome {
    let (addr, addrlen_ptr) = out;
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);

    match socket.accept(nonblock) {
        Ok(Some(accepted)) => {
            let stored = match &accepted {
                crate::net::AcceptedSocket::Unix(unix) => write_pending_address(
                    root,
                    addr,
                    addrlen_ptr,
                    PendingPeerAddress::Unix(unix.peer_addr().as_ref()),
                ),
                crate::net::AcceptedSocket::Tcp(_) => {
                    let Some((ip, port)) = accepted.peer_addr() else {
                        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
                        set_slot_state(table, slot, TaskState::Running);
                        return PendingOutcome::Ready;
                    };
                    write_pending_address(
                        root,
                        addr,
                        addrlen_ptr,
                        PendingPeerAddress::Inet(ip, port),
                    )
                }
            };
            if let Err(errno) = stored {
                complete_slot_result(table, slot, frame, Err(errno));
                set_slot_state(table, slot, TaskState::Running);
                return PendingOutcome::Ready;
            }
            let nofile = crate::process::table::resource_limit_for_table(
                table,
                slot,
                crate::process::Resource::NoFile,
            );
            match crate::fd::fd_tcp_accepted_with_limit(slot, accepted, cloexec, nofile) {
                Ok(fd) => {
                    complete_slot_result(table, slot, frame, Ok(fd));
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
                Err(error) => {
                    complete_slot_result(table, slot, frame, Err(error));
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
            }
        }
        Ok(None) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked `poll` in the target address space.
///
/// Readiness wins over an expired deadline: data that arrived while the task
/// was being scheduled is still reported. With no ready descriptor an expired
/// deadline returns 0, otherwise the task blocks again.
fn complete_poll(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    fds_ptr: u64,
    nfds: u64,
    deadline: Option<u64>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(nfds) = usize::try_from(nfds) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        restore_wait_sigmask_locked(table, slot);
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let fd_slot = crate::process::table::resource_slot_for(table, slot);
    match crate::poll_support::poll_scan_for(root, fd_slot, fds_ptr, nfds) {
        Ok(ready) if ready > 0 => {
            complete_slot_result(table, slot, frame, Ok(ready as u64));
            restore_wait_sigmask_locked(table, slot);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(_) if deadline_expired(deadline) => {
            complete_slot_result(table, slot, frame, Ok(0));
            restore_wait_sigmask_locked(table, slot);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
        Ok(_) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(errno) => {
            complete_slot_result(table, slot, frame, Err(errno));
            restore_wait_sigmask_locked(table, slot);
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// Retry a blocked `epoll_wait` in the target address space.
fn complete_epoll(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    state: &Arc<EpollState>,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<u64>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let Ok(maxevents) = usize::try_from(maxevents) else {
        complete_slot_result(table, slot, frame, Err(KernelError::InvalidArgument));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    };
    let fd_slot = crate::process::table::resource_slot_for(table, slot);
    let ready = crate::fd::epoll_collect(fd_slot, state, maxevents);
    if !ready.is_empty() {
        match crate::poll_support::write_ready_events_for(root, events_ptr, maxevents, &ready) {
            Ok(count) => {
                complete_slot_result(table, slot, frame, Ok(count as u64));
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            }
            Err(error) => {
                complete_slot_result(table, slot, frame, Err(error));
                set_slot_state(table, slot, TaskState::Running);
                PendingOutcome::Ready
            }
        }
    } else if deadline_expired(deadline) {
        complete_slot_result(table, slot, frame, Ok(0));
        set_slot_state(table, slot, TaskState::Running);
        PendingOutcome::Ready
    } else {
        set_slot_state(table, slot, TaskState::Blocked);
        PendingOutcome::Blocked
    }
}

/// Retry a blocked `select`/`pselect6` in the target address space.
fn complete_select(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut TaskFrame,
    state: &Arc<crate::select::SelectState>,
) -> PendingOutcome {
    if pending_deliverable(table, slot) {
        complete_slot_result(table, slot, frame, Err(KernelError::Interrupted));
        set_slot_state(table, slot, TaskState::Running);
        return PendingOutcome::Ready;
    }
    let root = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(Frame::default(), |process| process.root);
    let fd_slot = crate::process::table::resource_slot_for(table, slot);
    match state.scan(fd_slot) {
        Ok((ready, read_out, write_out, except_out))
            if ready > 0 || deadline_expired(state.deadline) =>
        {
            let result = if ready > 0 { ready } else { 0 };
            match state.write_sets_for(root, &read_out, &write_out, &except_out) {
                Ok(()) => {
                    complete_slot_result(table, slot, frame, Ok(result as u64));
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
                Err(error) => {
                    complete_slot_result(table, slot, frame, Err(error));
                    set_slot_state(table, slot, TaskState::Running);
                    PendingOutcome::Ready
                }
            }
        }
        Ok(_) => {
            set_slot_state(table, slot, TaskState::Blocked);
            PendingOutcome::Blocked
        }
        Err(error) => {
            complete_slot_result(table, slot, frame, Err(error));
            set_slot_state(table, slot, TaskState::Running);
            PendingOutcome::Ready
        }
    }
}

/// True when the tick deadline has been reached.
fn deadline_expired(deadline: Option<u64>) -> bool {
    deadline.is_some_and(|deadline| ticks() >= deadline)
}

/// Queue the broken-pipe event for the process that owns `slot`.
fn raise_broken_pipe(table: &mut ProcessTable, slot: usize) {
    let pid = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(0, |process| process.pid);
    if let Ok(pid) = i64::try_from(pid) {
        let _ = send_signal_in(table, pid, PIPE);
    }
}

fn set_slot_state(table: &mut ProcessTable, slot: usize, state: TaskState) {
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.state = state;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    static CALLS: AtomicU64 = AtomicU64::new(0);

    fn capture(
        _root: Frame,
        addr: u64,
        addrlen_ptr: u64,
        peer: PendingPeerAddress<'_>,
    ) -> KernelResult<()> {
        assert_eq!(addr, 0x1000);
        assert_eq!(addrlen_ptr, 0x2000);
        match peer {
            PendingPeerAddress::Inet(ip, port) => {
                assert_eq!(ip.octets(), [127, 0, 0, 1]);
                assert_eq!(port, 8080);
            }
            PendingPeerAddress::Unix(name) => {
                assert!(matches!(name, Some(kernel_net::unix::UnixAddr::Path(_))));
            }
        }
        CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[test]
    fn pending_address_writer_is_neutral_and_hook_driven() {
        let _guard = crate::process::PENDING_TEST_LOCK.lock();
        clear_pending_address_writer();
        assert!(!pending_address_writer_registered());
        let root = Frame::default();
        assert_eq!(
            write_pending_address(
                root,
                0,
                0,
                PendingPeerAddress::Inet(crate::net::Ipv4Addr::new(127, 0, 0, 1), 8080),
            ),
            Ok(())
        );
        assert_eq!(
            write_pending_address(
                root,
                0x1000,
                0x2000,
                PendingPeerAddress::Inet(crate::net::Ipv4Addr::new(127, 0, 0, 1), 8080),
            ),
            Err(KernelError::NotSupported)
        );

        set_pending_address_writer(capture);
        assert!(pending_address_writer_registered());
        let before = CALLS.load(Ordering::Relaxed);
        assert_eq!(
            write_pending_address(
                root,
                0x1000,
                0x2000,
                PendingPeerAddress::Inet(crate::net::Ipv4Addr::new(127, 0, 0, 1), 8080),
            ),
            Ok(())
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), before + 1);
        clear_pending_address_writer();
        assert!(!pending_address_writer_registered());
    }
}
