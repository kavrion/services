//! Neutral SysV IPC pending hooks.
//!
//! The Linux x86_64 ABI layouts, flag numbers and the message/semaphore state
//! live in the `abi-linux` personality (`dispatch::sysvipc`). This service
//! keeps the neutral request types stored in
//! [`crate::process::Pending`] and the hooks that blocked-syscall completion
//! invokes with the target address space active.

use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// Caller identity and credentials passed to SysV IPC operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

/// Semantic flags of a message receive request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MessageReceiveFlags {
    /// Return immediately when no matching message is queued.
    pub nonblock: bool,
    /// Truncate a message longer than the caller buffer.
    pub no_error: bool,
    /// Select a message type different from the requested positive type.
    pub except: bool,
}

/// Outcome of a non-blocking message receive attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageReceiveOutcome {
    /// A message of this payload length was copied to the caller buffer.
    Received(usize),
    /// No matching message is queued; the caller may block or report `ENOMSG`.
    WouldBlock,
}

/// One neutral semaphore operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SemaphoreOp {
    pub sem_num: u16,
    pub sem_op: i16,
    pub nowait: bool,
    pub undo: bool,
}

/// Outcome of a semaphore operation array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemaphoreOpOutcome {
    /// Every operation was applied atomically.
    Applied,
    /// At least one operation would block; nothing was modified.
    WouldBlock,
}

/// Completion hook that tries to receive one queued message in `root`.
pub type MessageReceiveHook = fn(
    queue: i32,
    msgp: u64,
    msgsz: u64,
    selector: i64,
    flags: MessageReceiveFlags,
    root: Frame,
    caller: Caller,
) -> KernelResult<MessageReceiveOutcome>;

/// Completion hook that tries an atomic semaphore operation array.
pub type SemaphoreOpHook =
    fn(set: i32, ops: &[SemaphoreOp], pid: i32) -> KernelResult<SemaphoreOpOutcome>;

static MESSAGE_RECEIVE_HOOK: SpinLock<Option<MessageReceiveHook>> = SpinLock::new(None);
static SEMAPHORE_OP_HOOK: SpinLock<Option<SemaphoreOpHook>> = SpinLock::new(None);

/// Install the message queue receive hook.
pub fn set_message_receive_hook(hook: MessageReceiveHook) {
    *MESSAGE_RECEIVE_HOOK.lock() = Some(hook);
}

/// Install the semaphore operation hook.
pub fn set_semaphore_op_hook(hook: SemaphoreOpHook) {
    *SEMAPHORE_OP_HOOK.lock() = Some(hook);
}

/// Try to receive one message through the installed message hook.
#[allow(clippy::too_many_arguments)]
pub fn try_message_receive(
    queue: i32,
    msgp: u64,
    msgsz: u64,
    selector: i64,
    flags: MessageReceiveFlags,
    root: Frame,
    caller: Caller,
) -> KernelResult<MessageReceiveOutcome> {
    let hook = *MESSAGE_RECEIVE_HOOK.lock();
    let Some(hook) = hook else {
        return Err(KernelError::NotSupported);
    };
    hook(queue, msgp, msgsz, selector, flags, root, caller)
}

/// Try an atomic semaphore operation array through the installed hook.
pub fn try_semaphore_ops(
    set: i32,
    ops: &[SemaphoreOp],
    pid: i32,
) -> KernelResult<SemaphoreOpOutcome> {
    let hook = *SEMAPHORE_OP_HOOK.lock();
    let Some(hook) = hook else {
        return Err(KernelError::NotSupported);
    };
    hook(set, ops, pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicI32, Ordering};

    static MESSAGE_QUEUE: AtomicI32 = AtomicI32::new(0);
    static SEMAPHORE_SET: AtomicI32 = AtomicI32::new(0);

    fn test_message_receive(
        queue: i32,
        _msgp: u64,
        _msgsz: u64,
        _selector: i64,
        _flags: MessageReceiveFlags,
        _root: Frame,
        _caller: Caller,
    ) -> KernelResult<MessageReceiveOutcome> {
        MESSAGE_QUEUE.store(queue, Ordering::Relaxed);
        Ok(MessageReceiveOutcome::Received(7))
    }

    fn test_semaphore_op(
        set: i32,
        _ops: &[SemaphoreOp],
        _pid: i32,
    ) -> KernelResult<SemaphoreOpOutcome> {
        SEMAPHORE_SET.store(set, Ordering::Relaxed);
        Ok(SemaphoreOpOutcome::Applied)
    }

    #[test]
    fn sysvipc_hooks_set_clear_and_fallback() {
        let previous_message = *MESSAGE_RECEIVE_HOOK.lock();
        let previous_semaphore = *SEMAPHORE_OP_HOOK.lock();
        *MESSAGE_RECEIVE_HOOK.lock() = None;
        *SEMAPHORE_OP_HOOK.lock() = None;

        assert_eq!(
            try_message_receive(
                3,
                0,
                0,
                0,
                MessageReceiveFlags::default(),
                Frame::default(),
                Caller::default()
            ),
            Err(KernelError::NotSupported)
        );
        assert_eq!(try_semaphore_ops(4, &[], 0), Err(KernelError::NotSupported));

        set_message_receive_hook(test_message_receive);
        set_semaphore_op_hook(test_semaphore_op);
        assert_eq!(
            try_message_receive(
                5,
                0,
                0,
                0,
                MessageReceiveFlags::default(),
                Frame::default(),
                Caller::default()
            ),
            Ok(MessageReceiveOutcome::Received(7))
        );
        assert_eq!(MESSAGE_QUEUE.load(Ordering::Relaxed), 5);
        assert_eq!(
            try_semaphore_ops(6, &[], 0),
            Ok(SemaphoreOpOutcome::Applied)
        );
        assert_eq!(SEMAPHORE_SET.load(Ordering::Relaxed), 6);

        *MESSAGE_RECEIVE_HOOK.lock() = None;
        *SEMAPHORE_OP_HOOK.lock() = None;
        assert_eq!(
            try_message_receive(
                7,
                0,
                0,
                0,
                MessageReceiveFlags::default(),
                Frame::default(),
                Caller::default()
            ),
            Err(KernelError::NotSupported)
        );
        assert_eq!(try_semaphore_ops(8, &[], 0), Err(KernelError::NotSupported));
        assert_eq!(MESSAGE_QUEUE.load(Ordering::Relaxed), 5);
        assert_eq!(SEMAPHORE_SET.load(Ordering::Relaxed), 6);

        *MESSAGE_RECEIVE_HOOK.lock() = previous_message;
        *SEMAPHORE_OP_HOOK.lock() = previous_semaphore;
    }
}
