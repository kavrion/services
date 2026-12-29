//! Neutral SysV IPC pending hooks.
//!
//! The Linux x86_64 ABI layouts, flag numbers and the message/semaphore state
//! live in the `abi-linux` personality (`dispatch::sysvipc`). This service
//! keeps the neutral request types stored in
//! [`crate::process::Pending`] and the hooks that blocked-syscall completion
//! invokes with the target address space active.

use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_core::mem::Frame;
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

static MESSAGE_RECEIVE_HOOK: AtomicUsize = AtomicUsize::new(0);
static SEMAPHORE_OP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the message queue receive hook.
pub fn set_message_receive_hook(hook: MessageReceiveHook) {
    MESSAGE_RECEIVE_HOOK.store(hook as usize, Ordering::Release);
}

/// Install the semaphore operation hook.
pub fn set_semaphore_op_hook(hook: SemaphoreOpHook) {
    SEMAPHORE_OP_HOOK.store(hook as usize, Ordering::Release);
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
    let raw = MESSAGE_RECEIVE_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return Err(KernelError::NotSupported);
    }
    // SAFETY: only `set_message_receive_hook` writes this atomic and it always
    // stores a function pointer with the `MessageReceiveHook` signature.
    let hook: MessageReceiveHook = unsafe { core::mem::transmute(raw) };
    hook(queue, msgp, msgsz, selector, flags, root, caller)
}

/// Try an atomic semaphore operation array through the installed hook.
pub fn try_semaphore_ops(
    set: i32,
    ops: &[SemaphoreOp],
    pid: i32,
) -> KernelResult<SemaphoreOpOutcome> {
    let raw = SEMAPHORE_OP_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return Err(KernelError::NotSupported);
    }
    // SAFETY: only `set_semaphore_op_hook` writes this atomic and it always
    // stores a function pointer with the `SemaphoreOpHook` signature.
    let hook: SemaphoreOpHook = unsafe { core::mem::transmute(raw) };
    hook(set, ops, pid)
}
