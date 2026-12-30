//! Neutral signal event codes for the unified interrupt-frame scheduler
//! (KNA-1 internal event contract).
//!
//! Codes `1..=64` identify neutral signal events queued in a 64-bit pending
//! mask (event `n` is bit `n - 1`) and delivered when a process is about to
//! return to ring 3. The KNA-1 contract fixes these codes to the POSIX/Linux
//! signal numbering (`HANGUP=1`, `INTERRUPT=2`, ..., `CHILD=17`, ...,
//! `SYSCALL_TRAP=31`, and the realtime range `34..=64`), so the native
//! personality uses them directly. The optional ABI personalities still
//! translate their own userspace signal numbers and action flags into these
//! neutral codes and back through explicit tables at their syscall boundary;
//! code `0` is reserved as the no-signal/sentinel value and is not a valid
//! pending event.
//!
//! The service models `DEFAULT_ACTION`, `IGNORE_ACTION` and a user handler
//! with restorer; the per-process action table lives in [`crate::process`].
//!
//! Signal delivery to a user stack is ABI-specific wire layout. The service
//! validates the request and delegates the frame construction to the hook
//! registered by the ABI personality through [`set_signal_frame_hooks`]; the
//! matching `rt_sigreturn` frame decoding uses the same registration. Without
//! a registered hook delivery fails and sigreturn returns `None`.
//!
//! Synchronous ring-3 exceptions (#PF, #GP, #UD, #BP, ...) are mapped to the
//! matching internal event by the process exception hook.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};

/// Number of modelled internal events (1..=64).
pub const SIGNAL_COUNT: usize = 64;
/// Hangup or terminal-disconnect event.
pub const HANGUP: u64 = 1;
/// Interrupt event (`Ctrl-C`).
pub const INTERRUPT: u64 = 2;
/// Quit event (`Ctrl-\`).
pub const QUIT: u64 = 3;
/// Illegal-instruction event.
pub const ILLEGAL: u64 = 4;
/// Trap event.
pub const TRAP: u64 = 5;
/// Abort event.
pub const ABORT: u64 = 6;
/// Bus-error event.
pub const BUS_ERROR: u64 = 7;
/// Floating-point error event.
pub const FPU_ERROR: u64 = 8;
/// Kill event; it can neither be blocked nor handled.
pub const KILL: u64 = 9;
/// User-defined event 1.
pub const USER1: u64 = 10;
/// Segmentation-violation event.
pub const SEGV: u64 = 11;
/// User-defined event 2.
pub const USER2: u64 = 12;
/// Broken-pipe event.
pub const PIPE: u64 = 13;
/// Alarm-timer event.
pub const ALARM: u64 = 14;
/// Termination-request event.
pub const TERMINATE: u64 = 15;
/// Stack-fault event (POSIX `SIGSTKFLT` code 16).
pub const STACK_FAULT: u64 = 16;
/// Child state-change event.
pub const CHILD: u64 = 17;
/// Continue-execution event.
pub const CONTINUE: u64 = 18;
/// Stop event; parks the thread group until a continue event.
pub const STOP: u64 = 19;
/// Terminal-stop event; parks the thread group until a continue event.
pub const TSTP: u64 = 20;
/// Background-read stop event.
pub const TTIN: u64 = 21;
/// Background-write stop event with `TOSTOP`.
pub const TTOU: u64 = 22;
/// Urgent-condition event.
pub const URGENT: u64 = 23;
/// CPU-time-limit event.
pub const CPU_LIMIT: u64 = 24;
/// File-size-limit event.
pub const FILE_LIMIT: u64 = 25;
/// Virtual-alarm timer event (POSIX `SIGVTALRM` code 26).
pub const VIRTUAL_ALARM: u64 = 26;
/// Profiling-timer event (POSIX `SIGPROF` code 27).
pub const PROFILING: u64 = 27;
/// Window-size change event.
pub const WINDOW_CHANGE: u64 = 28;
/// Asynchronous I/O event (POSIX `SIGIO` code 29).
pub const ASYNC_IO: u64 = 29;
/// Power-failure event (POSIX `SIGPWR` code 30).
pub const POWER: u64 = 30;
/// Internal event delivered for security-policy syscall traps.
pub const SYSCALL_TRAP: u64 = 31;
/// First realtime event code reserved by C libraries below [`REALTIME_MIN`].
pub const REALTIME_RESERVED_LOW: u64 = 32;
/// Second realtime event code reserved by C libraries below [`REALTIME_MIN`].
pub const REALTIME_RESERVED_HIGH: u64 = 33;
/// Lowest realtime-range internal event code.
pub const REALTIME_MIN: u64 = 34;
/// Highest internal event code.
pub const REALTIME_MAX: u64 = 64;
/// Mask bit of `CHILD` in the 64-bit event set.
pub const CHILD_BIT: u64 = 1 << 16;
/// Mask bit of `KILL`; it can never stay blocked.
pub const KILL_BIT: u64 = 1 << 8;
/// Mask bit of `STOP`; it can never stay blocked.
pub const STOP_BIT: u64 = 1 << 18;
/// Default action.
pub const DEFAULT_ACTION: u64 = 0;
/// Ignore action.
pub const IGNORE_ACTION: u64 = 1;

/// Service-internal action flags with compact bit positions.
pub mod action {
    pub const NO_CHILD_STOP: u64 = 1 << 0;
    pub const NO_CHILD_WAIT: u64 = 1 << 1;
    pub const DETAILED_INFO: u64 = 1 << 2;
    pub const RESTORER: u64 = 1 << 3;
    pub const ON_STACK: u64 = 1 << 4;
    pub const RESTART: u64 = 1 << 5;
    pub const NO_DEFER: u64 = 1 << 6;
    pub const RESET_HANDLER: u64 = 1 << 7;
}

/// Mask operation requested by the ABI layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskOperation {
    Block,
    Unblock,
    Set,
}

/// Neutral per-process timer notification target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerNotification {
    /// Deliver `signal` to the owning thread group.
    Signal { signal: u64 },
    /// No notification.
    None,
    /// Legacy user-space thread notification; the service rejects it.
    Thread { tid: i32 },
    /// Deliver `signal` to the thread `tid`.
    ThreadId { signal: u64, tid: i32 },
}

/// Decoded request for creating a per-process timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerCreateRequest {
    pub clockid: u64,
    pub value: u64,
    pub notification: TimerNotification,
}

/// Neutral origin of a queued signal notification.
///
/// Services only distinguish the origins they generate or act on. ABI
/// personalities map these variants to and from their own wire detail codes
/// and may carry an opaque code for explicit queued sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignalOrigin {
    /// Plain user-space signal send.
    #[default]
    User,
    /// Explicit queued notification with an ABI-defined opaque code.
    Queued(i32),
    /// Per-process timer expiration.
    Timer,
    /// Thread-directed notification.
    ThreadDirected,
}

/// Disposition of an event after combining the action with the default table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Drop the event.
    Ignore,
    /// Run a user handler at `action.handler`.
    Handler,
    /// Kill the process; `core` records whether a core dump was requested.
    Terminate { core: bool },
    /// Park the thread group until `CONTINUE`; `KILL` still terminates it.
    Stop,
}

/// Bit of `signal` in the 64-bit pending/blocked mask.
///
/// The caller must pass an event code in `1..=64`.
pub const fn signal_bit(signal: u64) -> u64 {
    1u64 << (signal - 1)
}

/// Whether `signal` is one of the modelled internal event codes.
pub const fn valid_signal(signal: u64) -> bool {
    signal >= 1 && signal <= SIGNAL_COUNT as u64
}

/// Lowest signal present in `mask`, if any.
pub fn lowest_signal(mask: u64) -> Option<u64> {
    (mask != 0).then(|| u64::from(mask.trailing_zeros()) + 1)
}

/// Default disposition of `signal`.
///
/// Terminating events: `HANGUP`, `INTERRUPT`, `QUIT`, `ILLEGAL`, `TRAP`,
/// `ABORT`, `BUS_ERROR`, `FPU_ERROR`, `KILL`, `SEGV`, `PIPE`, `TERMINATE`,
/// `STACK_FAULT`, `CPU_LIMIT`, `FILE_LIMIT`, `VIRTUAL_ALARM`, `PROFILING`,
/// `ASYNC_IO`, `POWER`, `SYSCALL_TRAP` and the realtime range. `QUIT`,
/// `ILLEGAL`, `TRAP`, `ABORT`, `BUS_ERROR`, `FPU_ERROR`, `SEGV`, `CPU_LIMIT`,
/// `FILE_LIMIT` and `SYSCALL_TRAP` dump core.
///
/// Ignored: `CHILD`, `CONTINUE`, `WINDOW_CHANGE` and `URGENT`. The stop family
/// (`STOP`, `TSTP`, `TTIN`, `TTOU`) parks the thread group until `CONTINUE` or
/// `KILL`.
pub fn default_disposition(signal: u64) -> Disposition {
    match signal {
        QUIT | ILLEGAL | TRAP | ABORT | BUS_ERROR | FPU_ERROR | SEGV | CPU_LIMIT | FILE_LIMIT
        | SYSCALL_TRAP => Disposition::Terminate { core: true },
        STOP | TSTP | TTIN | TTOU => Disposition::Stop,
        CHILD | CONTINUE | WINDOW_CHANGE | URGENT => Disposition::Ignore,
        _ => Disposition::Terminate { core: false },
    }
}

/// Effective disposition of `signal` for `action`.
///
/// `KILL` always terminates even if a forged action table says otherwise.
pub fn disposition(action: SigAction, signal: u64) -> Disposition {
    if signal == KILL {
        return Disposition::Terminate { core: false };
    }
    if signal == STOP {
        return Disposition::Stop;
    }
    if action.handler == IGNORE_ACTION {
        Disposition::Ignore
    } else if action.handler > IGNORE_ACTION {
        Disposition::Handler
    } else {
        default_disposition(signal)
    }
}

/// Remove `KILL` and `STOP` from a blocked mask.
pub const fn sanitize_blocked(mask: u64) -> u64 {
    mask & !(KILL_BIT | STOP_BIT)
}

static MISSING_RESTORER_LOGGED: AtomicBool = AtomicBool::new(false);

/// Kernel view of one signal action.
///
/// The service stores the neutral handler, compact action flags, optional
/// return trampoline and mask; the ABI personality encodes any userspace
/// `sigaction` layout and flag numbers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigAction {
    /// `DEFAULT_ACTION` with no flags, restorer or mask.
    pub const DEFAULT: Self = Self {
        handler: DEFAULT_ACTION,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
}

/// Neutral request passed to the registered ABI signal-frame hook.
///
/// The hook owns the ABI-specific frame layout and user-stack copying; the
/// fields carry only the neutral event, action, masks and address space.
pub struct SignalDelivery {
    pub frame: *mut InterruptFrame,
    pub root: Frame,
    pub signal: u64,
    pub action: SigAction,
    pub blocked: u64,
    pub restore_mask: u64,
    pub altstack: Option<(u64, u64)>,
}

/// Hook that builds and installs one ABI signal frame.
pub type SignalDeliverHook = fn(&SignalDelivery) -> bool;
/// Hook that decodes the frame returned to by `rt_sigreturn`.
pub type SignalReturnHook = fn(*mut InterruptFrame) -> Option<(i64, u64)>;

static SIGNAL_DELIVER_HOOK: SpinLock<Option<SignalDeliverHook>> = SpinLock::new(None);
static SIGNAL_RETURN_HOOK: SpinLock<Option<SignalReturnHook>> = SpinLock::new(None);

/// Register the ABI signal-frame delivery and return hooks.
///
/// Boot composition calls this once from the active ABI personality. The hooks
/// stay valid for the kernel lifetime.
pub fn set_signal_frame_hooks(deliver: SignalDeliverHook, sigreturn: SignalReturnHook) {
    *SIGNAL_DELIVER_HOOK.lock() = Some(deliver);
    *SIGNAL_RETURN_HOOK.lock() = Some(sigreturn);
}

/// Whether both signal-frame hooks are currently installed.
pub fn signal_frame_hooks_registered() -> bool {
    let deliver = SIGNAL_DELIVER_HOOK.lock().is_some();
    let sigreturn = SIGNAL_RETURN_HOOK.lock().is_some();
    deliver && sigreturn
}

/// Clear the registered signal-frame hooks.
///
/// Used by host tests; production composition installs the hooks once during
/// boot and never clears them.
#[cfg(any(test, feature = "test-support"))]
pub fn clear_signal_frame_hooks() {
    *SIGNAL_DELIVER_HOOK.lock() = None;
    *SIGNAL_RETURN_HOOK.lock() = None;
}

/// Serialize host tests that install temporary signal-frame hooks.
#[cfg(test)]
pub(crate) static SIGNAL_HOOK_TEST_LOCK: SpinLock<()> = SpinLock::new(());

/// Deliver `signal` into the saved frame `frame`.
///
/// Returns `false` and leaves the frame untouched when `signal` is not in
/// `1..=64`, when the action is default/ignored, when the handler has no
/// restorer, when `blocked` contains the event bit, when the frame pointer is
/// null, or when no ABI signal-frame hook is registered. Valid requests are
/// delegated to the registered hook, which writes the ABI-specific frame on
/// the user stack and enters the handler. `restore_mask` is passed for the
/// hook to store in the frame and becomes the process mask until `rt_sigreturn`.
/// `altstack` is the configured `(base, size)` pair.
pub fn deliver(
    frame: *mut InterruptFrame,
    root: Frame,
    signal: u64,
    action: SigAction,
    blocked: u64,
    restore_mask: u64,
    altstack: Option<(u64, u64)>,
) -> bool {
    if !valid_signal(signal) || action.handler <= IGNORE_ACTION {
        return false;
    }
    if action.restorer == 0 {
        log_missing_restorer();
        return false;
    }
    if blocked & signal_bit(signal) != 0 {
        return false;
    }
    if frame.is_null() {
        return false;
    }
    let hook = *SIGNAL_DELIVER_HOOK.lock();
    let Some(hook) = hook else {
        return false;
    };
    hook(&SignalDelivery {
        frame,
        root,
        signal,
        action,
        blocked,
        restore_mask,
        altstack,
    })
}

/// Restore the interrupted context from the ABI signal frame the handler
/// returned to.
///
/// Returns the saved `rax` (the result of the interrupted syscall) and the
/// signal mask to restore, or `None` when no ABI signal-frame hook is
/// registered or the hook rejects the frame.
pub fn sigreturn(frame: *mut InterruptFrame) -> Option<(i64, u64)> {
    let hook = *SIGNAL_RETURN_HOOK.lock();
    hook?(frame)
}

/// Whether `frame` is a ring-3 context whose RIP/RSP live in the user window.
///
/// This is the scheduler's task-switch guard: `target.user` is copied onto the
/// live interrupt frame and restored with `iretq`, so the selectors must be
/// ring 3 and the window must be the kernel-owned one.
pub fn valid_user_context(frame: &InterruptFrame) -> bool {
    let user_address = |address: u64| {
        (USER_BASE..USER_LIMIT).contains(&address)
            || (USER_HIGH_BASE..USER_HIGH_LIMIT).contains(&address)
    };
    frame.cs & 3 == 3 && frame.ss & 3 == 3 && user_address(frame.rip) && user_address(frame.rsp)
}

/// Report a missing musl restorer exactly once.
fn log_missing_restorer() {
    if !MISSING_RESTORER_LOGGED.swap(true, Ordering::Relaxed) {
        #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
        {
            use kernel_core::console::Console;

            crate::console::EARLY_CONSOLE.write(b"kernel: signal no restorer\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;
    use core::sync::atomic::AtomicU32;

    static DELIVER_HOOK_CALLS: AtomicU32 = AtomicU32::new(0);

    fn recording_deliver(request: &SignalDelivery) -> bool {
        DELIVER_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        request.restore_mask == 0x42
    }

    fn constant_sigreturn(_frame: *mut InterruptFrame) -> Option<(i64, u64)> {
        Some((42, 0x99))
    }

    #[test]
    fn sigaction_layout_matches_the_service_abi() {
        assert_eq!(size_of::<SigAction>(), 32);
        let default = SigAction::default();
        assert_eq!(default.handler, DEFAULT_ACTION);
        assert_eq!(default.flags, 0);
        assert_eq!(default.restorer, 0);
        assert_eq!(default.mask, 0);
        assert_eq!(IGNORE_ACTION, 1);
    }

    #[test]
    fn deliver_validates_and_delegates_to_the_registered_hook() {
        let _guard = SIGNAL_HOOK_TEST_LOCK.lock();
        clear_signal_frame_hooks();
        DELIVER_HOOK_CALLS.store(0, Ordering::Relaxed);
        assert!(!signal_frame_hooks_registered());

        let mut frame = InterruptFrame::zeroed();
        let usable = SigAction {
            handler: 0x0040_1000,
            flags: 0,
            restorer: 0x0040_2000,
            mask: 0,
        };

        // Without a hook a valid request is not delivered.
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            usable,
            0,
            0x42,
            None
        ));
        assert_eq!(DELIVER_HOOK_CALLS.load(Ordering::Relaxed), 0);

        set_signal_frame_hooks(recording_deliver, constant_sigreturn);
        assert!(signal_frame_hooks_registered());

        // A valid request reaches the hook and adopts its result.
        assert!(deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            usable,
            0,
            0x42,
            None
        ));
        assert_eq!(DELIVER_HOOK_CALLS.load(Ordering::Relaxed), 1);

        // Validation rejects before the hook is invoked.
        assert!(!deliver(
            core::ptr::null_mut(),
            Frame::default(),
            INTERRUPT,
            usable,
            0,
            0x42,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            SigAction {
                handler: DEFAULT_ACTION,
                ..usable
            },
            0,
            0x42,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            SigAction {
                handler: IGNORE_ACTION,
                ..usable
            },
            0,
            0x42,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            SigAction {
                restorer: 0,
                ..usable
            },
            0,
            0x42,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            usable,
            signal_bit(INTERRUPT),
            0x42,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            0,
            usable,
            0,
            0x42,
            None
        ));
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            65,
            usable,
            0,
            0x42,
            None
        ));
        assert_eq!(DELIVER_HOOK_CALLS.load(Ordering::Relaxed), 1);

        // A hook decision is respected even for a valid request.
        assert!(!deliver(
            &mut frame,
            Frame::default(),
            INTERRUPT,
            usable,
            0,
            0x43,
            None
        ));
        assert_eq!(DELIVER_HOOK_CALLS.load(Ordering::Relaxed), 2);

        assert_eq!(sigreturn(&mut frame), Some((42, 0x99)));

        clear_signal_frame_hooks();
        assert!(!signal_frame_hooks_registered());
        assert_eq!(sigreturn(&mut frame), None);
    }

    #[test]
    fn default_dispositions_match_the_documented_subset() {
        for signal in [
            HANGUP, INTERRUPT, QUIT, ILLEGAL, ABORT, FPU_ERROR, KILL, SEGV, PIPE, TERMINATE,
        ] {
            assert!(matches!(
                default_disposition(signal),
                Disposition::Terminate { .. }
            ));
        }
        for signal in [CHILD, CONTINUE, WINDOW_CHANGE, URGENT] {
            assert_eq!(default_disposition(signal), Disposition::Ignore);
        }
        for signal in [STOP, TSTP, TTIN, TTOU] {
            assert_eq!(default_disposition(signal), Disposition::Stop);
        }
        assert_eq!(
            default_disposition(QUIT),
            Disposition::Terminate { core: true }
        );
        assert_eq!(
            default_disposition(SEGV),
            Disposition::Terminate { core: true }
        );
        assert_eq!(
            default_disposition(TERMINATE),
            Disposition::Terminate { core: false }
        );

        let handler = SigAction {
            handler: 0x0040_1000,
            restorer: 0x0040_2000,
            ..SigAction::default()
        };
        assert_eq!(disposition(handler, INTERRUPT), Disposition::Handler);
        assert_eq!(
            disposition(
                SigAction {
                    handler: IGNORE_ACTION,
                    ..handler
                },
                INTERRUPT
            ),
            Disposition::Ignore
        );
        assert_eq!(
            disposition(SigAction::default(), WINDOW_CHANGE),
            Disposition::Ignore
        );
        // KILL wins even against a forged handler entry and STOP cannot be
        // caught or ignored.
        assert_eq!(
            disposition(handler, KILL),
            Disposition::Terminate { core: false }
        );
        assert_eq!(disposition(handler, STOP), Disposition::Stop);
        assert_eq!(
            disposition(
                SigAction {
                    handler: IGNORE_ACTION,
                    ..handler
                },
                STOP
            ),
            Disposition::Stop
        );
    }

    #[test]
    fn signal_bits_and_masks_follow_the_internal_encoding() {
        assert_eq!(signal_bit(INTERRUPT), 1 << 1);
        assert_eq!(signal_bit(CHILD), CHILD_BIT);
        assert_eq!(signal_bit(KILL), KILL_BIT);
        assert_eq!(signal_bit(64), 1 << 63);
        assert_eq!(lowest_signal(0), None);
        assert_eq!(lowest_signal(CHILD_BIT), Some(CHILD));
        assert_eq!(lowest_signal((1 << 5) | (1 << 9)), Some(6));

        assert_eq!(sanitize_blocked(u64::MAX), !(KILL_BIT | STOP_BIT));
        assert_eq!(sanitize_blocked(KILL_BIT | STOP_BIT | 0x2), 0x2);
    }

    #[test]
    fn high_user_stack_is_a_valid_user_context() {
        let mut frame = InterruptFrame::zeroed();
        frame.cs = 3;
        frame.ss = 3;
        frame.rip = USER_BASE + 0x100;
        frame.rsp = USER_HIGH_LIMIT - 0x100;
        frame.rflags = 0x202;
        assert!(valid_user_context(&frame));
    }

    #[test]
    fn scheduler_context_requires_ring_three_and_the_user_window() {
        let mut frame = InterruptFrame::zeroed();
        frame.cs = 3;
        frame.ss = 3;
        frame.rip = USER_BASE + 0x100;
        frame.rsp = USER_LIMIT - 0x100;
        assert!(valid_user_context(&frame));

        // RPL 3 but kernel-window pointers.
        let mut bad = frame;
        bad.rip = kernel_core::arch::x86_64::KERNEL_BASE;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.rsp = 0;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.rip = USER_LIMIT;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.rsp = USER_BASE - 1;
        assert!(!valid_user_context(&bad));

        // Either selector at ring 0 is rejected.
        let mut bad = frame;
        bad.cs = kernel_core::arch::x86_64::KERNEL_CODE_SELECTOR as u64;
        assert!(!valid_user_context(&bad));
        let mut bad = frame;
        bad.ss = kernel_core::arch::x86_64::KERNEL_DATA_SELECTOR as u64;
        assert!(!valid_user_context(&bad));

        // The scheduler guard trusts a kernel-built frame and only checks the
        // ring/window selectors and addresses.
        let mut weak = frame;
        weak.rflags = 0;
        assert!(valid_user_context(&weak));
    }

    #[test]
    fn kna1_internal_event_codes_are_explicit_and_posix_compatible() {
        let fixed = [
            (HANGUP, 1),
            (INTERRUPT, 2),
            (QUIT, 3),
            (ILLEGAL, 4),
            (TRAP, 5),
            (ABORT, 6),
            (BUS_ERROR, 7),
            (FPU_ERROR, 8),
            (KILL, 9),
            (USER1, 10),
            (SEGV, 11),
            (USER2, 12),
            (PIPE, 13),
            (ALARM, 14),
            (TERMINATE, 15),
            (STACK_FAULT, 16),
            (CHILD, 17),
            (CONTINUE, 18),
            (STOP, 19),
            (TSTP, 20),
            (TTIN, 21),
            (TTOU, 22),
            (URGENT, 23),
            (CPU_LIMIT, 24),
            (FILE_LIMIT, 25),
            (VIRTUAL_ALARM, 26),
            (PROFILING, 27),
            (WINDOW_CHANGE, 28),
            (ASYNC_IO, 29),
            (POWER, 30),
            (SYSCALL_TRAP, 31),
            (REALTIME_RESERVED_LOW, 32),
            (REALTIME_RESERVED_HIGH, 33),
            (REALTIME_MIN, 34),
            (REALTIME_MAX, 64),
        ];
        for (code, expected) in fixed {
            assert_eq!(code, expected);
        }
        for code in 1..=SIGNAL_COUNT as u64 {
            assert!(valid_signal(code));
            assert_eq!(signal_bit(code), 1u64 << (code - 1));
        }
        assert!(!valid_signal(0));
        assert!(!valid_signal(SIGNAL_COUNT as u64 + 1));
        assert!(!valid_signal(u64::MAX));
        assert_eq!(
            default_disposition(STACK_FAULT),
            Disposition::Terminate { core: false }
        );
        assert_eq!(
            default_disposition(VIRTUAL_ALARM),
            Disposition::Terminate { core: false }
        );
        assert_eq!(
            default_disposition(PROFILING),
            Disposition::Terminate { core: false }
        );
        assert_eq!(
            default_disposition(ASYNC_IO),
            Disposition::Terminate { core: false }
        );
        assert_eq!(
            default_disposition(POWER),
            Disposition::Terminate { core: false }
        );
        assert_eq!(
            default_disposition(SYSCALL_TRAP),
            Disposition::Terminate { core: true }
        );
        assert_eq!(signal_bit(KILL), KILL_BIT);
        assert_eq!(signal_bit(STOP), STOP_BIT);
        assert_eq!(signal_bit(CHILD), CHILD_BIT);
    }
}
