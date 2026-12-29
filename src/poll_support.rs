//! Neutral descriptor readiness and pending-completion hooks for multiplexing.
//!
//! The service exposes semantic [`PollRequest`]/[`Readiness`] values and
//! configurable descriptor limits. Userspace request/event layouts and
//! user-buffer scanning live in the active ABI personality, which installs the
//! hooks used when a blocked multiplexing wait completes.
//!
//! [`poll_request`] delegates to the descriptor service's semantic readiness
//! query; descriptor drivers and epoll registrations also exchange semantic
//! readiness and interest masks.

use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_core::mem::Frame;
use kernel_core::{KernelError, KernelResult};

/// Default maximum number of descriptors in one poll request.
///
/// Bounded by the descriptor table capacity; the active ABI personality may
/// impose its own stricter userspace limit.
pub const DEFAULT_POLL_LIMIT: usize = crate::fd::FD_MAX;

static POLL_LIMIT: AtomicUsize = AtomicUsize::new(DEFAULT_POLL_LIMIT);

/// Current service poll descriptor limit.
pub fn poll_limit() -> usize {
    POLL_LIMIT.load(Ordering::Acquire)
}

/// Replace the service poll descriptor limit.
pub fn set_poll_limit(limit: usize) {
    POLL_LIMIT.store(limit, Ordering::Release);
}

/// Validate a descriptor count against the configured service limit.
pub fn validate_poll_count(nfds: usize) -> KernelResult<()> {
    if nfds > poll_limit() {
        Err(KernelError::InvalidArgument)
    } else {
        Ok(())
    }
}

pub use crate::fd::Readiness;

/// Neutral readiness query for one descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollRequest {
    pub fd: i32,
    pub readable: bool,
    pub writable: bool,
}

/// Query one descriptor readiness through the descriptor service.
///
/// Negative descriptors are ignored and report an empty readiness snapshot.
pub fn poll_request(slot: usize, request: PollRequest) -> Readiness {
    if request.fd < 0 {
        return Readiness::default();
    }
    let mut mask = Readiness::NONE;
    if request.readable {
        mask = mask.union(Readiness::READABLE);
    }
    if request.writable {
        mask = mask.union(Readiness::WRITABLE);
    }
    crate::fd::fd_readiness(slot, request.fd as u64, mask)
}

/// Completion hook that scans a userspace descriptor request array in `root`.
pub type PollScanHook = fn(Frame, usize, u64, usize) -> KernelResult<i64>;
/// Completion hook that finds the earliest timer deadline in a polled array.
pub type PollDeadlineHook = fn(Frame, usize, u64, u64) -> Option<u64>;
/// Completion hook that writes ready-event records into a userspace buffer.
pub type ReadyEventsWriteHook = fn(Frame, u64, usize, &[(Readiness, u64)]) -> KernelResult<usize>;

static POLL_SCAN_HOOK: AtomicUsize = AtomicUsize::new(0);
static POLL_DEADLINE_HOOK: AtomicUsize = AtomicUsize::new(0);
static READY_EVENTS_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the userspace poll array scanner used by pending completion.
pub fn set_poll_scan_hook(hook: PollScanHook) {
    POLL_SCAN_HOOK.store(hook as usize, Ordering::Release);
}

/// Install the timerfd deadline scanner used by blocked `poll` deadlines.
pub fn set_poll_deadline_hook(hook: PollDeadlineHook) {
    POLL_DEADLINE_HOOK.store(hook as usize, Ordering::Release);
}

/// Install the ready-event serializer used by pending completion.
pub fn set_ready_events_write_hook(hook: ReadyEventsWriteHook) {
    READY_EVENTS_HOOK.store(hook as usize, Ordering::Release);
}

/// Scan one userspace poll request array and write every result.
///
/// Completion paths hold `PROCESSES` and know the target address-space root,
/// so the ABI personality decodes and encodes the array layout in that root.
pub fn poll_scan_for(root: Frame, slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64> {
    if nfds == 0 {
        return Ok(0);
    }
    validate_poll_count(nfds)?;
    let raw = POLL_SCAN_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return Err(KernelError::NotSupported);
    }
    // SAFETY: only `set_poll_scan_hook` writes this atomic and it always stores
    // a function pointer with the `PollScanHook` signature.
    let hook: PollScanHook = unsafe { core::mem::transmute(raw) };
    hook(root, slot, fds_ptr, nfds)
}

/// Earliest timerfd deadline among the descriptors of a blocked `poll`.
///
/// Completion and the idle path run with `PROCESSES` held, so the hook runs
/// with the target address space active and decodes the poll array there.
pub fn poll_timerfd_deadline_for(root: Frame, slot: usize, fds_ptr: u64, nfds: u64) -> Option<u64> {
    if nfds == 0 {
        return None;
    }
    let raw = POLL_DEADLINE_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        let _ = (root, slot, fds_ptr, nfds);
        None
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        // SAFETY: only `set_poll_deadline_hook` writes this atomic and it
        // always stores a function pointer with the `PollDeadlineHook`
        // signature.
        let hook: PollDeadlineHook = unsafe { core::mem::transmute(raw) };
        let nfds = usize::try_from(nfds).ok()?;
        if nfds > poll_limit() {
            return None;
        }
        let active = kernel_core::cpu::read_cr3();
        let switching = active != root.start().get();
        if switching && kernel_core::cpu::switch_address_space(root).is_err() {
            return None;
        }
        let earliest = hook(root, slot, fds_ptr, nfds as u64);
        if switching {
            let page = kernel_core::mem::PAGE_SIZE as u64;
            let previous = Frame::from_number((active & !(page - 1)) >> 12);
            let _ = kernel_core::cpu::switch_address_space(previous);
        }
        earliest
    }
}

/// Write up to `maxevents` serialized ready-event records into user memory.
pub fn write_ready_events_for(
    root: Frame,
    events_ptr: u64,
    maxevents: usize,
    events: &[(Readiness, u64)],
) -> KernelResult<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let raw = READY_EVENTS_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return Err(KernelError::NotSupported);
    }
    // SAFETY: only `set_ready_events_write_hook` writes this atomic and it
    // always stores a function pointer with the `ReadyEventsWriteHook`
    // signature.
    let hook: ReadyEventsWriteHook = unsafe { core::mem::transmute(raw) };
    hook(root, events_ptr, maxevents, events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_limit_is_configurable_and_bounds_counts() {
        let previous = poll_limit();
        assert_eq!(previous, DEFAULT_POLL_LIMIT);
        assert_eq!(validate_poll_count(0), Ok(()));
        assert_eq!(validate_poll_count(previous), Ok(()));
        assert_eq!(
            validate_poll_count(previous + 1),
            Err(KernelError::InvalidArgument)
        );
        set_poll_limit(4);
        assert_eq!(poll_limit(), 4);
        assert_eq!(validate_poll_count(4), Ok(()));
        assert_eq!(validate_poll_count(5), Err(KernelError::InvalidArgument));
        set_poll_limit(previous);
    }

    #[test]
    fn negative_descriptor_requests_are_ignored() {
        assert_eq!(
            poll_request(
                0,
                PollRequest {
                    fd: -1,
                    readable: true,
                    writable: true,
                }
            ),
            Readiness::default()
        );
    }
}
