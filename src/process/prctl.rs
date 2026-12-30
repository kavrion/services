//! Per-PID prctl state: dumpable, parent-death signal and child subreaper.
//!
//! The ABI adapter validates syscall arguments and calls these accessors; the
//! process exit path reads the parent-death signal and subreaper flag directly.

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrctlState {
    pid: u64,
    dumpable: u8,
    pdeathsig: u64,
    subreaper: bool,
}

const EMPTY_PRCTL_STATE: PrctlState = PrctlState {
    pid: 0,
    dumpable: 1,
    pdeathsig: 0,
    subreaper: false,
};

static PRCTL_STATES: SpinLock<[PrctlState; crate::process::MAX_PROCESSES]> =
    SpinLock::new([EMPTY_PRCTL_STATE; crate::process::MAX_PROCESSES]);

fn current_pid_key() -> u64 {
    crate::process::current_pid()
}

fn prctl_state_for(pid: u64) -> PrctlState {
    PRCTL_STATES
        .lock()
        .iter()
        .find(|entry| entry.pid == pid)
        .copied()
        .unwrap_or(PrctlState {
            pid,
            ..EMPTY_PRCTL_STATE
        })
}

fn update_prctl_state(pid: u64, update: impl FnOnce(&mut PrctlState)) {
    let mut states = PRCTL_STATES.lock();
    if let Some(entry) = states.iter_mut().find(|entry| entry.pid == pid) {
        update(entry);
        return;
    }
    let snapshot = crate::process::process_snapshot();
    if let Some(entry) = states.iter_mut().find(|entry| entry.pid == 0) {
        *entry = PrctlState {
            pid,
            ..EMPTY_PRCTL_STATE
        };
        update(entry);
        return;
    }
    if let Some(entry) = states.iter_mut().find(|entry| {
        entry.pid != 0
            && !snapshot
                .iter()
                .flatten()
                .any(|process| process.pid == entry.pid)
    }) {
        *entry = PrctlState {
            pid,
            ..EMPTY_PRCTL_STATE
        };
        update(entry);
        return;
    }
    let index = usize::try_from(pid % crate::process::MAX_PROCESSES as u64).unwrap_or(0);
    states[index] = PrctlState {
        pid,
        ..EMPTY_PRCTL_STATE
    };
    update(&mut states[index]);
}

/// Parent-death signal configured for `pid`, or 0 when unset.
pub fn pdeathsig_for_pid(pid: u64) -> u64 {
    prctl_state_for(pid).pdeathsig
}

/// Alias used by the ABI adapter.
pub fn get_pdeathsig(pid: u64) -> u64 {
    pdeathsig_for_pid(pid)
}

/// Whether `pid` registered itself as a child subreaper.
pub fn is_subreaper_pid(pid: u64) -> bool {
    prctl_state_for(pid).subreaper
}

/// Alias used by the ABI adapter.
pub fn get_child_subreaper(pid: u64) -> bool {
    is_subreaper_pid(pid)
}

/// Current dumpable value for `pid`.
pub fn dumpable_for_pid(pid: u64) -> u8 {
    prctl_state_for(pid).dumpable
}

/// Set dumpable (0/1/2) for `pid`.
pub fn set_dumpable(pid: u64, value: u8) -> KernelResult<()> {
    if value > 2 {
        return Err(KernelError::InvalidArgument);
    }
    update_prctl_state(pid, |state| state.dumpable = value);
    Ok(())
}

/// Set the parent-death signal for `pid`.
///
/// `0` clears the setting; any other value must be a neutral KNA-1 signal
/// event code accepted by [`crate::signals::valid_signal`] (1..=64). ABI
/// personalities translate their Linux signal numbers into neutral event
/// codes before calling this service.
pub fn set_pdeathsig(pid: u64, signal: u64) -> KernelResult<()> {
    if signal != 0 && !crate::signals::valid_signal(signal) {
        return Err(KernelError::InvalidArgument);
    }
    update_prctl_state(pid, |state| state.pdeathsig = signal);
    Ok(())
}

/// Enable or disable child subreaper for `pid`.
pub fn set_child_subreaper(pid: u64, enabled: bool) -> KernelResult<()> {
    update_prctl_state(pid, |state| state.subreaper = enabled);
    Ok(())
}

/// Reset dumpable after exec, mirroring secure-exec handling.
pub fn reset_dumpable_after_exec(privileged: bool) {
    let pid = current_pid_key();
    update_prctl_state(pid, |state| {
        state.dumpable = if privileged { 0 } else { 1 };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdeathsig_uses_neutral_signal_range_validation() {
        let pid = u64::MAX - 17;
        assert_eq!(set_pdeathsig(pid, 0), Ok(()));
        assert_eq!(set_pdeathsig(pid, 1), Ok(()));
        assert_eq!(set_pdeathsig(pid, crate::signals::TERMINATE), Ok(()));
        assert_eq!(set_pdeathsig(pid, 64), Ok(()));
        assert_eq!(pdeathsig_for_pid(pid), 64);
        assert_eq!(set_pdeathsig(pid, 65), Err(KernelError::InvalidArgument));
        assert_eq!(
            set_pdeathsig(pid, u64::MAX),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(pdeathsig_for_pid(pid), 64);
        assert_eq!(set_pdeathsig(pid, 0), Ok(()));
        assert_eq!(pdeathsig_for_pid(pid), 0);
    }
}
