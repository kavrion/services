//! Monotonic tick calibration, real interval timers and clock conversions.
//!
//! The scheduler counts LAPIC IRQs as ticks. Real `ITIMER_REAL` timers live in
//! a bounded per-PID table keyed by monotonic nanoseconds; deadlines are
//! converted to absolute tick deadlines with the calibrated period. POSIX
//! per-process timers share the same expiration hook in [`posix`].

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use kavrion_abi::types::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
    Itimerval, NSEC_PER_SEC, Timespec, Timeval, USEC_PER_SEC,
};
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;
use kernel_core::sync::SpinLock;
use kernel_core::time::{realtime_epoch, realtime_seconds};
use kernel_core::{KernelError, KernelResult};

mod posix;

/// Nominal frequency of the LAPIC tick counter used as clock fallback.
pub const TIMER_TICKS_PER_SEC: u64 = 100;
/// Nanoseconds in one second as an unsigned conversion factor.
const NANOS_PER_SEC: u64 = 1_000_000_000;
/// Nanoseconds per nominal LAPIC tick when calibration is unavailable.
const FALLBACK_NANOS_PER_TICK: u64 = NANOS_PER_SEC / TIMER_TICKS_PER_SEC;
/// Calibrated nanoseconds per LAPIC tick, or 0 while not measured.
static NANOS_PER_TICK: AtomicU64 = AtomicU64::new(0);
/// Ticks used by the one-shot LAPIC tick calibration.
#[cfg(not(any(test, feature = "test-support")))]
const CALIBRATION_TICKS: u64 = 32;
/// Number of per-PID `ITIMER_REAL` slots kept by the lightweight timer table.
pub const ALARM_SLOTS: usize = 16;
/// `ITIMER_REAL`: wall-clock timer delivered as the alarm event.
const ITIMER_REAL: u64 = 0;
/// One armed `ITIMER_REAL` timer.
#[derive(Clone, Copy)]
pub struct RealTimer {
    pub pid: u64,
    pub deadline_ns: u64,
    pub interval_ns: u64,
}

const EMPTY_REAL_TIMER: RealTimer = RealTimer {
    pid: 0,
    deadline_ns: 0,
    interval_ns: 0,
};

static REAL_TIMERS: SpinLock<[RealTimer; ALARM_SLOTS]> =
    SpinLock::new([EMPTY_REAL_TIMER; ALARM_SLOTS]);

/// Current nanoseconds-per-tick estimate (calibrated or nominal fallback).
pub fn calibrated_nanos_per_tick() -> u64 {
    let calibrated = NANOS_PER_TICK.load(Ordering::Acquire);
    if calibrated == 0 || calibrated == u64::MAX {
        FALLBACK_NANOS_PER_TICK
    } else {
        calibrated
    }
}

/// Measure the real LAPIC tick period once and cache it.
///
/// Must only be called from a syscall context that holds no kernel locks.
/// Host tests keep the nominal fallback.
pub fn calibrate_nanos_per_tick() -> u64 {
    let current = NANOS_PER_TICK.load(Ordering::Acquire);
    if current != 0 && current != u64::MAX {
        return current;
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        FALLBACK_NANOS_PER_TICK
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        if NANOS_PER_TICK
            .compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return calibrated_nanos_per_tick();
        }
        let irq_state = kernel_core::irq::disable();
        let start_ticks = timer::ticks();
        let start_ns = monotonic_nanos();
        timer::wait_ticks(CALIBRATION_TICKS);
        let end_ticks = timer::ticks();
        let end_ns = monotonic_nanos();
        kernel_core::irq::restore(irq_state);
        let delta_ticks = end_ticks.saturating_sub(start_ticks);
        let delta_ns = end_ns.saturating_sub(start_ns);
        let ns_per_tick = if delta_ticks > 0 && delta_ns > 0 {
            let raw = delta_ns / delta_ticks;
            let numerator = raw.saturating_mul(delta_ticks.saturating_mul(2));
            let denominator = delta_ticks.saturating_mul(2).saturating_sub(1);
            numerator
                .checked_div(denominator)
                .unwrap_or(raw)
                .clamp(100_000, NANOS_PER_SEC)
        } else {
            FALLBACK_NANOS_PER_TICK
        };
        NANOS_PER_TICK.store(ns_per_tick, Ordering::Release);
        ns_per_tick
    }
}

/// Translate a monotonic nanosecond deadline to an absolute LAPIC tick.
pub fn tick_deadline_for(now_ns: u64, deadline_ns: u64, now_ticks: u64) -> u64 {
    let remaining_ns = deadline_ns.saturating_sub(now_ns);
    if remaining_ns == 0 {
        return now_ticks;
    }
    let ns_per_tick = calibrated_nanos_per_tick().max(1);
    let ticks = u128::from(remaining_ns)
        .div_ceil(u128::from(ns_per_tick))
        .max(1);
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    now_ticks.saturating_add(ticks)
}

/// Remaining nanoseconds and interval of `pid`'s real timer at `now_ns`.
pub fn real_timer_state(pid: u64, now_ns: u64) -> Option<(u64, u64)> {
    let timers = REAL_TIMERS.lock();
    let entry = timers.iter().find(|entry| entry.pid == pid)?;
    Some((entry.deadline_ns.saturating_sub(now_ns), entry.interval_ns))
}

/// Compatibility alias for the real-timer query.
pub fn get_real_timer(pid: u64, now_ns: u64) -> Option<(u64, u64)> {
    real_timer_state(pid, now_ns)
}

/// Arm (`value_ns > 0`) or disarm (`value_ns == 0`) `pid`'s real timer.
pub fn set_real_timer(pid: u64, now_ns: u64, value_ns: u64, interval_ns: u64) {
    if pid == 0 {
        return;
    }
    let mut timers = REAL_TIMERS.lock();
    if value_ns == 0 {
        for entry in timers.iter_mut() {
            if entry.pid == pid {
                *entry = EMPTY_REAL_TIMER;
            }
        }
        return;
    }
    let index = timers
        .iter()
        .position(|entry| entry.pid == pid)
        .or_else(|| timers.iter().position(|entry| entry.pid == 0))
        .unwrap_or(0);
    timers[index] = RealTimer {
        pid,
        deadline_ns: now_ns.saturating_add(value_ns),
        interval_ns,
    };
}

/// Collect real timers expired at `now_ns` into `out` and rearm periodic ones.
pub fn take_expired_real_timers_at(now_ns: u64, out: &mut [u64]) -> usize {
    let mut timers = REAL_TIMERS.lock();
    let mut count = 0;
    for entry in timers.iter_mut() {
        if entry.pid == 0 || entry.deadline_ns > now_ns {
            continue;
        }
        if count < out.len() {
            out[count] = entry.pid;
            count += 1;
        }
        if entry.interval_ns == 0 {
            *entry = EMPTY_REAL_TIMER;
        } else {
            let behind = now_ns
                .saturating_sub(entry.deadline_ns)
                .checked_div(entry.interval_ns)
                .unwrap_or(0);
            let steps = behind.saturating_add(1);
            let advance = entry.interval_ns.saturating_mul(steps);
            entry.deadline_ns = entry.deadline_ns.saturating_add(advance);
            if entry.deadline_ns <= now_ns {
                entry.deadline_ns = now_ns.saturating_add(entry.interval_ns);
            }
        }
    }
    count
}

/// PIDs whose `ITIMER_REAL` expired at the current monotonic time.
///
/// Also expires POSIX timers. Called from the timer hook without holding
/// `PROCESSES`.
pub fn take_expired_timers(out: &mut [u64]) -> usize {
    let now_ns = monotonic_nanos();
    let count = take_expired_real_timers_at(now_ns, out);
    posix::expire_timers(now_ns);
    count
}

/// Earliest deadline among armed real and POSIX timers as an absolute tick.
pub fn next_alarm_deadline() -> Option<u64> {
    let real_deadline = {
        let timers = REAL_TIMERS.lock();
        let mut earliest: Option<u64> = None;
        for entry in timers.iter().filter(|entry| entry.pid != 0) {
            earliest =
                Some(earliest.map_or(entry.deadline_ns, |current| current.min(entry.deadline_ns)));
        }
        earliest
    };
    let deadline_ns = match (real_deadline, posix::next_deadline_ns()) {
        (Some(real), Some(posix)) => Some(real.min(posix)),
        (real, posix) => real.or(posix),
    }?;
    Some(tick_deadline_for(
        monotonic_nanos(),
        deadline_ns,
        timer::ticks(),
    ))
}

/// Clock families with different epoch handling; `None` means unsupported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockKind {
    /// Wall clock: boot RTC epoch plus monotonic uptime.
    Realtime,
    /// Uptime since boot, unaffected by the wall-clock epoch.
    Monotonic,
}

/// Resolve a supported clock selector.
pub fn clock_kind(clockid: i32) -> Option<ClockKind> {
    match clockid {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Some(ClockKind::Realtime),
        CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME
        | CLOCK_PROCESS_CPUTIME_ID
        | CLOCK_THREAD_CPUTIME_ID => Some(ClockKind::Monotonic),
        _ => None,
    }
}

/// Validate a `timespec` and convert it to nanoseconds.
pub fn timespec_to_nanos(timespec: Timespec) -> KernelResult<u64> {
    if timespec.tv_sec < 0 || !(0..NSEC_PER_SEC).contains(&timespec.tv_nsec) {
        return Err(KernelError::InvalidArgument);
    }
    let seconds = u64::try_from(timespec.tv_sec).map_err(|_| KernelError::InvalidArgument)?;
    let nanos = u64::try_from(timespec.tv_nsec).map_err(|_| KernelError::InvalidArgument)?;
    seconds
        .checked_mul(NANOS_PER_SEC)
        .and_then(|base| base.checked_add(nanos))
        .ok_or(KernelError::InvalidArgument)
}

/// Convert monotonic nanoseconds to a `timespec`, saturating at `i64::MAX`.
pub fn nanos_to_timespec(nanos: u64) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(nanos / NANOS_PER_SEC).unwrap_or(i64::MAX),
        tv_nsec: (nanos % NANOS_PER_SEC) as i64,
    }
}

/// Validate a `timeval` and convert it to nanoseconds.
pub fn timeval_to_nanos(value: Timeval) -> KernelResult<u64> {
    if value.tv_sec < 0 || !(0..USEC_PER_SEC).contains(&value.tv_usec) {
        return Err(KernelError::InvalidArgument);
    }
    let seconds = u64::try_from(value.tv_sec).map_err(|_| KernelError::InvalidArgument)?;
    let micros = u64::try_from(value.tv_usec).map_err(|_| KernelError::InvalidArgument)?;
    seconds
        .checked_mul(NANOS_PER_SEC)
        .and_then(|base| {
            micros
                .checked_mul(1_000)
                .and_then(|us| base.checked_add(us))
        })
        .ok_or(KernelError::InvalidArgument)
}

/// Convert nanoseconds to a `timeval` (microsecond resolution).
pub fn nanos_to_timeval(nanos: u64) -> Timeval {
    Timeval {
        tv_sec: i64::try_from(nanos / NANOS_PER_SEC).unwrap_or(i64::MAX),
        tv_usec: ((nanos % NANOS_PER_SEC) / 1_000) as i64,
    }
}

/// Current monotonic uptime truncated to whole seconds.
pub fn monotonic_seconds() -> i64 {
    i64::try_from(monotonic_nanos() / NANOS_PER_SEC).unwrap_or(i64::MAX)
}

/// Compute the current `timespec` for a supported clock.
pub fn nominal_timespec(clockid: i32) -> KernelResult<Timespec> {
    let Some(kind) = clock_kind(clockid) else {
        return Err(KernelError::InvalidArgument);
    };
    let nanos = monotonic_nanos();
    let seconds = nanos / NANOS_PER_SEC;
    let tv_nsec = (nanos % NANOS_PER_SEC) as i64;
    let tv_sec = match kind {
        ClockKind::Realtime => realtime_seconds(realtime_epoch(), seconds),
        ClockKind::Monotonic => i64::try_from(seconds).unwrap_or(i64::MAX),
    };
    Ok(Timespec { tv_sec, tv_nsec })
}

fn period_ns_for_hz(hz: u64) -> i64 {
    if hz == 0 {
        return i64::MAX;
    }
    let period = u128::from(NANOS_PER_SEC).div_ceil(u128::from(hz));
    i64::try_from(period).unwrap_or(i64::MAX).max(1)
}

/// Resolution reported by `clock_getres` for a supported clock.
pub fn clock_resolution_ns(clockid: i32, tsc_hz: Option<u64>) -> Option<i64> {
    clock_kind(clockid)?;
    if matches!(clockid, CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE) {
        return Some(1_000_000);
    }
    Some(match tsc_hz {
        Some(hz) if hz > 0 => period_ns_for_hz(hz),
        _ => period_ns_for_hz(TIMER_TICKS_PER_SEC.max(1)),
    })
}

/// Current PID used as the real-timer table key.
fn timer_pid() -> u64 {
    crate::process::current_pid()
}

fn write_struct<T>(ptr: u64, value: T) -> KernelResult<()> {
    crate::user_mem::write_user(ptr, value)
}

/// `getitimer(which, curr)`: report the remaining `ITIMER_REAL` time.
pub fn sys_getitimer(which: u64, ptr: u64) -> KernelResult<()> {
    if which != ITIMER_REAL {
        return Err(KernelError::InvalidArgument);
    }
    let now_ns = monotonic_nanos();
    let (remaining, interval) = real_timer_state(timer_pid(), now_ns).unwrap_or((0, 0));
    write_struct(
        ptr,
        Itimerval {
            it_interval: nanos_to_timeval(interval),
            it_value: nanos_to_timeval(remaining),
        },
    )
}

/// `setitimer(which, new, old)`: arm, rearm or disarm `ITIMER_REAL`.
pub fn sys_setitimer(which: u64, new_ptr: u64, old_ptr: u64) -> KernelResult<()> {
    if which != ITIMER_REAL {
        return Err(KernelError::InvalidArgument);
    }
    if new_ptr == 0 {
        return Err(KernelError::Fault);
    }
    let request = crate::user_mem::read_user::<Itimerval>(new_ptr)?;
    let value_ns = timeval_to_nanos(request.it_value)?;
    let interval_ns = timeval_to_nanos(request.it_interval)?;
    if old_ptr != 0 && crate::user_mem::user_slice_mut(old_ptr, size_of::<Itimerval>()).is_none() {
        return Err(KernelError::Fault);
    }
    if value_ns != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    let pid = timer_pid();
    let now_ns = monotonic_nanos();
    let (old_remaining, old_interval) = real_timer_state(pid, now_ns).unwrap_or((0, 0));
    set_real_timer(pid, now_ns, value_ns, interval_ns);
    if old_ptr != 0 {
        write_struct(
            old_ptr,
            Itimerval {
                it_interval: nanos_to_timeval(old_interval),
                it_value: nanos_to_timeval(old_remaining),
            },
        )?;
    }
    Ok(())
}

/// `alarm(seconds)`: set the one-shot `ITIMER_REAL` and return previous seconds.
pub fn sys_alarm(seconds: u64) -> KernelResult<i64> {
    let seconds = u64::from(seconds as u32);
    let pid = timer_pid();
    let now_ns = monotonic_nanos();
    let previous = real_timer_state(pid, now_ns)
        .map(|(remaining, _)| remaining.div_ceil(NANOS_PER_SEC))
        .unwrap_or(0);
    if seconds != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    set_real_timer(pid, now_ns, seconds.saturating_mul(NANOS_PER_SEC), 0);
    Ok(i64::try_from(previous).unwrap_or(i64::MAX))
}

/// Nanoseconds of `clockid` at monotonic `now_ns`.
pub fn clock_now_nanos(kind: ClockKind, now_ns: u64) -> u64 {
    match kind {
        ClockKind::Monotonic => now_ns,
        ClockKind::Realtime => {
            let seconds = now_ns / NANOS_PER_SEC;
            let nanos = now_ns % NANOS_PER_SEC;
            let wall = realtime_seconds(realtime_epoch(), seconds).max(0) as u64;
            wall.saturating_mul(NANOS_PER_SEC).saturating_add(nanos)
        }
    }
}

/// Convert an absolute clock value into a monotonic nanosecond deadline.
pub fn absolute_deadline(now_ns: u64, now_clock_ns: u64, target_ns: u64) -> Option<u64> {
    if target_ns <= now_clock_ns {
        return None;
    }
    Some(now_ns.saturating_add(target_ns - now_clock_ns))
}

/// Re-export POSIX timer syscalls for the ABI adapter.
pub use posix::{
    sys_timer_create, sys_timer_delete, sys_timer_getoverrun, sys_timer_gettime, sys_timer_settime,
};
