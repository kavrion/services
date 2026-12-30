//! POSIX per-process timers backed by neutral nanosecond state.
//!
//! The ABI personality owns the user timer structure layout and its
//! marshalling; this module allocates, updates and expires timers and reports
//! neutral nanosecond remaining values and intervals.

use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_core::arch::monotonic_nanos;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::fd::QueuedSiginfo;
use crate::signals::{SignalOrigin, TimerCreateRequest, TimerNotification, valid_signal};

use super::{absolute_deadline, calibrate_nanos_per_tick, clock_kind, clock_now_nanos};

/// Maximum number of live POSIX timers across the kernel.
const MAX_POSIX_TIMERS: usize = 64;

#[derive(Clone, Copy)]
struct PosixTimer {
    used: bool,
    id: i32,
    owner_tgid: u64,
    clockid: i32,
    notification: TimerNotification,
    value: u64,
    deadline_ns: u64,
    interval_ns: u64,
    armed: bool,
    overrun: u32,
}

const EMPTY_TIMER: PosixTimer = PosixTimer {
    used: false,
    id: 0,
    owner_tgid: 0,
    clockid: 0,
    notification: TimerNotification::None,
    value: 0,
    deadline_ns: 0,
    interval_ns: 0,
    armed: false,
    overrun: 0,
};

struct TimerTable {
    entries: [PosixTimer; MAX_POSIX_TIMERS],
    next_id: i32,
}

const EMPTY_TABLE: TimerTable = TimerTable {
    entries: [EMPTY_TIMER; MAX_POSIX_TIMERS],
    next_id: 0,
};

static TIMERS: SpinLock<TimerTable> = SpinLock::new(EMPTY_TABLE);
static ARMED_TIMERS: AtomicUsize = AtomicUsize::new(0);

fn publish_armed_timers(table: &TimerTable) {
    let armed = table
        .entries
        .iter()
        .filter(|entry| entry.used && entry.armed)
        .count();
    ARMED_TIMERS.store(armed, Ordering::Release);
}

pub(super) fn has_armed_timers() -> bool {
    ARMED_TIMERS.load(Ordering::Acquire) != 0
}

struct FiredTimer {
    id: i32,
    owner_tgid: u64,
    notification: TimerNotification,
    value: u64,
    overrun: u32,
}

fn current_owner() -> u64 {
    crate::process::current_tgid()
}

fn validate_signal(signal: u64) -> KernelResult<u64> {
    if valid_signal(signal) {
        Ok(signal)
    } else {
        Err(KernelError::InvalidArgument)
    }
}

fn prune_dead_timers() {
    let mut candidates = [(0i32, 0u64); MAX_POSIX_TIMERS];
    let mut count = 0usize;
    {
        let table = TIMERS.lock();
        for entry in table.entries.iter().filter(|entry| entry.used) {
            if count < candidates.len() {
                candidates[count] = (entry.id, entry.owner_tgid);
                count += 1;
            }
        }
    }
    for (id, owner) in candidates.iter().take(count) {
        if crate::process::process_info(*owner).is_some() {
            continue;
        }
        let mut table = TIMERS.lock();
        let mut removed_armed = false;
        for entry in &mut table.entries {
            if entry.used && entry.id == *id && entry.owner_tgid == *owner {
                removed_armed |= entry.armed;
                *entry = EMPTY_TIMER;
            }
        }
        if removed_armed {
            publish_armed_timers(&table);
        }
    }
}

fn allocate_timer(table: &mut TimerTable) -> Option<(usize, i32)> {
    let slot = table.entries.iter().position(|entry| !entry.used)?;
    loop {
        let id = table.next_id;
        table.next_id = if id == i32::MAX { 0 } else { id + 1 };
        if !table
            .entries
            .iter()
            .any(|entry| entry.used && entry.id == id)
        {
            return Some((slot, id));
        }
    }
}

fn timer_deadline(clockid: i32, now_ns: u64, value_ns: u64, absolute: bool) -> KernelResult<u64> {
    if !absolute {
        return Ok(now_ns.saturating_add(value_ns));
    }
    let kind = clock_kind(clockid).ok_or(KernelError::InvalidArgument)?;
    let now_clock_ns = clock_now_nanos(kind, now_ns);
    Ok(absolute_deadline(now_ns, now_clock_ns, value_ns).unwrap_or(now_ns))
}

/// Remaining values returned when a POSIX timer is re-armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerUpdate {
    /// Remaining nanoseconds before the update.
    pub old_value_ns: u64,
    /// Interval nanoseconds before the update.
    pub old_interval_ns: u64,
}

/// Create a POSIX timer from a neutral decoded request.
pub fn create_timer(request: TimerCreateRequest) -> KernelResult<i32> {
    let clockid = request.clockid as i32;
    if clock_kind(clockid).is_none() {
        return Err(KernelError::InvalidArgument);
    }
    let _ = calibrate_nanos_per_tick();
    let owner = current_owner();
    match request.notification {
        TimerNotification::Signal { signal } => {
            validate_signal(signal)?;
        }
        TimerNotification::None => {}
        TimerNotification::Thread { .. } => return Err(KernelError::InvalidArgument),
        TimerNotification::ThreadId { signal, tid } => {
            validate_signal(signal)?;
            if tid <= 0 {
                return Err(KernelError::InvalidArgument);
            }
            if crate::process::tgkill(owner as i64, i64::from(tid), 0).is_err() {
                return Err(KernelError::InvalidArgument);
            }
        }
    }
    prune_dead_timers();
    let mut table = TIMERS.lock();
    let Some((slot, id)) = allocate_timer(&mut table) else {
        return Err(KernelError::WouldBlock);
    };
    table.entries[slot] = PosixTimer {
        used: true,
        id,
        owner_tgid: owner,
        clockid,
        notification: request.notification,
        value: request.value,
        deadline_ns: 0,
        interval_ns: 0,
        armed: false,
        overrun: 0,
    };
    publish_armed_timers(&table);
    Ok(id)
}

/// Arm, rearm or disarm a POSIX timer with nanosecond values.
pub fn set_timer_time(
    timer_id: i32,
    absolute: bool,
    value_ns: u64,
    interval_ns: u64,
) -> KernelResult<TimerUpdate> {
    let owner = current_owner();
    let now_ns = monotonic_nanos();
    let (old_value, old_interval, fire_now) = {
        let mut table = TIMERS.lock();
        let Some(timer) = table
            .entries
            .iter_mut()
            .find(|entry| entry.used && entry.id == timer_id && entry.owner_tgid == owner)
        else {
            return Err(KernelError::InvalidArgument);
        };
        let old_value = if timer.armed {
            timer.deadline_ns.saturating_sub(now_ns)
        } else {
            0
        };
        let old_interval = timer.interval_ns;
        let deadline_ns = if value_ns == 0 {
            0
        } else {
            timer_deadline(timer.clockid, now_ns, value_ns, absolute)?
        };
        timer.interval_ns = interval_ns;
        timer.armed = value_ns != 0;
        timer.deadline_ns = deadline_ns;
        timer.overrun = 0;
        let fire_now = timer.armed && deadline_ns <= now_ns;
        publish_armed_timers(&table);
        (old_value, old_interval, fire_now)
    };
    if fire_now {
        expire_timers(now_ns);
    } else if value_ns != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    Ok(TimerUpdate {
        old_value_ns: old_value,
        old_interval_ns: old_interval,
    })
}

/// Remaining nanoseconds and interval of one POSIX timer.
pub fn timer_time(timer_id: i32) -> KernelResult<(u64, u64)> {
    let owner = current_owner();
    let now_ns = monotonic_nanos();
    let table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter()
        .find(|entry| entry.used && entry.id == timer_id && entry.owner_tgid == owner)
    else {
        return Err(KernelError::InvalidArgument);
    };
    let value_ns = if timer.armed {
        timer.deadline_ns.saturating_sub(now_ns)
    } else {
        0
    };
    Ok((value_ns, timer.interval_ns))
}

/// Overrun count of one POSIX timer.
pub fn timer_overrun(timer_id: i32) -> KernelResult<i32> {
    let owner = current_owner();
    let table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter()
        .find(|entry| entry.used && entry.id == timer_id && entry.owner_tgid == owner)
    else {
        return Err(KernelError::InvalidArgument);
    };
    Ok(timer.overrun as i32)
}

/// Delete one POSIX timer.
pub fn delete_timer(timer_id: i32) -> KernelResult<()> {
    let owner = current_owner();
    let mut table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter_mut()
        .find(|entry| entry.used && entry.id == timer_id && entry.owner_tgid == owner)
    else {
        return Err(KernelError::InvalidArgument);
    };
    *timer = EMPTY_TIMER;
    publish_armed_timers(&table);
    Ok(())
}

/// Earliest armed POSIX timer deadline in monotonic nanoseconds.
pub(super) fn next_deadline_ns() -> Option<u64> {
    if !has_armed_timers() {
        return None;
    }
    let table = TIMERS.lock();
    table
        .entries
        .iter()
        .filter(|entry| entry.used && entry.armed)
        .map(|entry| entry.deadline_ns)
        .min()
}

fn deliver(event: FiredTimer, slot: usize) {
    let (signal, target_tid) = match event.notification {
        TimerNotification::None => return,
        TimerNotification::Signal { signal } => (signal, None),
        TimerNotification::ThreadId { signal, tid } => (signal, Some(tid)),
        TimerNotification::Thread { .. } => return,
    };
    if !valid_signal(signal) {
        return;
    }
    crate::fd::store_queued_siginfo(
        slot,
        signal,
        QueuedSiginfo {
            origin: SignalOrigin::Timer,
            pid: event.id as u32,
            uid: event.overrun,
            value: event.value,
        },
    );
    crate::fd::notify_signalfd_signal(slot, signal);
    let result = if let Some(tid) = target_tid {
        crate::process::tgkill(event.owner_tgid as i64, i64::from(tid), signal)
    } else {
        crate::process::send_signal(event.owner_tgid as i64, signal)
    };
    let _ = result;
    crate::process::wake_poll_waiters();
}

/// Fire every POSIX timer expired at `now_ns`.
pub(super) fn expire_timers(now_ns: u64) {
    if !has_armed_timers() {
        return;
    }
    loop {
        let event = {
            let mut table = TIMERS.lock();
            let Some(timer) = table
                .entries
                .iter_mut()
                .find(|entry| entry.used && entry.armed && entry.deadline_ns <= now_ns)
            else {
                break;
            };
            let behind = now_ns.saturating_sub(timer.deadline_ns);
            let missed = behind.checked_div(timer.interval_ns).unwrap_or(0);
            let missed_u32 = u32::try_from(missed).unwrap_or(u32::MAX);
            timer.overrun = timer.overrun.saturating_add(missed_u32);
            let event = FiredTimer {
                id: timer.id,
                owner_tgid: timer.owner_tgid,
                notification: timer.notification,
                value: timer.value,
                overrun: timer.overrun,
            };
            if timer.interval_ns == 0 {
                timer.armed = false;
                timer.deadline_ns = 0;
            } else {
                let steps = missed.saturating_add(1);
                let advance = timer.interval_ns.saturating_mul(steps);
                timer.deadline_ns = timer.deadline_ns.saturating_add(advance);
                if timer.deadline_ns <= now_ns {
                    timer.deadline_ns = now_ns.saturating_add(timer.interval_ns);
                }
            }
            publish_armed_timers(&table);
            event
        };
        let Some(info) = crate::process::process_info(event.owner_tgid) else {
            let mut table = TIMERS.lock();
            let mut removed_armed = false;
            for entry in &mut table.entries {
                if entry.used && entry.id == event.id && entry.owner_tgid == event.owner_tgid {
                    removed_armed |= entry.armed;
                    *entry = EMPTY_TIMER;
                }
            }
            if removed_armed {
                publish_armed_timers(&table);
            }
            continue;
        };
        deliver(event, info.slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavrion_abi::types::CLOCK_MONOTONIC;

    #[test]
    fn armed_count_tracks_arm_disarm_and_delete() {
        let id = create_timer(TimerCreateRequest {
            clockid: CLOCK_MONOTONIC as u64,
            value: 0,
            notification: TimerNotification::None,
        })
        .unwrap();
        assert!(!has_armed_timers());
        let update = set_timer_time(id, false, 1_000_000_000, 0).unwrap();
        assert_eq!(update.old_value_ns, 0);
        assert!(has_armed_timers());
        assert_eq!(ARMED_TIMERS.load(Ordering::Acquire), 1);
        let (value, interval) = timer_time(id).unwrap();
        assert!(value > 0 && value <= 1_000_000_000);
        assert_eq!(interval, 0);

        set_timer_time(id, false, 0, 0).unwrap();
        assert!(!has_armed_timers());
        assert_eq!(ARMED_TIMERS.load(Ordering::Acquire), 0);

        set_timer_time(id, false, 1_000_000_000, 2_000_000_000).unwrap();
        assert!(has_armed_timers());
        delete_timer(id).unwrap();
        assert!(!has_armed_timers());
        assert_eq!(ARMED_TIMERS.load(Ordering::Acquire), 0);
    }
}
