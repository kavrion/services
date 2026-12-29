//! POSIX per-process timers (`timer_create`, `timer_settime`, `timer_gettime`,
//! `timer_getoverrun` and `timer_delete`).

use kavrion_abi::types::Itimerspec;
use kernel_core::arch::monotonic_nanos;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::fd::QueuedSiginfo;
use crate::signals::{SIGNAL_CODE_TIMER, TimerCreateRequest, TimerNotification, valid_signal};
use crate::user_mem::{user_slice_mut, write_user};

use super::{
    absolute_deadline, calibrate_nanos_per_tick, clock_kind, clock_now_nanos, nanos_to_timespec,
    timespec_to_nanos,
};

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

fn decode_timer_id(value: u64) -> KernelResult<i32> {
    let id = value as u32 as i32;
    if id < 0 {
        Err(KernelError::InvalidArgument)
    } else {
        Ok(id)
    }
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
        for entry in &mut table.entries {
            if entry.used && entry.id == *id && entry.owner_tgid == *owner {
                *entry = EMPTY_TIMER;
            }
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

fn write_struct<T>(ptr: u64, value: T) -> KernelResult<()> {
    write_user(ptr, value)
}

/// Create a POSIX timer from a neutral decoded request.
pub fn sys_timer_create(request: TimerCreateRequest, timerid_ptr: u64) -> KernelResult<()> {
    let clockid = request.clockid as i32;
    if clock_kind(clockid).is_none() {
        return Err(KernelError::InvalidArgument);
    }
    let _ = calibrate_nanos_per_tick();
    if user_slice_mut(timerid_ptr, core::mem::size_of::<i32>()).is_none() {
        return Err(KernelError::Fault);
    }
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
    let timer_id = {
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
        id
    };
    if let Err(error) = write_struct(timerid_ptr, timer_id) {
        let mut table = TIMERS.lock();
        for entry in &mut table.entries {
            if entry.used && entry.id == timer_id && entry.owner_tgid == owner {
                *entry = EMPTY_TIMER;
            }
        }
        return Err(error);
    }
    Ok(())
}

/// `timer_settime(timerid, absolute, new, old)`.
pub fn sys_timer_settime(
    timerid: u64,
    absolute: bool,
    new_ptr: u64,
    old_ptr: u64,
) -> KernelResult<()> {
    let id = decode_timer_id(timerid)?;
    if new_ptr == 0 {
        return Err(KernelError::Fault);
    }
    let new = crate::user_mem::read_user::<Itimerspec>(new_ptr)?;
    let value_ns = timespec_to_nanos(new.it_value)?;
    let interval_ns = timespec_to_nanos(new.it_interval)?;
    if old_ptr != 0 && user_slice_mut(old_ptr, core::mem::size_of::<Itimerspec>()).is_none() {
        return Err(KernelError::Fault);
    }
    let owner = current_owner();
    let now_ns = monotonic_nanos();
    let (old_value, old_interval, fire_now) = {
        let mut table = TIMERS.lock();
        let Some(timer) = table
            .entries
            .iter_mut()
            .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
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
        (old_value, old_interval, fire_now)
    };
    if old_ptr != 0 {
        write_struct(
            old_ptr,
            Itimerspec {
                it_interval: nanos_to_timespec(old_interval),
                it_value: nanos_to_timespec(old_value),
            },
        )?;
    }
    if fire_now {
        expire_timers(now_ns);
    } else if value_ns != 0 {
        let _ = calibrate_nanos_per_tick();
    }
    Ok(())
}

/// `timer_gettime(timerid, curr)`.
pub fn sys_timer_gettime(timerid: u64, curr_ptr: u64) -> KernelResult<()> {
    let id = decode_timer_id(timerid)?;
    let owner = current_owner();
    let now_ns = monotonic_nanos();
    let (value_ns, interval_ns) = {
        let table = TIMERS.lock();
        let Some(timer) = table
            .entries
            .iter()
            .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
        else {
            return Err(KernelError::InvalidArgument);
        };
        let value_ns = if timer.armed {
            timer.deadline_ns.saturating_sub(now_ns)
        } else {
            0
        };
        (value_ns, timer.interval_ns)
    };
    write_struct(
        curr_ptr,
        Itimerspec {
            it_interval: nanos_to_timespec(interval_ns),
            it_value: nanos_to_timespec(value_ns),
        },
    )
}

/// `timer_getoverrun(timerid)`.
pub fn sys_timer_getoverrun(timerid: u64) -> KernelResult<i32> {
    let id = decode_timer_id(timerid)?;
    let owner = current_owner();
    let table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter()
        .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
    else {
        return Err(KernelError::InvalidArgument);
    };
    Ok(timer.overrun as i32)
}

/// `timer_delete(timerid)`.
pub fn sys_timer_delete(timerid: u64) -> KernelResult<()> {
    let id = decode_timer_id(timerid)?;
    let owner = current_owner();
    let mut table = TIMERS.lock();
    let Some(timer) = table
        .entries
        .iter_mut()
        .find(|entry| entry.used && entry.id == id && entry.owner_tgid == owner)
    else {
        return Err(KernelError::InvalidArgument);
    };
    *timer = EMPTY_TIMER;
    Ok(())
}

/// Earliest armed POSIX timer deadline in monotonic nanoseconds.
pub(super) fn next_deadline_ns() -> Option<u64> {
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
            code: SIGNAL_CODE_TIMER,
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
            event
        };
        let Some(info) = crate::process::process_info(event.owner_tgid) else {
            let mut table = TIMERS.lock();
            for entry in &mut table.entries {
                if entry.used && entry.id == event.id && entry.owner_tgid == event.owner_tgid {
                    *entry = EMPTY_TIMER;
                }
            }
            continue;
        };
        deliver(event, info.slot);
    }
}
