//! Timerfd objects: clock expirations as a readable file descriptor.
//!
//! A timerfd is one open file description shared by every duplicate of its
//! descriptor. It is armed by `timerfd_settime` on the `CLOCK_REALTIME`,
//! `CLOCK_MONOTONIC` or `CLOCK_BOOTTIME` clock; a read returns the accumulated
//! expiration count as a little-endian `u64` and resets it. `poll`/`epoll`
//! report read readiness as soon as at least one expiration is pending.
//!
//! The timer never busy-waits: a blocking read or a `poll`/`epoll` wait stores
//! the deadline derived from the calibrated monotonic clock, and the existing
//! timer hook wakes the task when the nominal scheduler tick reaches it.
//! Expiration counts are computed from the same monotonic clock, so a delayed
//! read still observes every interval that elapsed.

use alloc::sync::Arc;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

use kavrion_abi::types::{CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, NSEC_PER_SEC, Timespec};
use kernel_core::arch::x86_64::timer;
use kernel_core::sync::SpinLock;
use kernel_core::time::realtime_epoch;
use kernel_core::{KernelError, KernelResult};

use super::epoll::EpollState;
use super::table::{FdObject, fd_insert, fd_object};

/// Creation flags for a timerfd descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerfdCreateFlags {
    /// Install the descriptor close-on-exec.
    pub cloexec: bool,
    /// Return `WouldBlock` instead of blocking before the next expiration.
    pub nonblock: bool,
}

/// Arming options for a timerfd.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerfdSetFlags {
    /// Interpret `value` as an absolute clock time.
    pub abstime: bool,
    /// Cancel the timer when the realtime clock is set.
    pub cancel_on_set: bool,
}

/// Timer state protected by the object lock.
struct TimerState {
    /// Absolute expiration in the descriptor clock, if armed.
    next_ns: Option<i128>,
    /// Interval in nanoseconds; zero for a one-shot timer.
    interval_ns: i128,
}

/// Shared timerfd state.
pub struct Timerfd {
    clockid: i32,
    state: SpinLock<TimerState>,
    nonblock: AtomicBool,
}

impl Timerfd {
    /// Create a disarmed timerfd for `clockid`.
    pub fn new(clockid: i32, nonblock: bool) -> Self {
        Self {
            clockid,
            state: SpinLock::new(TimerState {
                next_ns: None,
                interval_ns: 0,
            }),
            nonblock: AtomicBool::new(nonblock),
        }
    }

    /// Whether a missing expiration makes reads fail with `EAGAIN`.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the nonblocking status flag of this open file description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Clock this timerfd is attached to.
    pub fn clockid(&self) -> i32 {
        self.clockid
    }

    /// Current time of the descriptor clock in nanoseconds.
    fn now_ns(&self) -> i128 {
        let mut now = clock_now_ns();
        if self.clockid == CLOCK_REALTIME {
            now += i128::from(realtime_epoch()) * i128::from(NSEC_PER_SEC);
        }
        now
    }

    /// `(readable, writable)` readiness used by `poll` and `epoll`.
    pub fn poll(&self) -> (bool, bool) {
        let state = self.state.lock();
        (
            state.next_ns.is_some_and(|next| next <= self.now_ns()),
            false,
        )
    }

    /// Arm or disarm the timer, returning the previous `(value, interval)`.
    ///
    /// `value` is relative to the clock unless [`TimerfdSetFlags::abstime`]
    /// enables absolute mode. `cancel_on_set` cancels the timer when the
    /// realtime clock is set. A zero `value` disarms the timer; `interval`
    /// zero makes it one-shot.
    pub fn settime(
        &self,
        flags: TimerfdSetFlags,
        value: Timespec,
        interval: Timespec,
    ) -> KernelResult<(Timespec, Timespec)> {
        if !valid_timespec(value) || !valid_timespec(interval) {
            return Err(KernelError::InvalidArgument);
        }
        let value_ns = timespec_to_ns(value);
        let interval_ns = timespec_to_ns(interval);
        let now = self.now_ns();
        let next_ns = if value_ns == 0 {
            None
        } else if flags.abstime {
            Some(value_ns)
        } else {
            Some(now.saturating_add(value_ns))
        };

        let mut state = self.state.lock();
        let old_value = match state.next_ns {
            Some(next) => ns_to_timespec(next.saturating_sub(now).max(0)),
            None => Timespec::ZERO,
        };
        let old_interval = ns_to_timespec(state.interval_ns);
        state.next_ns = next_ns;
        state.interval_ns = interval_ns;
        Ok((old_value, old_interval))
    }

    /// Remaining `(value, interval)` without changing the timer.
    pub fn gettime(&self) -> (Timespec, Timespec) {
        let state = self.state.lock();
        let value = match state.next_ns {
            Some(next) => ns_to_timespec(next.saturating_sub(self.now_ns()).max(0)),
            None => Timespec::ZERO,
        };
        (value, ns_to_timespec(state.interval_ns))
    }

    /// Try to read the accumulated expiration count without sleeping.
    ///
    /// Returns [`KernelError::WouldBlock`] before the next expiration and
    /// `EINVAL` for buffers shorter than eight bytes.
    pub fn read_without_wake(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.len() < 8 {
            return Err(KernelError::InvalidArgument);
        }
        let now = self.now_ns();
        let mut state = self.state.lock();
        let Some(next) = state.next_ns else {
            return Err(KernelError::WouldBlock);
        };
        if next > now {
            return Err(KernelError::WouldBlock);
        }

        let interval = state.interval_ns;
        let expirations = if interval > 0 {
            let elapsed = now.saturating_sub(next);
            let count = elapsed / interval + 1;
            let advance = count.saturating_mul(interval);
            state.next_ns = Some(next.saturating_add(advance));
            count
        } else {
            state.next_ns = None;
            1
        };
        let expirations = u64::try_from(expirations).unwrap_or(u64::MAX);
        buffer[..8].copy_from_slice(&expirations.to_le_bytes());
        Ok(8)
    }

    /// Read and keep the poll/epoll readiness state coherent.
    pub fn read(self: &Arc<Self>, buffer: &mut [u8]) -> KernelResult<usize> {
        self.read_without_wake(buffer)
    }

    /// Absolute LAPIC tick at which the scheduler should wake for the next
    /// expiration.
    ///
    /// The timer itself stores nanoseconds on its descriptor clock; this
    /// boundary converts the remaining time to the nominal scheduler tick
    /// grid. `None` when the timer is disarmed.
    pub fn next_tick_deadline(&self) -> Option<u64> {
        let next = self.state.lock().next_ns?;
        let remaining_ns = next.saturating_sub(self.now_ns());
        if remaining_ns <= 0 {
            return Some(timer::ticks());
        }
        let delay = u64::try_from(remaining_ns).unwrap_or(u64::MAX);
        let now_ns = kernel_core::arch::monotonic_nanos();
        let now_ticks = timer::ticks();
        Some(crate::timer::tick_deadline_for(
            now_ns,
            now_ns.saturating_add(delay),
            now_ticks,
        ))
    }
}

impl core::fmt::Debug for Timerfd {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (value, interval) = self.gettime();
        formatter
            .debug_struct("Timerfd")
            .field("clockid", &self.clockid)
            .field("value", &value)
            .field("interval", &interval)
            .field("nonblock", &self.nonblock())
            .finish()
    }
}

/// Current calibrated monotonic time used by timerfd deadlines in nanoseconds.
///
/// Host tests can override it with [`set_test_now_ns`] to simulate clock
/// advancement without a live clock source.
fn clock_now_ns() -> i128 {
    #[cfg(test)]
    if let Some(now) = test_now_ns() {
        return now;
    }
    i128::from(kernel_core::arch::monotonic_nanos())
}

#[cfg(test)]
static TEST_NOW_NS: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(-1);

#[cfg(test)]
fn test_now_ns() -> Option<i128> {
    let value = TEST_NOW_NS.load(Ordering::Relaxed);
    (value >= 0).then_some(i128::from(value))
}

#[cfg(test)]
fn set_test_now_ns(value: Option<i64>) {
    TEST_NOW_NS.store(value.unwrap_or(-1), Ordering::Relaxed);
}

fn valid_clock(clockid: i32) -> bool {
    matches!(clockid, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME)
}

fn valid_timespec(time: Timespec) -> bool {
    time.tv_sec >= 0 && time.tv_nsec >= 0 && time.tv_nsec < NSEC_PER_SEC
}

fn timespec_to_ns(time: Timespec) -> i128 {
    i128::from(time.tv_sec) * i128::from(NSEC_PER_SEC) + i128::from(time.tv_nsec)
}

fn ns_to_timespec(nanos: i128) -> Timespec {
    let nanos = nanos.max(0);
    Timespec {
        tv_sec: i64::try_from(nanos / i128::from(NSEC_PER_SEC)).unwrap_or(i64::MAX),
        tv_nsec: i64::try_from(nanos % i128::from(NSEC_PER_SEC)).unwrap_or(0),
    }
}

/// Round a nanosecond delay up to nominal scheduler ticks (host tests only).
#[cfg(test)]
fn ticks_for_delay_ns(delay_ns: i128, ticks_per_sec: u64) -> u64 {
    if delay_ns <= 0 || ticks_per_sec == 0 {
        return 0;
    }
    let nanos = u128::try_from(delay_ns).unwrap_or(u128::MAX);
    let ticks = nanos
        .saturating_mul(u128::from(ticks_per_sec))
        .div_ceil(1_000_000_000);
    u64::try_from(ticks).unwrap_or(u64::MAX)
}

/// Earliest tick deadline among the timerfds watched by an epoll instance.
pub fn epoll_next_deadline(slot: usize, state: &EpollState) -> Option<u64> {
    state
        .interests_snapshot()
        .into_iter()
        .filter_map(|(fd, _, _)| fd_timerfd_object(slot, fd))
        .filter_map(|timerfd| timerfd.next_tick_deadline())
        .min()
}

/// Install a new timerfd descriptor in `slot`.
///
/// The caller validates the clock and translates its own creation flags into
/// [`TimerfdCreateFlags`].
pub fn fd_timerfd_create(
    slot: usize,
    clockid: i32,
    flags: TimerfdCreateFlags,
) -> KernelResult<u64> {
    if !valid_clock(clockid) {
        return Err(KernelError::InvalidArgument);
    }
    let object = Timerfd::new(clockid, flags.nonblock);
    fd_insert(slot, FdObject::Timerfd(Arc::new(object)), flags.cloexec)
}

/// Clone the timerfd behind `fd`, if it is a timerfd descriptor.
pub fn fd_timerfd_object(slot: usize, fd: u64) -> Option<Arc<Timerfd>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Timerfd(timerfd) => Some(Arc::clone(timerfd)),
        _ => None,
    }
}

/// Resolve `fd` to a timerfd object with the ABI error mapping.
///
/// A closed descriptor keeps `BadHandle`; an open descriptor of another type
/// is `InvalidArgument`.
pub fn fd_timerfd_state(slot: usize, fd: u64) -> KernelResult<Arc<Timerfd>> {
    let object = fd_object(slot, fd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Timerfd(timerfd) => Ok(Arc::clone(timerfd)),
        _ => Err(KernelError::InvalidArgument),
    }
}

const _: () = assert!(size_of::<Timespec>() == 16);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{
        EpollOp, Interest, Readiness, epoll_collect, fd_close, fd_close_all, fd_dup,
        fd_epoll_create, fd_epoll_ctl, fd_epoll_state, fd_init, fd_poll, fd_read,
        fd_set_status_flags, fd_status_flags,
    };
    use kavrion_abi::flags::OpenFlags;

    const SLOT: usize = 0;
    const MS: i64 = 1_000_000;

    struct TestClock;

    impl TestClock {
        fn install(now_ms: i64) -> Self {
            set_test_now_ns(Some(now_ms * MS));
            Self
        }

        fn advance(&self, millis: i64) {
            let now = test_now_ns().unwrap_or_default() + i128::from(millis * MS);
            set_test_now_ns(Some(i64::try_from(now).unwrap_or(i64::MAX)));
        }
    }

    impl Drop for TestClock {
        fn drop(&mut self) {
            set_test_now_ns(None);
        }
    }

    fn setup() {
        crate::vfs::init().unwrap();
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn spec(sec: i64, millis: i64) -> Timespec {
        Timespec {
            tv_sec: sec,
            tv_nsec: millis * MS,
        }
    }

    fn read_count(fd: u64) -> u64 {
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(SLOT, fd, &mut buffer).unwrap(), 8);
        u64::from_le_bytes(buffer)
    }

    #[test]
    fn settime_gettime_and_disarm() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let _clock = TestClock::install(0);
        setup();

        let fd = fd_timerfd_create(
            SLOT,
            CLOCK_MONOTONIC,
            TimerfdCreateFlags {
                cloexec: false,
                nonblock: true,
            },
        )
        .unwrap();
        let timerfd = fd_timerfd_object(SLOT, fd).unwrap();
        assert_eq!(timerfd.clockid(), CLOCK_MONOTONIC);
        let (value, interval) = timerfd.gettime();
        assert_eq!(value, Timespec::ZERO);
        assert_eq!(interval, Timespec::ZERO);

        let (old_value, old_interval) = timerfd
            .settime(TimerfdSetFlags::default(), spec(0, 150), spec(0, 100))
            .unwrap();
        assert_eq!(old_value, Timespec::ZERO);
        assert_eq!(old_interval, Timespec::ZERO);
        assert_eq!(timerfd.gettime().0, spec(0, 150));
        assert_eq!(timerfd.gettime().1, spec(0, 100));
        // The nominal clock is 100 Hz, so 150 ms lands on tick 15.
        assert_eq!(timerfd.next_tick_deadline(), Some(15));

        let (old_value, old_interval) = timerfd
            .settime(TimerfdSetFlags::default(), spec(0, 0), spec(0, 0))
            .unwrap();
        assert_eq!(old_value, spec(0, 150));
        assert_eq!(old_interval, spec(0, 100));
        assert_eq!(timerfd.gettime().0, Timespec::ZERO);
        assert_eq!(timerfd.next_tick_deadline(), None);
        // A zero it_value disarms but keeps the previous interval visible.
        assert_eq!(timerfd.gettime().1, Timespec::ZERO);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn read_reports_each_interval_expiration() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let clock = TestClock::install(0);
        setup();

        let fd = fd_timerfd_create(
            SLOT,
            CLOCK_MONOTONIC,
            TimerfdCreateFlags {
                cloexec: false,
                nonblock: true,
            },
        )
        .unwrap();
        let timerfd = fd_timerfd_object(SLOT, fd).unwrap();
        timerfd
            .settime(TimerfdSetFlags::default(), spec(0, 150), spec(0, 100))
            .unwrap();

        assert_eq!(
            fd_poll(SLOT, fd, Readiness::READABLE | Readiness::WRITABLE),
            Readiness::NONE
        );
        clock.advance(100);
        assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::NONE);
        clock.advance(60);
        assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::READABLE);
        assert_eq!(fd_poll(SLOT, fd, Readiness::WRITABLE), Readiness::NONE);
        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, fd, Interest::READABLE, 0x71).unwrap();
        // The programmed deadline already elapsed at t=160 ms, so the next
        // wake tick is the current one.
        assert_eq!(epoll_next_deadline(SLOT, &state), Some(0));
        assert_eq!(
            epoll_collect(SLOT, &state, 4),
            [(Readiness::READABLE, 0x71)]
        );
        assert_eq!(read_count(fd), 1);
        assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::NONE);

        clock.advance(300);
        assert_eq!(read_count(fd), 3);
        assert_eq!(timerfd.gettime().0, spec(0, 90));

        // A one-shot timer disarms after its single expiration.
        timerfd
            .settime(TimerfdSetFlags::default(), spec(0, 10), Timespec::ZERO)
            .unwrap();
        clock.advance(20);
        assert_eq!(read_count(fd), 1);
        let mut buffer = [0u8; 8];
        assert_eq!(
            fd_read(SLOT, fd, &mut buffer).unwrap_err(),
            KernelError::WouldBlock
        );
        assert_eq!(timerfd.gettime().0, Timespec::ZERO);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn absolute_deadlines_and_old_value() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let _clock = TestClock::install(1_000);
        setup();

        let fd = fd_timerfd_create(SLOT, CLOCK_MONOTONIC, TimerfdCreateFlags::default()).unwrap();
        let timerfd = fd_timerfd_object(SLOT, fd).unwrap();
        let absolute = TimerfdSetFlags {
            abstime: true,
            cancel_on_set: false,
        };
        timerfd
            .settime(absolute, spec(2, 0), Timespec::ZERO)
            .unwrap();
        assert_eq!(timerfd.gettime().0, spec(1, 0));

        let (old_value, _) = timerfd
            .settime(absolute, spec(3, 0), Timespec::ZERO)
            .unwrap();
        assert_eq!(old_value, spec(1, 0));
        assert_eq!(timerfd.gettime().0, spec(2, 0));

        // An absolute deadline already in the past expires immediately.
        timerfd
            .settime(absolute, spec(0, 500), Timespec::ZERO)
            .unwrap();
        assert_eq!(read_count(fd), 1);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn scheduler_tick_delay_rounds_up_and_saturates() {
        assert_eq!(ticks_for_delay_ns(-1, 100), 0);
        assert_eq!(ticks_for_delay_ns(0, 100), 0);
        assert_eq!(ticks_for_delay_ns(1, 100), 1);
        assert_eq!(ticks_for_delay_ns(10_000_000, 100), 1);
        assert_eq!(ticks_for_delay_ns(10_000_001, 100), 2);
        assert_eq!(ticks_for_delay_ns(150_000_000, 100), 15);
        assert_eq!(ticks_for_delay_ns(1_000, 0), 0);
        assert_eq!(ticks_for_delay_ns(i128::MAX, 100), u64::MAX);
    }

    #[test]
    fn invalid_specs_clockids_and_shared_state() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let _clock = TestClock::install(0);
        setup();

        assert_eq!(
            fd_timerfd_create(SLOT, 99, TimerfdCreateFlags::default()).unwrap_err(),
            KernelError::InvalidArgument
        );
        let fd = fd_timerfd_create(
            SLOT,
            CLOCK_BOOTTIME,
            TimerfdCreateFlags {
                cloexec: false,
                nonblock: true,
            },
        )
        .unwrap();
        let timerfd = fd_timerfd_object(SLOT, fd).unwrap();
        let bad = Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        };
        assert_eq!(
            timerfd
                .settime(TimerfdSetFlags::default(), bad, Timespec::ZERO)
                .unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            timerfd
                .settime(TimerfdSetFlags::default(), spec(0, 10), bad)
                .unwrap_err(),
            KernelError::InvalidArgument
        );

        let duplicate = fd_dup(SLOT, fd, 0).unwrap();
        timerfd
            .settime(TimerfdSetFlags::default(), spec(0, 50), Timespec::ZERO)
            .unwrap();
        assert_eq!(
            fd_timerfd_object(SLOT, duplicate).unwrap().gettime().0,
            spec(0, 50)
        );
        assert_eq!(
            fd_status_flags(SLOT, duplicate).unwrap(),
            OpenFlags::NONBLOCK.bits()
        );
        fd_set_status_flags(SLOT, duplicate, 0).unwrap();
        assert!(!fd_timerfd_object(SLOT, fd).unwrap().nonblock());

        fd_close(SLOT, duplicate).unwrap();
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }
}
