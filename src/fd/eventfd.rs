//! Eventfd objects: a shared 64-bit counter with semaphore reads.
//!
//! An eventfd is one object shared by every duplicate of its descriptor, so
//! `dup`, `dup2`, `dup3` and `fork` see the same counter and the same
//! semaphore/non-blocking state. The counter saturates at `u64::MAX - 1`: a
//! write that would exceed it fails with `WouldBlock` even when the descriptor
//! is blocking.
//!
//! Reads return exactly eight little-endian bytes. A plain read returns the
//! whole counter and resets it to zero; semaphore reads return 1 and decrement
//! the counter by one. An empty counter is `WouldBlock` for non-blocking
//! descriptors and otherwise blocks through [`Pending::EventfdRead`]. Writes
//! wake blocked readers and `poll`/`epoll` waiters once the counter lock is
//! released.
//!
//! [`Pending::EventfdRead`]: crate::process::Pending::EventfdRead

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::table::{FdObject, fd_insert, fd_object};

/// Largest value the counter may hold (`u64::MAX` is reserved).
const EVENTFD_MAX: u64 = u64::MAX - 1;

/// Neutral creation flags for an eventfd descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventfdFlags {
    /// Read one instead of the whole counter.
    pub semaphore: bool,
    /// Return `WouldBlock` instead of blocking on an empty counter.
    pub nonblock: bool,
    /// Install the descriptor close-on-exec.
    pub cloexec: bool,
}

impl EventfdFlags {
    /// No flags.
    pub const NONE: Self = Self {
        semaphore: false,
        nonblock: false,
        cloexec: false,
    };

    pub const fn new(semaphore: bool, nonblock: bool, cloexec: bool) -> Self {
        Self {
            semaphore,
            nonblock,
            cloexec,
        }
    }
}

/// Shared eventfd state.
pub struct Eventfd {
    count: SpinLock<u64>,
    semaphore: bool,
    nonblock: AtomicBool,
}

impl Eventfd {
    /// Create an eventfd with `initial` already in the counter.
    pub fn new(initial: u64, semaphore: bool, nonblock: bool) -> Self {
        Self {
            count: SpinLock::new(initial),
            semaphore,
            nonblock: AtomicBool::new(nonblock),
        }
    }

    /// Whether reads consume one instead of the whole counter.
    #[cfg(test)]
    pub fn semaphore(&self) -> bool {
        self.semaphore
    }

    /// Whether an empty counter makes reads fail with `EAGAIN`.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open file description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// `(readable, writable)` readiness used by `poll` and `epoll`.
    pub fn poll(&self) -> (bool, bool) {
        let count = *self.count.lock();
        (count > 0, count < EVENTFD_MAX)
    }

    /// Try to read an eight-byte value without sleeping.
    ///
    /// Returns [`KernelError::WouldBlock`] when the counter is zero and the
    /// caller must decide between returning and a pending block. Buffers
    /// shorter than eight bytes are `InvalidArgument`; longer buffers receive
    /// the eight canonical bytes.
    pub fn read_without_wake(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.len() < 8 {
            return Err(KernelError::InvalidArgument);
        }
        let value = {
            let mut count = self.count.lock();
            if *count == 0 {
                return Err(KernelError::WouldBlock);
            }
            if self.semaphore {
                *count -= 1;
                1
            } else {
                let value = *count;
                *count = 0;
                value
            }
        };
        buffer[..8].copy_from_slice(&value.to_le_bytes());
        Ok(8)
    }

    /// Read and wake waiters whose readiness may have changed.
    pub fn read(self: &Arc<Self>, buffer: &mut [u8]) -> KernelResult<usize> {
        let result = self.read_without_wake(buffer);
        if result.is_ok() {
            // Draining the counter can make the descriptor writable again.
            crate::process::wake_eventfd_waiters(self);
        }
        result
    }

    /// Add the first eight bytes of `data` to the counter.
    ///
    /// A counter overflow reports `WouldBlock` regardless of the non-blocking
    /// flag. Buffers shorter than eight bytes are `InvalidArgument`; longer
    /// buffers only contribute their first eight bytes.
    pub fn write(self: &Arc<Self>, data: &[u8]) -> KernelResult<usize> {
        if data.len() < 8 {
            return Err(KernelError::InvalidArgument);
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&data[..8]);
        let value = u64::from_le_bytes(bytes);
        {
            let mut count = self.count.lock();
            let Some(next) = (*count).checked_add(value) else {
                return Err(KernelError::WouldBlock);
            };
            if next > EVENTFD_MAX {
                return Err(KernelError::WouldBlock);
            }
            *count = next;
        }
        // New counter data can satisfy readers and any readiness waiter.
        crate::process::wake_eventfd_waiters(self);
        Ok(8)
    }
}

impl core::fmt::Debug for Eventfd {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = *self.count.lock();
        formatter
            .debug_struct("Eventfd")
            .field("count", &count)
            .field("semaphore", &self.semaphore)
            .field("nonblock", &self.nonblock())
            .finish()
    }
}

/// Install a new eventfd descriptor in `slot` with neutral flags.
pub fn fd_eventfd(slot: usize, initial: u64, flags: EventfdFlags) -> KernelResult<u64> {
    let object = Eventfd::new(initial, flags.semaphore, flags.nonblock);
    fd_insert(slot, FdObject::Eventfd(Arc::new(object)), flags.cloexec)
}

/// Clone the eventfd behind `fd`, if it is an eventfd descriptor.
pub fn fd_eventfd_object(slot: usize, fd: u64) -> Option<Arc<Eventfd>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Eventfd(eventfd) => Some(Arc::clone(eventfd)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{
        EpollOp, Interest, Readiness, fd_close, fd_close_all, fd_dup, fd_epoll_create,
        fd_epoll_ctl, fd_epoll_state, fd_init, fd_poll, fd_read, fd_set_status_flags,
        fd_status_flags, fd_write,
    };
    use kavrion_abi::flags::OpenFlags;
    use kernel_core::task::TaskState;

    const SLOT: usize = 0;

    fn setup() {
        crate::vfs::init().unwrap();
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn read_value(fd: u64) -> u64 {
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(SLOT, fd, &mut buffer).unwrap(), 8);
        u64::from_le_bytes(buffer)
    }

    fn write_value(fd: u64, value: u64) {
        assert_eq!(fd_write(SLOT, fd, &value.to_le_bytes()).unwrap(), 8);
    }

    #[test]
    fn counter_read_write_and_duplicates_share_state() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, 5, EventfdFlags::NONE).unwrap();
        assert_eq!(read_value(fd), 5);
        // A plain read drains the counter.
        let mut buffer = [0u8; 8];
        assert_eq!(
            fd_read(SLOT, fd, &mut buffer).unwrap_err(),
            KernelError::WouldBlock
        );

        write_value(fd, 7);
        let duplicate = fd_dup(SLOT, fd, 0).unwrap();
        assert_eq!(read_value(duplicate), 7);
        write_value(fd, 3);
        assert_eq!(read_value(duplicate), 3);

        fd_close(SLOT, duplicate).unwrap();
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn semaphore_reads_consume_one() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, 3, EventfdFlags::new(true, true, false)).unwrap();
        assert_eq!(read_value(fd), 1);
        assert_eq!(read_value(fd), 1);
        assert_eq!(read_value(fd), 1);
        let mut buffer = [0u8; 8];
        assert_eq!(
            fd_read(SLOT, fd, &mut buffer).unwrap_err(),
            KernelError::WouldBlock
        );

        write_value(fd, 4);
        assert_eq!(read_value(fd), 1);
        assert_eq!(read_value(fd), 1);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn partial_buffers_are_einval() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, 1, EventfdFlags::new(false, true, false)).unwrap();
        assert_eq!(
            fd_read(SLOT, fd, &mut [0u8; 7]).unwrap_err(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            fd_write(SLOT, fd, &[0u8; 7]).unwrap_err(),
            KernelError::InvalidArgument
        );

        // Longer buffers transfer the same eight canonical bytes.
        let mut wide = [0xaa; 16];
        assert_eq!(fd_read(SLOT, fd, &mut wide).unwrap(), 8);
        assert_eq!(u64::from_le_bytes(wide[..8].try_into().unwrap()), 1);
        assert_eq!(fd_write(SLOT, fd, &[0u8; 16]).unwrap(), 8);
        write_value(fd, 2);
        assert_eq!(read_value(fd), 2);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn counter_overflow_is_eagain_even_when_blocking() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, u64::MAX - 2, EventfdFlags::NONE).unwrap();
        write_value(fd, 1);
        assert_eq!(read_value(fd), u64::MAX - 1);
        // Refill to the maximum and verify the write limit.
        write_value(fd, u64::MAX - 1);
        assert_eq!(
            fd_write(SLOT, fd, &1u64.to_le_bytes()).unwrap_err(),
            KernelError::WouldBlock
        );
        // Adding zero is still legal at the maximum.
        write_value(fd, 0);
        assert_eq!(
            fd_write(SLOT, fd, &2u64.to_le_bytes()).unwrap_err(),
            KernelError::WouldBlock
        );

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn poll_and_epoll_report_counter_readiness() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, 0, EventfdFlags::new(false, true, false)).unwrap();
        assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::NONE);
        assert_eq!(fd_poll(SLOT, fd, Readiness::WRITABLE), Readiness::WRITABLE);

        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, fd, Interest::READABLE, 0x77).unwrap();
        assert!(crate::fd::epoll_collect(SLOT, &state, 8).is_empty());

        write_value(fd, 1);
        assert_eq!(
            fd_poll(SLOT, fd, Readiness::READABLE | Readiness::WRITABLE),
            Readiness::READABLE | Readiness::WRITABLE
        );
        let ready = crate::fd::epoll_collect(SLOT, &state, 8);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0], (Readiness::READABLE, 0x77));

        assert_eq!(read_value(fd), 1);
        assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::NONE);
        assert!(crate::fd::epoll_collect(SLOT, &state, 8).is_empty());

        // A full counter is readable but no longer writable.
        fd_close(SLOT, fd).unwrap();
        let full = fd_eventfd(SLOT, u64::MAX - 1, EventfdFlags::NONE).unwrap();
        assert_eq!(
            fd_poll(SLOT, full, Readiness::READABLE),
            Readiness::READABLE
        );
        assert_eq!(fd_poll(SLOT, full, Readiness::WRITABLE), Readiness::NONE);

        fd_close(SLOT, full).unwrap();
        fd_close(SLOT, epfd).unwrap();
        cleanup();
    }

    #[test]
    fn nonblock_status_flags_are_shared_and_mutable() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, 0, EventfdFlags::new(false, true, false)).unwrap();
        let duplicate = fd_dup(SLOT, fd, 0).unwrap();
        assert_eq!(
            fd_status_flags(SLOT, fd).unwrap(),
            OpenFlags::NONBLOCK.bits()
        );
        fd_set_status_flags(SLOT, fd, 0).unwrap();
        assert_eq!(fd_status_flags(SLOT, duplicate).unwrap(), 0);
        assert!(!fd_eventfd_object(SLOT, duplicate).unwrap().nonblock());
        fd_set_status_flags(SLOT, duplicate, OpenFlags::NONBLOCK.bits()).unwrap();
        assert!(fd_eventfd_object(SLOT, fd).unwrap().nonblock());

        fd_close(SLOT, duplicate).unwrap();
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn a_write_wakes_a_blocked_reader() {
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        let _pending_guard = crate::process::PENDING_TEST_LOCK.lock();
        crate::process::test_support::clear();
        crate::process::clear_pending(1);

        crate::process::test_support::install(1, 80, TaskState::Blocked);
        let eventfd = Arc::new(Eventfd::new(0, false, false));
        assert!(crate::process::set_pending(
            1,
            crate::process::Pending::EventfdRead {
                eventfd: Arc::clone(&eventfd),
                ptr: 0x0040_1000,
                len: 8,
            }
        ));
        // Writing zero still signals readiness after a successful counter update.
        eventfd.write(&0u64.to_le_bytes()).unwrap();
        assert_eq!(
            crate::process::test_support::state(1),
            Some(TaskState::Runnable)
        );

        crate::process::clear_pending(1);
        crate::process::test_support::clear();
    }

    #[test]
    fn fork_clone_shares_the_counter_and_flags() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();
        crate::fd::fd_close_all(1);

        let fd = fd_eventfd(SLOT, 9, EventfdFlags::new(false, true, true)).unwrap();
        crate::fd::fd_copy(SLOT, 1).unwrap();
        assert!(crate::fd::fd_get_cloexec(1, fd).unwrap());

        write_value(fd, 2);
        let mut buffer = [0u8; 8];
        assert_eq!(fd_read(1, fd, &mut buffer).unwrap(), 8);
        assert_eq!(u64::from_le_bytes(buffer), 11);

        // Closing the child copy leaves the parent descriptor untouched.
        write_value(fd, 3);
        crate::fd::fd_close(1, fd).unwrap();
        assert_eq!(read_value(fd), 3);

        crate::fd::fd_close_all(1);
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn semaphore_flag_is_shared_by_duplicates() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        setup();

        let fd = fd_eventfd(SLOT, 2, EventfdFlags::new(true, true, false)).unwrap();
        let duplicate = fd_dup(SLOT, fd, 0).unwrap();
        assert!(fd_eventfd_object(SLOT, duplicate).unwrap().semaphore());
        assert_eq!(read_value(duplicate), 1);
        assert_eq!(read_value(fd), 1);

        fd_close(SLOT, duplicate).unwrap();
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }
}
