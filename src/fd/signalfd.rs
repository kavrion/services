//! Signalfd objects: pending signals as a readable file descriptor.
//!
//! A signalfd is one open file description shared by every duplicate of its
//! descriptor, so `dup`, `dup2`, `dup3` and `fork` see the same signal mask
//! and `O_NONBLOCK` state. A read returns one record serialized by the active
//! ABI codec for the lowest pending signal selected by the mask and dequeues
//! it from the process pending set.
//!
//! The descriptor is readable whenever `pending & mask` is non-empty, which is
//! what `poll`/`epoll` and `systemd`'s `sd-event` watch. Signal delivery still
//! follows the regular action table; therefore userspace must block the
//! signals it manages through the signalfd mask.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::signals::SignalOrigin;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::table::{FD_TABLES, FdObject, fd_insert, fd_object};

/// Neutral signal event passed to the ABI signalfd record encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalfdEvent {
    pub signal: u64,
    pub origin: SignalOrigin,
    pub pid: u32,
    pub uid: u32,
    pub value: u64,
}

/// Returns the encoded size of one signalfd event record.
pub type SignalfdEventSize = fn() -> usize;
/// Encodes one neutral event into `buffer` and returns whether it succeeded.
pub type SignalfdEventEncode = fn(&SignalfdEvent, &mut [u8]) -> bool;

static SIGNALFD_EVENT_SIZE: SpinLock<Option<SignalfdEventSize>> = SpinLock::new(None);
static SIGNALFD_EVENT_ENCODE: SpinLock<Option<SignalfdEventEncode>> = SpinLock::new(None);

/// Install the ABI signalfd event codec.
pub fn set_signalfd_codec(size: SignalfdEventSize, encode: SignalfdEventEncode) {
    *SIGNALFD_EVENT_ENCODE.lock() = Some(encode);
    *SIGNALFD_EVENT_SIZE.lock() = Some(size);
}

fn signalfd_size_hook() -> Option<SignalfdEventSize> {
    *SIGNALFD_EVENT_SIZE.lock()
}

fn signalfd_encode_hook() -> Option<SignalfdEventEncode> {
    *SIGNALFD_EVENT_ENCODE.lock()
}

/// Encoded size of one signalfd record reported by the active ABI codec.
pub fn signalfd_record_size() -> Option<usize> {
    signalfd_size_hook().map(|size| size())
}

/// Build the neutral payload for one dequeued signalfd signal.
pub fn signalfd_event(signal: u64, queued: Option<QueuedSiginfo>) -> SignalfdEvent {
    match queued {
        Some(info) => SignalfdEvent {
            signal,
            origin: info.origin,
            pid: info.pid,
            uid: info.uid,
            value: info.value,
        },
        None => SignalfdEvent {
            signal,
            origin: SignalOrigin::User,
            pid: 0,
            uid: 0,
            value: 0,
        },
    }
}

/// Encode one neutral signalfd event with the active ABI codec.
pub fn encode_signalfd_event(event: &SignalfdEvent, buffer: &mut [u8]) -> bool {
    let Some(encode) = signalfd_encode_hook() else {
        return false;
    };
    encode(event, buffer)
}

/// Queued signal detail delivered with an explicit notification send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedSiginfo {
    pub origin: SignalOrigin,
    pub pid: u32,
    pub uid: u32,
    pub value: u64,
}

/// Last queued payload per `(process slot, signal)`. The process pending set is
/// a bitmask, so queued sends record the sender and value here until a
/// `signalfd` read consumes that signal.
static QUEUED_SIGINFO: SpinLock<BTreeMap<(usize, u64), QueuedSiginfo>> =
    SpinLock::new(BTreeMap::new());

pub fn store_queued_siginfo(slot: usize, signal: u64, info: QueuedSiginfo) {
    QUEUED_SIGINFO.lock().insert((slot, signal), info);
}

pub fn take_queued_siginfo(slot: usize, signal: u64) -> Option<QueuedSiginfo> {
    QUEUED_SIGINFO.lock().remove(&(slot, signal))
}

/// Drop queued payloads for a slot whose descriptor table is being reset.
pub fn clear_queued_siginfo(slot: usize) {
    QUEUED_SIGINFO
        .lock()
        .retain(|(entry_slot, _), _| *entry_slot != slot);
}

/// Shared signalfd state.
pub struct Signalfd {
    mask: SpinLock<u64>,
    nonblock: AtomicBool,
    /// Cached `pending & mask != 0` so readiness can be answered while the
    /// process table lock is already held (epoll completion).
    ready: AtomicBool,
}

impl Signalfd {
    /// Create a signalfd for `mask`.
    pub fn new(mask: u64, nonblock: bool) -> Self {
        Self {
            mask: SpinLock::new(mask),
            nonblock: AtomicBool::new(nonblock),
            ready: AtomicBool::new(false),
        }
    }

    /// Whether an empty pending set makes reads fail with `EAGAIN`.
    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    /// Update the `O_NONBLOCK` status flag of this open file description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    /// Current signal selection mask.
    pub fn mask(&self) -> u64 {
        *self.mask.lock()
    }

    /// Replace the signal selection mask, as `signalfd4` does for an existing
    /// descriptor.
    pub fn set_mask(&self, mask: u64) {
        *self.mask.lock() = mask;
    }

    /// Store the cached readiness observed by a signal queue or a read.
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// Recompute the cached readiness from the process pending set.
    pub fn refresh(&self, slot: usize) {
        self.set_ready(crate::process::pending_signal_for_slot(slot, self.mask()).is_some());
    }

    /// `(readable, writable)` readiness used by `poll` and `epoll`.
    ///
    /// A normal readiness check refreshes the cache. When `PROCESSES` is
    /// already held (pending completion), the non-blocking attempt fails and
    /// the last known value is reported instead of deadlocking.
    pub fn poll(&self, slot: usize) -> (bool, bool) {
        let mask = self.mask();
        if let Some(pending) = crate::process::try_pending_signal_for_slot(slot, mask) {
            let ready = pending.is_some();
            self.ready.store(ready, Ordering::Relaxed);
        }
        (self.ready.load(Ordering::Relaxed), false)
    }

    /// Try to dequeue one signal record without sleeping.
    ///
    /// Returns [`KernelError::NotSupported`] when no ABI codec is installed,
    /// [`KernelError::WouldBlock`] when no masked signal is pending and
    /// `EINVAL` when the buffer cannot hold a full encoded record.
    pub fn read_without_wake(&self, slot: usize, buffer: &mut [u8]) -> KernelResult<usize> {
        let Some(size) = signalfd_record_size() else {
            return Err(KernelError::NotSupported);
        };
        if buffer.len() < size {
            return Err(KernelError::InvalidArgument);
        }
        let mask = self.mask();
        let Some(signal) = crate::process::take_pending_signal_for_slot(slot, mask) else {
            self.set_ready(false);
            return Err(KernelError::WouldBlock);
        };
        let queued = take_queued_siginfo(slot, signal);
        let event = signalfd_event(signal, queued);
        if !encode_signalfd_event(&event, &mut buffer[..size]) {
            return Err(KernelError::InvalidArgument);
        }
        self.set_ready(crate::process::pending_signal_for_slot(slot, mask).is_some());
        Ok(size)
    }

    /// Read and record the wake-up for any readiness waiter.
    pub fn read(self: &Arc<Self>, slot: usize, buffer: &mut [u8]) -> KernelResult<usize> {
        self.read_without_wake(slot, buffer)
    }
}

impl core::fmt::Debug for Signalfd {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Signalfd")
            .field("mask", &self.mask())
            .field("nonblock", &self.nonblock())
            .finish()
    }
}

/// Install a new signalfd descriptor in `slot`.
///
/// `nonblock` makes empty reads return `EAGAIN` and `cloexec` marks the
/// descriptor close-on-exec; the ABI layer translates its raw flags before
/// this point.
pub fn fd_signalfd(slot: usize, mask: u64, nonblock: bool, cloexec: bool) -> KernelResult<u64> {
    let object = Signalfd::new(mask, nonblock);
    object.refresh(slot);
    fd_insert(slot, FdObject::Signalfd(Arc::new(object)), cloexec)
}

/// Mark every signalfd in `slot` whose mask selects `pending` as readable.
///
/// `PROCESSES` must not be held here; pending completion polls signalfds with
/// `PROCESSES` already locked and therefore relies on this cached readiness.
/// Only a matching bit sets the cache: another signalfd may still have its own
/// pending signal, and `read_without_wake` recomputes the cache after a read.
pub fn signalfd_notify_slot(slot: usize, pending: u64) {
    let tables = FD_TABLES.lock();
    let Some(table) = tables.get(slot).and_then(Option::as_deref) else {
        return;
    };
    for entry in table.slots.iter().flatten() {
        let object = entry.object.lock();
        if let FdObject::Signalfd(signalfd) = &*object
            && pending & signalfd.mask() != 0
        {
            signalfd.set_ready(true);
        }
    }
}

/// Update signalfd readiness after `signal` is queued for process `slot`.
pub fn notify_signalfd_signal(slot: usize, signal: u64) {
    if crate::signals::valid_signal(signal) {
        signalfd_notify_slot(slot, crate::signals::signal_bit(signal));
    }
}

/// Clone the signalfd behind `fd`, if it is a signalfd descriptor.
pub fn fd_signalfd_object(slot: usize, fd: u64) -> Option<Arc<Signalfd>> {
    let object = fd_object(slot, fd).ok()?;
    let entry = object.lock();
    match &*entry {
        FdObject::Signalfd(signalfd) => Some(Arc::clone(signalfd)),
        _ => None,
    }
}

/// Replace the mask of an existing signalfd descriptor.
///
/// A closed descriptor is `EBADF` from [`fd_object`]; an open descriptor of a
/// different type is `EINVAL`, matching `signalfd4` for an update.
pub fn fd_signalfd_update(slot: usize, fd: u64, mask: u64) -> KernelResult<()> {
    let object = fd_object(slot, fd)?;
    let signalfd = {
        let entry = object.lock();
        match &*entry {
            FdObject::Signalfd(signalfd) => Arc::clone(signalfd),
            _ => return Err(KernelError::InvalidArgument),
        }
    };
    signalfd.set_mask(mask);
    signalfd.refresh(slot);
    Ok(())
}

#[cfg(test)]
const TEST_SIGNALFD_RECORD_SIZE: usize = 32;

#[cfg(test)]
fn test_signalfd_size() -> usize {
    TEST_SIGNALFD_RECORD_SIZE
}

#[cfg(test)]
fn test_signalfd_encode(event: &SignalfdEvent, buffer: &mut [u8]) -> bool {
    if buffer.len() < TEST_SIGNALFD_RECORD_SIZE {
        return false;
    }
    buffer[..TEST_SIGNALFD_RECORD_SIZE].fill(0);
    let origin_tag = match event.origin {
        SignalOrigin::User => 0,
        SignalOrigin::Queued(code) => code,
        SignalOrigin::Timer => 1,
        SignalOrigin::ThreadDirected => 2,
    };
    buffer[0..8].copy_from_slice(&event.signal.to_le_bytes());
    buffer[8..12].copy_from_slice(&origin_tag.to_le_bytes());
    buffer[12..16].copy_from_slice(&event.pid.to_le_bytes());
    buffer[16..20].copy_from_slice(&event.uid.to_le_bytes());
    buffer[20..28].copy_from_slice(&event.value.to_le_bytes());
    true
}

#[cfg(test)]
pub(crate) fn install_test_codec() {
    set_signalfd_codec(test_signalfd_size, test_signalfd_encode);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fd::{
        EpollOp, Interest, Readiness, epoll_collect, fd_close, fd_close_all, fd_epoll_create,
        fd_epoll_ctl, fd_epoll_state, fd_init, fd_poll, fd_read, fd_status_flags,
    };
    use crate::signals::{TERMINATE, USER1, signal_bit};
    use kernel_core::task::TaskState;

    const SLOT: usize = 1;
    const PID: u64 = 80;

    fn install() {
        install_test_codec();
        crate::process::test_support::clear();
        crate::process::test_support::install(SLOT, PID, TaskState::Blocked);
        crate::process::test_support::set_current(SLOT);
        fd_init(SLOT).unwrap();
    }

    fn cleanup() {
        fd_close_all(SLOT);
        crate::process::test_support::clear();
    }

    #[test]
    fn synthetic_pending_signals_are_read_one_at_a_time() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        install();

        let mask = signal_bit(USER1) | signal_bit(TERMINATE);
        let fd = fd_signalfd(SLOT, mask, true, true).unwrap();
        assert!(fd_signalfd_object(SLOT, fd).unwrap().nonblock());
        assert_eq!(
            fd_status_flags(SLOT, fd).unwrap(),
            kavrion_abi::flags::OpenFlags::NONBLOCK.bits()
        );
        assert!(crate::fd::fd_get_cloexec(SLOT, fd).unwrap());

        assert_eq!(
            fd_poll(SLOT, fd, Readiness::READABLE | Readiness::WRITABLE),
            Readiness::NONE
        );
        crate::process::test_support::set_sig_pending(SLOT, mask);
        assert_eq!(
            fd_poll(SLOT, fd, Readiness::READABLE | Readiness::WRITABLE),
            Readiness::READABLE
        );

        let epfd = fd_epoll_create(SLOT, false).unwrap();
        let state = fd_epoll_state(SLOT, epfd).unwrap();
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, fd, Interest::READABLE, 0x51).unwrap();
        let ready = epoll_collect(SLOT, &state, 4);
        assert_eq!(ready, [(Readiness::READABLE, 0x51)]);

        assert_eq!(signalfd_record_size(), Some(TEST_SIGNALFD_RECORD_SIZE));
        let mut record = [0u8; TEST_SIGNALFD_RECORD_SIZE];
        assert_eq!(
            fd_read(SLOT, fd, &mut record).unwrap(),
            TEST_SIGNALFD_RECORD_SIZE
        );
        assert_eq!(u64::from_le_bytes(record[0..8].try_into().unwrap()), USER1);
        assert_eq!(i32::from_le_bytes(record[8..12].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(record[12..16].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(record[16..20].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(record[20..28].try_into().unwrap()), 0);

        let mut second = [0u8; TEST_SIGNALFD_RECORD_SIZE];
        assert_eq!(
            fd_read(SLOT, fd, &mut second).unwrap(),
            TEST_SIGNALFD_RECORD_SIZE
        );
        assert_eq!(
            u64::from_le_bytes(second[0..8].try_into().unwrap()),
            TERMINATE
        );
        assert_eq!(
            fd_read(SLOT, fd, &mut second).unwrap_err(),
            KernelError::WouldBlock
        );
        assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::NONE);

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn mask_update_filters_and_duplicates_share_state() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        install();

        let fd = fd_signalfd(SLOT, signal_bit(USER1), false, false).unwrap();
        let duplicate = crate::fd::fd_dup(SLOT, fd, 0).unwrap();
        fd_signalfd_update(SLOT, fd, signal_bit(TERMINATE)).unwrap();

        crate::process::test_support::set_sig_pending(
            SLOT,
            signal_bit(USER1) | signal_bit(TERMINATE),
        );
        let mut record = [0u8; TEST_SIGNALFD_RECORD_SIZE];
        assert_eq!(
            fd_read(SLOT, duplicate, &mut record).unwrap(),
            TEST_SIGNALFD_RECORD_SIZE
        );
        assert_eq!(
            u64::from_le_bytes(record[0..8].try_into().unwrap()),
            TERMINATE
        );
        assert!(fd_signalfd_object(SLOT, duplicate).unwrap().mask() != 0);

        assert_eq!(
            fd_signalfd_update(SLOT, 63, 0).unwrap_err(),
            KernelError::BadHandle
        );
        assert_eq!(
            fd_signalfd_update(SLOT, 0, 0).unwrap_err(),
            KernelError::InvalidArgument
        );
        fd_close(SLOT, duplicate).unwrap();
        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn short_buffers_and_nonblocking_reads() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let _table_guard = crate::process::test_support::TABLE_TEST_LOCK.lock();
        install();

        let fd = fd_signalfd(SLOT, signal_bit(USER1), true, false).unwrap();
        let mut short = [0u8; TEST_SIGNALFD_RECORD_SIZE - 1];
        assert_eq!(
            fd_read(SLOT, fd, &mut short).unwrap_err(),
            KernelError::InvalidArgument
        );
        crate::process::test_support::set_sig_pending(SLOT, signal_bit(USER1));
        let mut record = [0u8; TEST_SIGNALFD_RECORD_SIZE + 4];
        assert_eq!(
            fd_read(SLOT, fd, &mut record).unwrap(),
            TEST_SIGNALFD_RECORD_SIZE
        );

        fd_close(SLOT, fd).unwrap();
        cleanup();
    }

    #[test]
    fn signalfd_codec_hooks_set_clear_and_fallback() {
        let _vfs_guard = crate::vfs::TEST_LOCK.lock();
        let previous_size = *SIGNALFD_EVENT_SIZE.lock();
        let previous_encode = *SIGNALFD_EVENT_ENCODE.lock();
        *SIGNALFD_EVENT_SIZE.lock() = None;
        *SIGNALFD_EVENT_ENCODE.lock() = None;

        assert!(signalfd_size_hook().is_none());
        assert!(signalfd_encode_hook().is_none());
        assert_eq!(signalfd_record_size(), None);
        let event = SignalfdEvent {
            signal: 10,
            origin: SignalOrigin::User,
            pid: 0,
            uid: 0,
            value: 0,
        };
        let mut buffer = [0u8; TEST_SIGNALFD_RECORD_SIZE];
        assert!(!encode_signalfd_event(&event, &mut buffer));

        set_signalfd_codec(test_signalfd_size, test_signalfd_encode);
        assert_eq!(signalfd_record_size(), Some(TEST_SIGNALFD_RECORD_SIZE));
        assert!(encode_signalfd_event(&event, &mut buffer));
        assert_eq!(u64::from_le_bytes(buffer[0..8].try_into().unwrap()), 10);

        *SIGNALFD_EVENT_SIZE.lock() = None;
        *SIGNALFD_EVENT_ENCODE.lock() = None;
        assert!(signalfd_size_hook().is_none());
        assert!(signalfd_encode_hook().is_none());
        assert_eq!(signalfd_record_size(), None);
        assert!(!encode_signalfd_event(&event, &mut buffer));

        *SIGNALFD_EVENT_SIZE.lock() = previous_size;
        *SIGNALFD_EVENT_ENCODE.lock() = previous_encode;
    }
}
