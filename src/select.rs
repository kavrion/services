//! Neutral `select`/`pselect` state and readiness serialization.
//!
//! Descriptor interest is kept in neutral bitmaps sized to the descriptor
//! table. Readiness is resolved through [`crate::poll_support::poll_request`];
//! userspace descriptor-set and timeout layouts plus user bitmap copies live
//! in the active ABI personality, which installs the completion writer hook.

use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::fd::FD_MAX;
use crate::poll_support::{PollRequest, Readiness, poll_request};
use crate::timer::tick_deadline_for;

/// Number of descriptor bits in a neutral select set.
pub const SELECT_FD_CAPACITY: usize = FD_MAX;
/// Bytes in a neutral select bitmap.
pub const SELECT_SET_BYTES: usize = SELECT_FD_CAPACITY.div_ceil(8);

/// Neutral descriptor interest/output bitmap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdSet {
    bits: [u8; SELECT_SET_BYTES],
}

impl FdSet {
    /// Empty set.
    pub const fn empty() -> Self {
        Self {
            bits: [0u8; SELECT_SET_BYTES],
        }
    }

    /// Whether `fd` is in the set; out-of-range descriptors are absent.
    pub fn contains(&self, fd: usize) -> bool {
        if fd >= SELECT_FD_CAPACITY {
            return false;
        }
        self.bits[fd / 8] & (1 << (fd % 8)) != 0
    }

    /// Add `fd` to the set. Returns `false` for out-of-range descriptors.
    pub fn insert(&mut self, fd: usize) -> bool {
        if fd >= SELECT_FD_CAPACITY {
            return false;
        }
        self.bits[fd / 8] |= 1 << (fd % 8);
        true
    }

    /// Raw neutral bitmap bytes.
    pub fn bytes(&self) -> &[u8; SELECT_SET_BYTES] {
        &self.bits
    }
}

impl Default for FdSet {
    fn default() -> Self {
        Self::empty()
    }
}

/// Validate the descriptor limit before scanning or blocking.
pub fn validate_nfds(nfds: u64) -> KernelResult<usize> {
    match usize::try_from(nfds) {
        Ok(nfds) if nfds <= SELECT_FD_CAPACITY => Ok(nfds),
        _ => Err(KernelError::InvalidArgument),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_saved(
    slot: usize,
    nfds: u64,
    read_in: &FdSet,
    write_in: &FdSet,
    except_in: &FdSet,
) -> KernelResult<SelectSets> {
    let nfds = validate_nfds(nfds)?;
    let mut read_out = FdSet::empty();
    let mut write_out = FdSet::empty();
    let except_out = FdSet::empty();
    let mut ready = 0i64;
    for fd in 0..nfds {
        let wants_read = read_in.contains(fd);
        let wants_write = write_in.contains(fd);
        let wants_except = except_in.contains(fd);
        if !wants_read && !wants_write && !wants_except {
            continue;
        }
        let readiness = poll_request(
            slot,
            PollRequest {
                fd: fd as i32,
                readable: wants_read,
                writable: wants_write,
            },
        );
        if readiness.contains(Readiness::INVALID) {
            return Err(KernelError::BadHandle);
        }
        let mut hit = false;
        if wants_read && readiness.contains(Readiness::READABLE) {
            read_out.insert(fd);
            hit = true;
        }
        if wants_write && readiness.contains(Readiness::WRITABLE) {
            write_out.insert(fd);
            hit = true;
        }
        // The kernel has no exceptional conditions; keep the bit clear.
        if hit {
            ready += 1;
        }
    }
    Ok((ready, read_out, write_out, except_out))
}

/// Output bitmaps returned by a readiness scan.
pub type SelectSets = (i64, FdSet, FdSet, FdSet);

/// Completion hook that copies output bitmaps into user descriptor sets.
pub type SelectWriteHook = fn(Frame, &SelectState, &FdSet, &FdSet, &FdSet) -> KernelResult<()>;

static SELECT_WRITE_HOOK: SpinLock<Option<SelectWriteHook>> = SpinLock::new(None);

/// Install the userspace descriptor-set writer used by pending completion.
pub fn set_select_write_hook(hook: SelectWriteHook) {
    *SELECT_WRITE_HOOK.lock() = Some(hook);
}

/// Saved `select` request kept while the caller is blocked.
#[derive(Clone, Debug)]
pub struct SelectState {
    pub nfds: u64,
    pub read_in: FdSet,
    pub write_in: FdSet,
    pub except_in: FdSet,
    pub read_ptr: u64,
    pub write_ptr: u64,
    pub except_ptr: u64,
    pub deadline: Option<u64>,
}

impl SelectState {
    /// Construct a saved select request.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nfds: u64,
        read_in: FdSet,
        write_in: FdSet,
        except_in: FdSet,
        read_ptr: u64,
        write_ptr: u64,
        except_ptr: u64,
        deadline: Option<u64>,
    ) -> Self {
        Self {
            nfds,
            read_in,
            write_in,
            except_in,
            read_ptr,
            write_ptr,
            except_ptr,
            deadline,
        }
    }

    /// Scan readiness for `slot` and return the output bitmaps.
    pub fn scan(&self, slot: usize) -> KernelResult<SelectSets> {
        scan_saved(
            slot,
            self.nfds,
            &self.read_in,
            &self.write_in,
            &self.except_in,
        )
    }

    /// Write the output sets through an explicit address-space root.
    pub fn write_sets_for(
        &self,
        root: Frame,
        read_out: &FdSet,
        write_out: &FdSet,
        except_out: &FdSet,
    ) -> KernelResult<()> {
        let hook = *SELECT_WRITE_HOOK.lock();
        let Some(hook) = hook else {
            return Err(KernelError::NotSupported);
        };
        hook(root, self, read_out, write_out, except_out)
    }
}

/// Translate a nanosecond delay into `(immediate, tick_deadline)`.
pub fn deadline_from_nanos(nanos: u128) -> (bool, Option<u64>) {
    if nanos == 0 {
        return (true, None);
    }
    let delay = u64::try_from(nanos).unwrap_or(u64::MAX);
    let now_ns = monotonic_nanos();
    let deadline_ns = now_ns.saturating_add(delay);
    (
        false,
        Some(tick_deadline_for(now_ns, deadline_ns, timer::ticks())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static SELECT_HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn test_select_write_hook(
        _root: Frame,
        _state: &SelectState,
        _read: &FdSet,
        _write: &FdSet,
        _except: &FdSet,
    ) -> KernelResult<()> {
        SELECT_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[test]
    fn select_write_hook_set_clear_and_fallback() {
        let previous = *SELECT_WRITE_HOOK.lock();
        *SELECT_WRITE_HOOK.lock() = None;
        let state = SelectState::new(
            0,
            FdSet::empty(),
            FdSet::empty(),
            FdSet::empty(),
            0,
            0,
            0,
            None,
        );
        let empty = FdSet::empty();
        assert_eq!(
            state.write_sets_for(Frame::default(), &empty, &empty, &empty),
            Err(KernelError::NotSupported)
        );

        set_select_write_hook(test_select_write_hook);
        assert_eq!(
            state.write_sets_for(Frame::default(), &empty, &empty, &empty),
            Ok(())
        );
        assert_eq!(SELECT_HOOK_CALLS.load(Ordering::Relaxed), 1);

        *SELECT_WRITE_HOOK.lock() = None;
        assert_eq!(
            state.write_sets_for(Frame::default(), &empty, &empty, &empty),
            Err(KernelError::NotSupported)
        );
        assert_eq!(SELECT_HOOK_CALLS.load(Ordering::Relaxed), 1);
        *SELECT_WRITE_HOOK.lock() = previous;
    }

    #[test]
    fn deadline_from_nanos_marks_zero_as_immediate() {
        assert_eq!(deadline_from_nanos(0), (true, None));
        let (immediate, deadline) = deadline_from_nanos(1);
        assert!(!immediate);
        assert!(deadline.is_some());
    }

    #[test]
    fn validate_nfds_rejects_overflow_without_panicking() {
        assert_eq!(validate_nfds(0), Ok(0));
        assert_eq!(
            validate_nfds(SELECT_FD_CAPACITY as u64),
            Ok(SELECT_FD_CAPACITY)
        );
        assert_eq!(
            validate_nfds(SELECT_FD_CAPACITY as u64 + 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(validate_nfds(u64::MAX), Err(KernelError::InvalidArgument));
    }

    #[test]
    fn fd_set_bitset_ignores_out_of_range_descriptors() {
        let mut set = FdSet::empty();
        assert!(!set.contains(0));
        assert!(set.insert(0));
        assert!(set.insert(17));
        assert!(set.contains(0));
        assert!(set.contains(17));
        assert!(!set.contains(1));
        assert!(!set.contains(SELECT_FD_CAPACITY));
        assert!(!set.insert(SELECT_FD_CAPACITY));
        assert_eq!(set.bytes()[0] & 1, 1);
        assert_eq!(set.bytes()[17 / 8] & (1 << (17 % 8)), 1 << 1);
    }
}
