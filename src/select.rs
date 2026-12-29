//! `select`/`pselect` state and readiness serialization.
//!
//! Legacy fd_set bitmaps are translated to the shared `fd_poll` readiness
//! queries. The pending state keeps the validated input sets and output
//! pointers for completion under the target address space.

use core::mem::size_of;

use kavrion_abi::types::{Timespec, Timeval};
use kernel_core::arch::monotonic_nanos;
use kernel_core::arch::x86_64::timer;
use kernel_core::mem::Frame;
use kernel_core::{KernelError, KernelResult};

use crate::fd::{FD_MAX, fd_poll};
use crate::timer::tick_deadline_for;

/// Bytes in a 1024-descriptor fd_set bitmap.
pub const FD_SET_BYTES: usize = 128;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLNVAL: i16 = 0x0020;

/// Copy one user fd_set; a null pointer means an empty set.
pub fn read_set(ptr: u64) -> KernelResult<[u8; FD_SET_BYTES]> {
    let mut set = [0u8; FD_SET_BYTES];
    if ptr != 0 {
        let bytes = crate::user_mem::user_slice(ptr, FD_SET_BYTES).ok_or(KernelError::Fault)?;
        set.copy_from_slice(bytes);
    }
    Ok(set)
}

/// Write one fd_set through the running address space.
pub fn write_set(ptr: u64, set: &[u8; FD_SET_BYTES]) -> KernelResult<()> {
    if ptr == 0 {
        return Ok(());
    }
    let Some(buffer) = crate::user_mem::user_slice_mut(ptr, FD_SET_BYTES) else {
        return Err(KernelError::Fault);
    };
    buffer.copy_from_slice(set);
    Ok(())
}

/// Write one fd_set through an explicit address-space root.
pub fn write_set_for(root: Frame, ptr: u64, set: &[u8; FD_SET_BYTES]) -> KernelResult<()> {
    if ptr == 0 {
        return Ok(());
    }
    let Some(buffer) = crate::user_mem::user_slice_mut_for(root, ptr, FD_SET_BYTES) else {
        return Err(KernelError::Fault);
    };
    buffer.copy_from_slice(set);
    Ok(())
}

fn bit(set: &[u8; FD_SET_BYTES], fd: usize) -> bool {
    set[fd / 8] & (1 << (fd % 8)) != 0
}

fn set_bit(set: &mut [u8; FD_SET_BYTES], fd: usize) {
    set[fd / 8] |= 1 << (fd % 8);
}

/// Validate the descriptor limit before scanning or blocking.
pub fn validate_nfds(nfds: u64) -> KernelResult<usize> {
    match usize::try_from(nfds) {
        Ok(nfds) if nfds <= FD_MAX * 8 => Ok(nfds),
        _ => Err(KernelError::InvalidArgument),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_saved(
    slot: usize,
    nfds: u64,
    read_in: &[u8; FD_SET_BYTES],
    write_in: &[u8; FD_SET_BYTES],
    except_in: &[u8; FD_SET_BYTES],
    read_out: &mut [u8; FD_SET_BYTES],
    write_out: &mut [u8; FD_SET_BYTES],
    except_out: &mut [u8; FD_SET_BYTES],
) -> KernelResult<i64> {
    let nfds = validate_nfds(nfds)?;
    let mut ready = 0i64;
    for fd in 0..nfds {
        let wants_read = bit(read_in, fd);
        let wants_write = bit(write_in, fd);
        let wants_except = bit(except_in, fd);
        if !wants_read && !wants_write && !wants_except {
            continue;
        }
        if fd >= FD_MAX {
            return Err(KernelError::BadHandle);
        }
        let revents = if wants_read {
            fd_poll(slot, fd as u64, POLLIN)
        } else {
            0
        } | if wants_write {
            fd_poll(slot, fd as u64, POLLOUT)
        } else {
            0
        };
        if revents & POLLNVAL != 0 {
            return Err(KernelError::BadHandle);
        }
        let mut hit = false;
        if wants_read && revents & POLLIN != 0 {
            set_bit(read_out, fd);
            hit = true;
        }
        if wants_write && revents & POLLOUT != 0 {
            set_bit(write_out, fd);
            hit = true;
        }
        if wants_except {
            // The kernel has no exceptional conditions; keep the bit clear.
        }
        if hit {
            ready += 1;
        }
    }
    let _ = except_out;
    Ok(ready)
}

/// Output bitmaps returned by a readiness scan.
pub type SelectSets = (
    i64,
    [u8; FD_SET_BYTES],
    [u8; FD_SET_BYTES],
    [u8; FD_SET_BYTES],
);

/// Saved `select` request kept while the caller is blocked.
#[derive(Clone, Debug)]
pub struct SelectState {
    pub nfds: u64,
    pub read_in: [u8; FD_SET_BYTES],
    pub write_in: [u8; FD_SET_BYTES],
    pub except_in: [u8; FD_SET_BYTES],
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
        read_in: [u8; FD_SET_BYTES],
        write_in: [u8; FD_SET_BYTES],
        except_in: [u8; FD_SET_BYTES],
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
        let mut read_out = [0u8; FD_SET_BYTES];
        let mut write_out = [0u8; FD_SET_BYTES];
        let mut except_out = [0u8; FD_SET_BYTES];
        let ready = scan_saved(
            slot,
            self.nfds,
            &self.read_in,
            &self.write_in,
            &self.except_in,
            &mut read_out,
            &mut write_out,
            &mut except_out,
        )?;
        Ok((ready, read_out, write_out, except_out))
    }

    /// Write the output sets through the running address space.
    pub fn write_sets(
        &self,
        read_out: &[u8; FD_SET_BYTES],
        write_out: &[u8; FD_SET_BYTES],
        except_out: &[u8; FD_SET_BYTES],
    ) -> KernelResult<()> {
        write_set(self.read_ptr, read_out)?;
        write_set(self.write_ptr, write_out)?;
        write_set(self.except_ptr, except_out)?;
        Ok(())
    }

    /// Write the output sets through an explicit address-space root.
    pub fn write_sets_for(
        &self,
        root: Frame,
        read_out: &[u8; FD_SET_BYTES],
        write_out: &[u8; FD_SET_BYTES],
        except_out: &[u8; FD_SET_BYTES],
    ) -> KernelResult<()> {
        write_set_for(root, self.read_ptr, read_out)?;
        write_set_for(root, self.write_ptr, write_out)?;
        write_set_for(root, self.except_ptr, except_out)?;
        Ok(())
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

/// Decode a `struct timeval` select timeout.
pub fn select_deadline(ptr: u64) -> KernelResult<(bool, Option<u64>)> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let tv = crate::user_mem::read_user::<Timeval>(ptr)?;
    if tv.tv_sec < 0 || !(0..1_000_000).contains(&tv.tv_usec) {
        return Err(KernelError::InvalidArgument);
    }
    let nanos = (tv.tv_sec as u128) * 1_000_000_000 + (tv.tv_usec as u128) * 1_000;
    Ok(deadline_from_nanos(nanos))
}

/// Decode a `struct timespec` `pselect6` timeout.
pub fn pselect_deadline(ptr: u64) -> KernelResult<(bool, Option<u64>)> {
    if ptr == 0 {
        return Ok((false, None));
    }
    let size = size_of::<Timespec>();
    let _ = size;
    let ts = crate::user_mem::read_user::<Timespec>(ptr)?;
    if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(KernelError::InvalidArgument);
    }
    let nanos = (ts.tv_sec as u128) * 1_000_000_000 + ts.tv_nsec as u128;
    Ok(deadline_from_nanos(nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(validate_nfds(FD_MAX as u64 * 8), Ok(FD_MAX * 8));
        assert_eq!(
            validate_nfds(FD_MAX as u64 * 8 + 1),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(validate_nfds(u64::MAX), Err(KernelError::InvalidArgument));
    }
}
