//! Poll/epoll user-buffer scanning and event serialization support.
//!
//! Used by pending completion (with an explicit address-space root) and by the
//! ABI adapter syscall wrappers.

use core::mem::size_of;

use kernel_core::mem::Frame;
use kernel_core::{KernelError, KernelResult};

#[cfg(not(any(test, feature = "test-support")))]
use crate::fd::fd_timerfd_object;
use crate::fd::{EpollEvent, fd_poll};

/// Limits of the `poll` family (Linux x86_64 convention).
pub const MAX_POLL_FDS: u64 = 1024;
/// Size of `struct pollfd` on x86_64.
pub const POLLFD_SIZE: usize = 8;
/// Size of `struct epoll_event` on x86_64 (packed: `events` + `data`).
pub const EPOLL_EVENT_SIZE: u64 = 12;
const _: () = assert!(EPOLL_EVENT_SIZE == size_of::<EpollEvent>() as u64);

/// Scan one `pollfd` array and write every `revents`.
///
/// Returns the number of descriptors with non-zero `revents`. Negative
/// descriptors are ignored and closed descriptors report `POLLNVAL`.
pub fn poll_scan(slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64> {
    if nfds == 0 {
        return Ok(0);
    }
    let len = nfds
        .checked_mul(POLLFD_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(buffer) = crate::user_mem::user_slice_mut(fds_ptr, len) else {
        return Err(KernelError::Fault);
    };
    poll_scan_buffer(slot, buffer)
}

/// `poll_scan` for completion paths that hold `PROCESSES` and know the root.
pub fn poll_scan_for(root: Frame, slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64> {
    if nfds == 0 {
        return Ok(0);
    }
    let len = nfds
        .checked_mul(POLLFD_SIZE)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(buffer) = crate::user_mem::user_slice_mut_for(root, fds_ptr, len) else {
        return Err(KernelError::Fault);
    };
    poll_scan_buffer(slot, buffer)
}

fn poll_scan_buffer(slot: usize, buffer: &mut [u8]) -> KernelResult<i64> {
    let nfds = buffer.len() / POLLFD_SIZE;
    let mut ready = 0i64;
    for index in 0..nfds {
        let offset = index * POLLFD_SIZE;
        let fd = i32::from_le_bytes([
            buffer[offset],
            buffer[offset + 1],
            buffer[offset + 2],
            buffer[offset + 3],
        ]);
        let events = i16::from_le_bytes([buffer[offset + 4], buffer[offset + 5]]);
        let revents = if fd < 0 {
            0
        } else {
            fd_poll(slot, fd as u64, events)
        };
        buffer[offset + 6..offset + 8].copy_from_slice(&revents.to_le_bytes());
        if revents != 0 {
            ready += 1;
        }
    }
    Ok(ready)
}

/// Earliest timerfd deadline among the descriptors of a blocked `poll`.
///
/// Completion and the idle path run with `PROCESSES` held, so the pollfd array
/// is read through the explicit address-space root.
pub fn poll_timerfd_deadline_for(root: Frame, slot: usize, fds_ptr: u64, nfds: u64) -> Option<u64> {
    #[cfg(any(test, feature = "test-support"))]
    {
        let _ = (root, slot, fds_ptr, nfds);
        None
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        let nfds = usize::try_from(nfds).ok()?.min(MAX_POLL_FDS as usize);
        let len = nfds.checked_mul(POLLFD_SIZE)?;
        let active = kernel_core::cpu::read_cr3();
        let switching = active != root.start().get();
        if switching && kernel_core::cpu::switch_address_space(root).is_err() {
            return None;
        }
        let earliest = (|| {
            let buffer = crate::user_mem::user_slice_for(root, fds_ptr, len)?;
            let mut earliest = None;
            for chunk in buffer.as_chunks::<POLLFD_SIZE>().0 {
                let fd = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if fd < 0 {
                    continue;
                }
                let Some(timerfd) = fd_timerfd_object(slot, fd as u64) else {
                    continue;
                };
                let Some(deadline) = timerfd.next_tick_deadline() else {
                    continue;
                };
                earliest = Some(earliest.map_or(deadline, |current: u64| current.min(deadline)));
            }
            earliest
        })();
        if switching {
            let page = kernel_core::mem::PAGE_SIZE as u64;
            let previous = Frame::from_number((active & !(page - 1)) >> 12);
            let _ = kernel_core::cpu::switch_address_space(previous);
        }
        earliest
    }
}

/// Write up to `maxevents` packed `epoll_event` records into user memory.
pub fn write_epoll_events(
    events_ptr: u64,
    maxevents: usize,
    events: &[(u32, u64)],
) -> KernelResult<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let len = maxevents
        .checked_mul(EPOLL_EVENT_SIZE as usize)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(buffer) = crate::user_mem::user_slice_mut(events_ptr, len) else {
        return Err(KernelError::Fault);
    };
    Ok(write_epoll_events_buffer(buffer, events))
}

/// `write_epoll_events` for completion paths that hold `PROCESSES`.
pub fn write_epoll_events_for(
    root: Frame,
    events_ptr: u64,
    maxevents: usize,
    events: &[(u32, u64)],
) -> KernelResult<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let len = maxevents
        .checked_mul(EPOLL_EVENT_SIZE as usize)
        .ok_or(KernelError::InvalidArgument)?;
    let Some(buffer) = crate::user_mem::user_slice_mut_for(root, events_ptr, len) else {
        return Err(KernelError::Fault);
    };
    Ok(write_epoll_events_buffer(buffer, events))
}

/// Serialize ready events into an already validated byte buffer.
pub fn write_epoll_events_buffer(buffer: &mut [u8], events: &[(u32, u64)]) -> usize {
    for (index, (event_events, data)) in events.iter().enumerate() {
        let offset = index * EPOLL_EVENT_SIZE as usize;
        buffer[offset..offset + 4].copy_from_slice(&event_events.to_le_bytes());
        buffer[offset + 4..offset + 12].copy_from_slice(&data.to_le_bytes());
    }
    events.len()
}
