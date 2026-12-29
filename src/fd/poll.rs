//! Neutral descriptor readiness used by `poll` and `epoll`.
//!
//! Descriptor drivers, the readiness core and epoll registrations exchange
//! semantic [`Readiness`] and [`Interest`](super::readiness::Interest) values;
//! ABI personalities translate their wire event bits at the syscall boundary.
//! Console input reports readable only while UART data is pending, console
//! output is always writable, regular files are ready in both directions,
//! pipes expose buffered data, free space, EOF and broken-peer conditions,
//! eventfd counters report readable while non-zero and writable until the
//! counter reaches its maximum, PTY endpoints report queue readiness plus
//! hangup/error once the peer closes, and UDP/TCP sockets report queued data or
//! EOF and stream/stack readiness. Negative descriptors are handled by the
//! syscall layer (ignored) and a closed descriptor reports invalid.
//!
//! Special descriptors whose readiness is defined by an ABI view (for example
//! Linux procfs/sysfs attributes) are recognized by an optional
//! [`SpecialPollProvider`] installed by that personality. Without a provider,
//! every path follows the neutral regular-file or devfs rules.

use alloc::sync::Arc;

use kernel_core::sync::SpinLock;

use crate::pty::PtyReady;

use super::ops::is_devfs_console_file;
use super::readiness::Readiness;
use super::table::{FdObject, fd_object};

/// Optional provider for ABI-specific pollable paths.
///
/// An ABI personality that exposes special virtual files with poll support
/// (for example a Linux procfs mount table or sysctl) implements this trait
/// and installs it with [`set_special_poll_provider`]. Services never spell
/// those paths themselves.
pub trait SpecialPollProvider: Send + Sync {
    /// Whether this provider owns the readiness semantics of `path`.
    fn handles(&self, path: &str) -> bool;

    /// Opaque per-open state snapshot recorded when a descriptor is opened.
    fn open_state(&self, _path: &str) -> u64 {
        0
    }

    /// Readiness of `path` for `request`, updating `state` when `consume` is
    /// true. Implementations must not change `state` when `consume` is false
    /// so non-destructive peeks preserve edge notifications.
    fn readiness(
        &self,
        path: &str,
        request: Readiness,
        state: &mut u64,
        consume: bool,
    ) -> Readiness;
}

static SPECIAL_POLL_PROVIDER: SpinLock<Option<Arc<dyn SpecialPollProvider>>> = SpinLock::new(None);

/// Install the ABI-specific pollable-path provider.
pub fn set_special_poll_provider(provider: Arc<dyn SpecialPollProvider>) {
    *SPECIAL_POLL_PROVIDER.lock() = Some(provider);
}

/// Remove the ABI-specific pollable-path provider.
pub fn clear_special_poll_provider() {
    *SPECIAL_POLL_PROVIDER.lock() = None;
}

fn special_provider() -> Option<Arc<dyn SpecialPollProvider>> {
    SPECIAL_POLL_PROVIDER.lock().as_ref().map(Arc::clone)
}

/// Whether an installed provider owns poll readiness for `path`.
pub(crate) fn special_poll_handles(path: &str) -> bool {
    special_provider().is_some_and(|provider| provider.handles(path))
}

/// Snapshot the provider's opaque per-open state for `path`.
pub(crate) fn special_poll_open_state(path: Option<&str>) -> u64 {
    let Some(path) = path else {
        return 0;
    };
    special_provider()
        .filter(|provider| provider.handles(path))
        .map(|provider| provider.open_state(path))
        .unwrap_or(0)
}

/// Query provider-owned readiness for `path`, if a provider handles it.
pub(crate) fn special_poll_readiness(
    path: &str,
    request: Readiness,
    state: &mut u64,
    consume: bool,
) -> Option<Readiness> {
    let provider = special_provider()?;
    provider
        .handles(path)
        .then(|| provider.readiness(path, request, state, consume))
}

/// Readiness result plus an optional descriptor-owned counter used by
/// edge-triggered epoll to distinguish fresh activity from a static state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollState {
    pub readiness: Readiness,
    /// Pipe buffered bytes or eventfd counter. Other descriptors use `None`
    /// and rely on readiness transitions.
    pub counter: Option<u64>,
    /// Monotonic socket activity generation for edge-triggered epoll. Unlike
    /// `counter`, any change means a fresh edge for the reported direction.
    pub edge_activity: Option<u64>,
}

/// Compute the neutral readiness of `fd` for the requested `request` mask.
///
/// Error and hangup conditions are reported regardless of the request,
/// matching the compatible poll contract. An invalid descriptor returns
/// [`Readiness::INVALID`] so callers can distinguish it from a descriptor with
/// no events.
pub fn fd_poll(slot: usize, fd: u64, request: Readiness) -> Readiness {
    fd_poll_state(slot, fd, request).readiness
}

/// Compute the semantic readiness of `fd` for the requested `request` mask.
///
/// Negative descriptors are handled by the syscall layer; callers pass a
/// concrete descriptor number. An invalid descriptor reports
/// [`Readiness::INVALID`].
pub fn fd_readiness(slot: usize, fd: u64, request: Readiness) -> Readiness {
    fd_poll_state(slot, fd, request).readiness
}

/// Readiness plus the optional per-descriptor counter for epoll edge logic.
///
/// The counter is read from the object's `Debug` description because the
/// pipe/eventfd state layouts belong to sibling modules outside this change;
/// it is only inspected for descriptors that are already ready and stays
/// zero-allocation through a small field parser.
pub fn fd_poll_state(slot: usize, fd: u64, request: Readiness) -> PollState {
    let Ok(object) = fd_object(slot, fd) else {
        return PollState {
            readiness: Readiness::INVALID,
            counter: None,
            edge_activity: None,
        };
    };
    let mut entry = object.lock();
    // Signalfd readiness needs the process pending set, which is protected by
    // `PROCESSES`; release the object lock before taking it.
    let signalfd = match &*entry {
        FdObject::Signalfd(signalfd) => Some(alloc::sync::Arc::clone(signalfd)),
        _ => None,
    };
    if let Some(signalfd) = signalfd {
        drop(entry);
        let (readable, _) = signalfd.poll(slot);
        return PollState {
            readiness: if readable && request.contains(Readiness::READABLE) {
                Readiness::READABLE
            } else {
                Readiness::NONE
            },
            counter: None,
            edge_activity: None,
        };
    }
    let mut counter = None;
    let mut edge_activity = None;
    let readiness = match &mut *entry {
        FdObject::Console { read, write, .. } => {
            let mut readiness = Readiness::NONE;
            if *read
                && request.contains(Readiness::READABLE)
                && crate::console_io::console_has_input()
            {
                readiness = readiness.union(Readiness::READABLE);
            }
            if *write && request.contains(Readiness::WRITABLE) {
                readiness = readiness.union(Readiness::WRITABLE);
            }
            readiness
        }
        // Regular files and directories never block, except paths owned by a
        // special poll provider and devfs console nodes which follow UART
        // input readiness like `FdObject::Console`.
        FdObject::File(file) => {
            let special = match (file.path.as_deref(), &mut file.special_poll_state) {
                (Some(path), state) => special_poll_readiness(path, request, state, true),
                (None, _) => None,
            };
            if let Some(readiness) = special {
                readiness
            } else if is_devfs_console_file(file) {
                let access = file.access_flags() & 0o3;
                let mut readiness = Readiness::NONE;
                if access != 0o1
                    && request.contains(Readiness::READABLE)
                    && crate::console_io::console_has_input()
                {
                    readiness = readiness.union(Readiness::READABLE);
                }
                if access != 0o0 && request.contains(Readiness::WRITABLE) {
                    readiness = readiness.union(Readiness::WRITABLE);
                }
                readiness
            } else {
                request.intersect(Readiness::READABLE.union(Readiness::WRITABLE))
            }
        }
        FdObject::CharDevice(object) => object.device.poll(request),
        FdObject::PipeRead(end) => {
            counter = debug_counter(end.pipe_arc().as_ref(), "buffered");
            let (ready, hangup) = end.poll_read();
            let mut readiness = Readiness::NONE;
            if ready && request.contains(Readiness::READABLE) {
                readiness = readiness.union(Readiness::READABLE);
            }
            if hangup {
                readiness = readiness.union(Readiness::HANGUP);
            }
            readiness
        }
        FdObject::PipeWrite(end) => {
            counter = debug_counter(end.pipe_arc().as_ref(), "buffered");
            let (ready, error) = end.poll_write();
            let mut readiness = Readiness::NONE;
            if ready && request.contains(Readiness::WRITABLE) {
                readiness = readiness.union(Readiness::WRITABLE);
            }
            if error {
                readiness = readiness.union(Readiness::ERROR).union(Readiness::HANGUP);
            }
            readiness
        }
        FdObject::PipeDual(end) => {
            counter = debug_counter(end.clone_read().pipe_arc().as_ref(), "buffered");
            let (readable, read_hangup) = end.poll_read();
            let (writable, write_error) = end.poll_write();
            let mut readiness = Readiness::NONE;
            if readable && request.contains(Readiness::READABLE) {
                readiness = readiness.union(Readiness::READABLE);
            }
            if writable && request.contains(Readiness::WRITABLE) {
                readiness = readiness.union(Readiness::WRITABLE);
            }
            if read_hangup {
                readiness = readiness.union(Readiness::HANGUP);
            }
            if write_error {
                readiness = readiness.union(Readiness::ERROR).union(Readiness::HANGUP);
            }
            readiness
        }
        // Polling an epoll descriptor reports read readiness while it has
        // ready events; nested epoll instances are supported recursively.
        FdObject::Epoll(state) => super::epoll::epoll_fd_poll(slot, state.as_ref(), request),
        FdObject::Namespace(_) => Readiness::NONE,
        FdObject::Eventfd(eventfd) => {
            counter = debug_counter(eventfd.as_ref(), "count");
            let (readable, writable) = eventfd.poll();
            let mut readiness = Readiness::NONE;
            if readable && request.contains(Readiness::READABLE) {
                readiness = readiness.union(Readiness::READABLE);
            }
            if writable && request.contains(Readiness::WRITABLE) {
                readiness = readiness.union(Readiness::WRITABLE);
            }
            readiness
        }
        FdObject::Inotify(inotify) => {
            if inotify.poll().0 && request.contains(Readiness::READABLE) {
                Readiness::READABLE
            } else {
                Readiness::NONE
            }
        }
        // Readiness of a signalfd was handled above without the object lock.
        FdObject::Signalfd(_) => Readiness::NONE,
        FdObject::Timerfd(timerfd) => {
            if timerfd.poll().0 && request.contains(Readiness::READABLE) {
                Readiness::READABLE
            } else {
                Readiness::NONE
            }
        }
        FdObject::PtyMaster(end) | FdObject::PtySlave(end) => pty_readiness(end.ready(), request),
        FdObject::Socket(socket) => {
            edge_activity = socket.edge_activity();
            let readable = socket.readable();
            let writable = socket.writable();
            let mut readiness = Readiness::NONE;
            if readable && request.contains(Readiness::READABLE) {
                readiness = readiness.union(Readiness::READABLE);
            }
            if writable && request.contains(Readiness::WRITABLE) {
                readiness = readiness.union(Readiness::WRITABLE);
            }
            if socket.hangup() {
                readiness = readiness.union(Readiness::HANGUP);
            }
            readiness
        }
        // Filesystem-context, mount and dma-buf descriptors have no poll
        // readiness.
        FdObject::FsContext(_) | FdObject::Mount(_) | FdObject::DmaBuf(_) => Readiness::NONE,
    };
    PollState {
        readiness,
        counter,
        edge_activity,
    }
}

/// Parser for a `name: <integer>` field in a `Debug` representation.
struct FieldProbe<'a> {
    field: &'a [u8],
    matched: usize,
    phase: u8,
    value: u64,
    has_digit: bool,
    done: bool,
}

impl core::fmt::Write for FieldProbe<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for &byte in text.as_bytes() {
            if self.done {
                break;
            }
            match self.phase {
                0 => {
                    if byte == self.field[self.matched] {
                        self.matched += 1;
                        if self.matched == self.field.len() {
                            self.phase = 1;
                        }
                    } else if byte == self.field[0] {
                        self.matched = 1;
                        if self.matched == self.field.len() {
                            self.phase = 1;
                        }
                    } else {
                        self.matched = 0;
                    }
                }
                1 => {
                    if byte == b':' {
                        self.phase = 2;
                    }
                }
                2 => {
                    if byte.is_ascii_digit() {
                        self.value = u64::from(byte - b'0');
                        self.has_digit = true;
                        self.phase = 3;
                    } else if byte != b' ' {
                        self.phase = 1;
                    }
                }
                _ => {
                    if byte.is_ascii_digit() {
                        self.value = self
                            .value
                            .saturating_mul(10)
                            .saturating_add(u64::from(byte - b'0'));
                    } else if self.has_digit {
                        self.done = true;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Extract a numeric `Debug` field without allocating.
fn debug_counter(value: &impl core::fmt::Debug, field: &str) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    let mut probe = FieldProbe {
        field: field.as_bytes(),
        matched: 0,
        phase: 0,
        value: 0,
        has_digit: false,
        done: false,
    };
    let _ = core::fmt::write(&mut probe, format_args!("{value:?}"));
    (probe.has_digit && (probe.done || probe.phase == 3)).then_some(probe.value)
}

/// Map a PTY readiness snapshot to neutral readiness.
fn pty_readiness(ready: PtyReady, request: Readiness) -> Readiness {
    let mut readiness = Readiness::NONE;
    if ready.readable && request.contains(Readiness::READABLE) {
        readiness = readiness.union(Readiness::READABLE);
    }
    if ready.writable && request.contains(Readiness::WRITABLE) {
        readiness = readiness.union(Readiness::WRITABLE);
    }
    if ready.error {
        readiness = readiness.union(Readiness::ERROR);
    }
    if ready.hangup {
        readiness = readiness.union(Readiness::HANGUP);
    }
    readiness
}

#[cfg(test)]
mod pty_tests;
#[cfg(test)]
mod tests;
