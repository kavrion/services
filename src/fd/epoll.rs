//! Epoll descriptors: neutral interest list, control operations and readiness.
//!
//! An epoll descriptor is an ordinary [`FdObject::Epoll`] entry backed by a
//! shared [`EpollState`]. `dup`, `dup2`, `dup3` and `fork` clone the `Arc`, so
//! duplicates watch the same interest list, like any other open file.
//!
//! Registration interest uses semantic [`Interest`] flags and collected events
//! return semantic [`Readiness`] snapshots; ABI personalities translate wire
//! event masks and control operations at the syscall boundary.
//!
//! Lock order: the epoll interest lock is taken after the descriptor table and
//! the epoll object lock are released, and above the descriptor table/pipe
//! locks used by [`fd_poll`]. No path takes the interest lock while holding
//! another per-object lock, so the order is acyclic.
//!
//! [`FdObject::Epoll`]: super::table::FdObject::Epoll
//! [`fd_poll`]: super::poll::fd_poll

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::ops::fd_is_open;
use super::poll::{fd_poll_state, special_poll_readiness};
use super::readiness::{EpollOp, Interest, Readiness};
use super::table::{FdObject, fd_insert, fd_object, fd_slot_token};

/// Neutral default maximum number of events returned by one epoll
/// collection: unlimited until an ABI personality installs its own policy.
pub const DEFAULT_EPOLL_LIMIT: usize = usize::MAX;

static EPOLL_LIMIT: AtomicUsize = AtomicUsize::new(DEFAULT_EPOLL_LIMIT);

/// Current service epoll event limit.
pub fn epoll_limit() -> usize {
    EPOLL_LIMIT.load(Ordering::Acquire)
}

/// Replace the service epoll event limit.
pub fn set_epoll_limit(limit: usize) {
    EPOLL_LIMIT.store(limit, Ordering::Release);
}

/// Validate an event count against the configured service limit.
pub fn validate_epoll_count(maxevents: usize) -> KernelResult<()> {
    if maxevents > epoll_limit() {
        Err(KernelError::InvalidArgument)
    } else {
        Ok(())
    }
}

/// One registered descriptor and its per-registration edge state.
#[derive(Clone, Copy)]
struct Registration {
    fd: u64,
    interest: Interest,
    data: u64,
    token: u32,
    /// Set once an edge-triggered event has been reported; cleared when the
    /// descriptor stops being ready or the interest is re-armed.
    edge_seen: bool,
    /// Readiness observed on the last collection for this registration.
    last_readiness: Readiness,
    /// Descriptor counter (pipe bytes/eventfd count) observed last.
    last_counter: Option<u64>,
    /// Socket activity generation observed last.
    last_activity: Option<u64>,
    /// Disarmed by a one-shot delivery until modify.
    oneshot_disabled: bool,
}

/// Retained wake notification hook for callers that only know a wakeup
/// happened. Edge-triggered freshness is tracked per registration in
/// [`epoll_collect`], so unrelated descriptor activity never re-arms it.
pub fn note_activity() {}

/// Shared interest list of an epoll descriptor.
pub struct EpollState {
    /// `(fd, interest, data, token)` entries registered with control calls.
    ///
    /// `token` identifies one lifetime of the descriptor slot; when an fd is
    /// closed and its number is reused, the old token no longer matches and the
    /// stale interest is purged instead of making add fail with `EEXIST`.
    interests: SpinLock<Vec<Registration>>,
}

impl Default for EpollState {
    fn default() -> Self {
        Self::new()
    }
}

impl EpollState {
    pub fn new() -> Self {
        Self {
            interests: SpinLock::new(Vec::new()),
        }
    }

    /// Number of registered descriptors.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.interests.lock().len()
    }

    /// Whether no descriptor is registered.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.interests.lock().is_empty()
    }

    /// Copy the current interest list for deadline scans.
    pub fn interests_snapshot(&self) -> Vec<(u64, Interest, u64)> {
        self.interests
            .lock()
            .iter()
            .map(|entry| (entry.fd, entry.interest, entry.data))
            .collect()
    }
}

impl core::fmt::Debug for EpollState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let interests = self.interests.lock().len();
        formatter
            .debug_struct("EpollState")
            .field("interests", &interests)
            .finish()
    }
}

/// Install a new epoll descriptor in `slot`.
///
/// `cloexec` records `O_CLOEXEC`. The caller validates the create flags
/// before this point.
pub fn fd_epoll_create(slot: usize, cloexec: bool) -> KernelResult<u64> {
    fd_insert(slot, FdObject::Epoll(Arc::new(EpollState::new())), cloexec)
}

/// Clone the shared state behind `epfd`.
///
/// `EBADF` when the descriptor is closed and `EINVAL` when it is not an epoll
/// descriptor.
pub fn fd_epoll_state(slot: usize, epfd: u64) -> KernelResult<Arc<EpollState>> {
    let object = fd_object(slot, epfd)?;
    let entry = object.lock();
    match &*entry {
        FdObject::Epoll(state) => Ok(Arc::clone(state)),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Whether `fd` supports `poll` (and therefore epoll control).
///
/// Anonymous files created by `memfd_create` are shmem-backed and pollable;
/// named VFS files, directories and `O_PATH` references are not, except paths
/// owned by the installed special poll provider and terminal descriptors.
fn epoll_target_is_pollable(slot: usize, fd: u64) -> bool {
    match crate::fd::fd_fs_class(slot, fd) {
        Ok(crate::fd::FdFsClass::File(path)) => match path {
            None => true,
            Some(path) => {
                super::poll::special_poll_handles(&path)
                    || crate::fd::fd_is_tty(slot, fd) == Some(true)
            }
        },
        Ok(crate::fd::FdFsClass::Mount | crate::fd::FdFsClass::FsContext) => false,
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Apply a neutral epoll control operation.
///
/// `fd` must be open in `slot`; watching the epoll descriptor itself, adding a
/// duplicate and removing/modifying an unregistered descriptor return
/// `EINVAL`, `EEXIST` and `ENOENT` respectively.
pub fn fd_epoll_ctl(
    slot: usize,
    epfd: u64,
    op: EpollOp,
    fd: u64,
    interest: Interest,
    data: u64,
) -> KernelResult<()> {
    let state = fd_epoll_state(slot, epfd)?;
    if fd == epfd {
        return Err(KernelError::InvalidArgument);
    }
    if !fd_is_open(slot, fd) {
        return Err(KernelError::BadHandle);
    }
    if !epoll_target_is_pollable(slot, fd) {
        // Regular files, directories and `O_PATH` descriptors have no poll
        // implementation; Linux rejects them with EPERM and callers such as
        // systemd fall back to inotify/timers instead of spinning on an
        // always-ready descriptor.
        return Err(KernelError::NotPermitted);
    }

    if let Ok(target) = fd_epoll_state(slot, fd)
        && (Arc::ptr_eq(&state, &target) || epoll_watches(slot, &target, &state, 6))
    {
        return Err(KernelError::InvalidArgument);
    }
    let token = fd_slot_token(slot, fd).ok_or(KernelError::BadHandle)?;
    let mut interests = state.interests.lock();
    let mut index = interests.iter().position(|entry| entry.fd == fd);
    if let Some(found) = index
        && interests[found].token != token
    {
        // The old descriptor was closed and this number was reused: drop the
        // stale interest just like Linux auto-removes closed fds.
        interests.swap_remove(found);
        index = None;
    }
    match op {
        EpollOp::Add => {
            if index.is_some() {
                return Err(KernelError::AlreadyExists);
            }
            interests.push(Registration {
                fd,
                interest,
                data,
                token,
                edge_seen: false,
                last_readiness: Readiness::NONE,
                last_counter: None,
                last_activity: None,
                oneshot_disabled: false,
            });
            Ok(())
        }
        EpollOp::Delete => match index {
            Some(index) => {
                interests.swap_remove(index);
                Ok(())
            }
            None => Err(KernelError::NotFound),
        },
        EpollOp::Modify => match index {
            Some(index) => {
                interests[index] = Registration {
                    fd,
                    interest,
                    data,
                    token,
                    edge_seen: false,
                    last_readiness: Readiness::NONE,
                    last_counter: None,
                    last_activity: None,
                    oneshot_disabled: false,
                };
                Ok(())
            }
            None => Err(KernelError::NotFound),
        },
    }
}

/// True when `state` watches `needle` directly or transitively.
fn epoll_watches(slot: usize, state: &EpollState, needle: &Arc<EpollState>, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let interests = state.interests.lock().clone();
    for entry in interests {
        let Ok(object) = fd_object(slot, entry.fd) else {
            continue;
        };
        let nested = {
            let locked = object.lock();
            match &*locked {
                FdObject::Epoll(nested) => Some(Arc::clone(nested)),
                _ => None,
            }
        };
        if let Some(nested) = nested
            && (Arc::ptr_eq(&nested, needle) || epoll_watches(slot, &nested, needle, depth - 1))
        {
            return true;
        }
    }
    false
}

/// Readiness of an epoll descriptor itself when polled directly or watched
/// through another epoll instance.
///
/// Linux epoll descriptors are pollable: they report read readiness while the
/// interest list has at least one ready descriptor. This is how libinput's
/// epoll fd (registered in the Wayland event loop's own epoll) wakes the
/// compositor when an evdev node becomes readable. The readiness probe is
/// non-destructive: it never consumes edge state of the inner interests, so
/// the real epoll wait on the inner descriptor still observes the event.
/// Recursion is bounded so a pathological cyclic registration cannot exhaust
/// the kernel stack.
pub fn epoll_fd_poll(slot: usize, state: &EpollState, request: Readiness) -> Readiness {
    if !request.contains(Readiness::READABLE) {
        return Readiness::NONE;
    }
    let ready = epoll_ready(slot, state, 4);
    if ready.is_empty() {
        Readiness::NONE
    } else {
        Readiness::READABLE
    }
}

fn epoll_ready(slot: usize, state: &EpollState, depth: usize) -> Readiness {
    let interests = state.interests.lock().clone();
    for entry in interests {
        if entry.oneshot_disabled || fd_slot_token(slot, entry.fd) != Some(entry.token) {
            continue;
        }
        let request = entry.interest.request_readiness();
        let Ok(object) = fd_object(slot, entry.fd) else {
            continue;
        };
        let (nested, special) = {
            let mut locked = object.lock();
            let nested = match &*locked {
                FdObject::Epoll(nested) => Some(Arc::clone(nested)),
                _ => None,
            };
            let special = if nested.is_none() {
                match &mut *locked {
                    FdObject::File(file) => {
                        match (file.path.as_deref(), &mut file.special_poll_state) {
                            (Some(path), state) => {
                                special_poll_readiness(path, request, state, false)
                            }
                            (None, _) => None,
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            (nested, special)
        };
        let readiness = if let Some(nested) = nested {
            if depth == 0 {
                continue;
            }
            epoll_ready(slot, &nested, depth - 1).intersect(request)
        } else if let Some(readiness) = special {
            readiness
        } else {
            fd_poll_state(slot, entry.fd, request).readiness
        };
        if readiness.is_empty() || readiness.contains(Readiness::INVALID) {
            continue;
        }
        if entry.interest.contains(Interest::EDGE_TRIGGERED)
            && entry.edge_seen
            && readiness == entry.last_readiness
        {
            continue;
        }
        return Readiness::READABLE;
    }
    Readiness::NONE
}

/// Collect up to `maxevents` ready events from `state`.
///
/// The caller must run with the address space of `slot` active. Stale entries
/// whose descriptor was closed are removed from the interest list; a closed
/// descriptor is never reported to userspace (Linux also drops it).
pub fn epoll_collect(slot: usize, state: &EpollState, maxevents: usize) -> Vec<(Readiness, u64)> {
    let mut ready = Vec::new();
    let mut interests = state.interests.lock();
    let mut index = 0;
    while index < interests.len() {
        let entry = interests[index];
        if fd_slot_token(slot, entry.fd) != Some(entry.token) {
            interests.swap_remove(index);
            continue;
        }
        if entry.oneshot_disabled {
            index += 1;
            continue;
        }
        let polled = fd_poll_state(slot, entry.fd, entry.interest.request_readiness());
        let readiness = polled.readiness;
        if readiness.contains(Readiness::INVALID) {
            interests.swap_remove(index);
            continue;
        }
        let edge = entry.interest.contains(Interest::EDGE_TRIGGERED);
        let oneshot = entry.interest.contains(Interest::ONESHOT);
        if readiness.is_empty() {
            // Readiness went away: re-arm an edge-triggered interest so the
            // next transition is reported again. One-shot stays disarmed
            // until modify even if readiness cycles.
            if edge {
                interests[index].edge_seen = false;
            }
            interests[index].last_readiness = Readiness::NONE;
            interests[index].last_counter = polled.counter;
            interests[index].last_activity = polled.edge_activity;
            index += 1;
            continue;
        }
        if ready.len() >= maxevents {
            index += 1;
            continue;
        }
        if edge {
            let readiness_changed = readiness != entry.last_readiness;
            let counter_fresh = match (entry.last_counter, polled.counter) {
                (Some(previous), Some(current)) => {
                    let grew = current > previous;
                    let shrank = current < previous;
                    (grew && readiness.contains(Readiness::READABLE))
                        || (shrank && readiness.contains(Readiness::WRITABLE))
                }
                _ => false,
            };
            let activity_fresh = match (entry.last_activity, polled.edge_activity) {
                (Some(previous), Some(current)) => current != previous,
                _ => false,
            };
            let fresh = !entry.edge_seen || readiness_changed || counter_fresh || activity_fresh;
            // Always record what this registration observed so a counter that
            // only decreased (for example a pipe read that left bytes behind)
            // does not look like new data later.
            interests[index].last_readiness = readiness;
            interests[index].last_counter = polled.counter;
            interests[index].last_activity = polled.edge_activity;
            if !fresh {
                index += 1;
                continue;
            }
            interests[index].edge_seen = true;
            if oneshot {
                interests[index].oneshot_disabled = true;
            }
            ready.push((readiness, entry.data));
        } else {
            if oneshot {
                interests[index].oneshot_disabled = true;
            }
            ready.push((readiness, entry.data));
        }
        index += 1;
    }
    ready
}

#[cfg(test)]
mod nested_tests;
#[cfg(test)]
mod tests;
