//! Descriptor-rights passing helpers for local sockets.
//!
//! An outgoing rights payload keeps its references alive by cloning the
//! shared `FdObject` handles from the sender table into an opaque payload
//! carried by `kernel-net` with the message. No hidden sender descriptors are
//! allocated, so attaching descriptor references does not consume sender
//! table slots.
//!
//! Receiving installs the shared object references directly into the receiver
//! table with [`fd_install_shared`], which enforces the receiver's neutral
//! descriptor-table capacity and soft descriptor limit. The receiver gets the
//! same open file description as the sender: socket options,
//! `accept`/`listen`, address queries, peer credentials, `shutdown`, pipe ends
//! and regular-file cursor/flags all work without a forwarding wrapper.
//! Dropping a queued or truncated payload releases the references
//! automatically.
//!
//! The ABI adapter parses/encodes its descriptor-rights control message and
//! hands the neutral [`SocketRights`] descriptor list to this module.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::fd::{FdObject, fd_install_shared, fd_object};

/// Neutral list of descriptor numbers attached to a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketRights {
    descriptors: Vec<i32>,
}

impl SocketRights {
    /// Empty rights list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wrap an existing descriptor list.
    pub fn from_descriptors(descriptors: Vec<i32>) -> Self {
        Self { descriptors }
    }

    /// Append one descriptor number.
    pub fn push(&mut self, descriptor: i32) {
        self.descriptors.push(descriptor);
    }

    /// Borrow the descriptor numbers in order.
    pub fn descriptors(&self) -> &[i32] {
        &self.descriptors
    }

    /// Consume the rights list and return its descriptor numbers.
    pub fn into_descriptors(self) -> Vec<i32> {
        self.descriptors
    }

    /// Whether the message carries no descriptor rights.
    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    /// Number of attached descriptors.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    /// Reserve room for additional descriptor numbers.
    pub fn reserve(&mut self, additional: usize) {
        self.descriptors.reserve(additional);
    }
}

/// Opaque payload attached to one local-socket message carrying shared fds.
pub struct RightsPayload {
    objects: SpinLock<Vec<Arc<SpinLock<FdObject>>>>,
}

impl RightsPayload {
    fn new(objects: Vec<Arc<SpinLock<FdObject>>>) -> Self {
        Self {
            objects: SpinLock::new(objects),
        }
    }

    /// Remove every shared object reference, transferring ownership.
    fn take_objects(&self) -> Vec<Arc<SpinLock<FdObject>>> {
        let mut guard = self.objects.lock();
        let mut taken = Vec::new();
        core::mem::swap(&mut *guard, &mut taken);
        taken
    }
}

/// Validate and clone every descriptor from `rights`.
///
/// A negative or closed descriptor returns `BadHandle`; previously cloned
/// references are dropped automatically.
pub fn intake_rights(
    slot: usize,
    rights: &SocketRights,
) -> KernelResult<Vec<Arc<dyn Any + Send + Sync>>> {
    if rights.is_empty() {
        return Ok(Vec::new());
    }
    let mut objects = Vec::with_capacity(rights.len());
    for raw in rights.descriptors() {
        if *raw < 0 {
            return Err(KernelError::BadHandle);
        }
        let object = fd_object(slot, *raw as u64)?;
        objects.push(object);
    }
    let payload: Arc<dyn Any + Send + Sync> = Arc::new(RightsPayload::new(objects));
    Ok(alloc::vec![payload])
}

/// Receive up to `max_fds` descriptors into `receiver_slot`.
///
/// Returns the installed descriptor numbers and whether at least one received
/// descriptor could not be delivered (control truncation or receiver
/// descriptor-table limit pressure). Undelivered references are dropped before
/// returning, and the payloads are emptied so their later drop is a no-op.
pub fn deliver_rights(
    receiver_slot: usize,
    handles: &[Arc<dyn Any + Send + Sync>],
    max_fds: usize,
    cloexec: bool,
) -> (Vec<i32>, bool) {
    let mut objects = Vec::new();
    for handle in handles {
        if let Ok(payload) = Arc::clone(handle).downcast::<RightsPayload>() {
            objects.extend(payload.take_objects());
        }
    }
    let total = objects.len();
    if total == 0 {
        return (Vec::new(), false);
    }
    let mut installed = Vec::new();
    let mut failed = false;
    for (index, object) in objects.into_iter().enumerate() {
        if index >= max_fds || failed {
            drop(object);
            continue;
        }
        match fd_install_shared(receiver_slot, object, cloexec) {
            Ok(fd) => match i32::try_from(fd) {
                Ok(fd) => installed.push(fd),
                Err(_) => failed = true,
            },
            Err(_) => failed = true,
        }
    }
    let truncated = installed.len() < total;
    (installed, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::test_support;
    use kernel_core::task::TaskState;

    #[test]
    fn delivery_is_bounded_by_the_receiver_descriptor_limit() {
        let _vfs = crate::vfs::TEST_LOCK.lock();
        let _table = test_support::TABLE_TEST_LOCK.lock();
        crate::vfs::init().unwrap();
        test_support::clear();
        test_support::install(0, 100, TaskState::Running);
        test_support::install(1, 200, TaskState::Running);
        test_support::set_current(0);
        crate::fd::fd_close_all(0);
        crate::fd::fd_close_all(1);
        crate::fd::fd_init(0).unwrap();
        crate::fd::fd_init(1).unwrap();
        test_support::set_nofile_soft_limit(1, 4);

        let rights = SocketRights::from_descriptors(alloc::vec![0, 1]);
        let handles = intake_rights(0, &rights).unwrap();
        let (installed, truncated) = deliver_rights(1, &handles, 8, false);
        assert_eq!(installed, alloc::vec![3]);
        assert!(truncated);

        crate::fd::fd_close_all(1);
        crate::fd::fd_close_all(0);
        crate::fd::fd_init(0).unwrap();
        test_support::clear();
    }
}
