//! Per-process file descriptor tables and pipe objects.
//!
//! Each process slot owns a fixed table of [`FD_MAX`] descriptors. The table
//! stores [`FdSlot`] entries whose object is shared through an `Arc` so `fork`
//! and the `dup` family can reference the same open file (and therefore the
//! same offset), pipe end, eventfd counter, PTY endpoint or UDP/TCP socket
//! without copying it. Cross-slot descriptor handoff uses [`fd_install_shared`] to
//! install the same reference in the receiver table, preserving the shared open
//! file description. `/dev/ptmx` and `/dev/pts/N` are intercepted in
//! [`fd_open`] and become [`FdObject::PtyMaster`]/[`FdObject::PtySlave`]
//! objects instead of VFS files; `socket(2)` descriptors become
//! [`FdObject::Socket`] (UDP or TCP), `eventfd(2)` descriptors become
//! [`FdObject::Eventfd`] and openings of a dynamic devtmpfs character node
//! become [`FdObject::CharDevice`] with its per-open driver object.
//!
//! Lock order is strict:
//!
//! 1. `PROCESSES` is taken only to answer [`crate::process::current_index`],
//!    to finish a pending pipe operation or to wake waiters, and is released
//!    before the descriptor table is touched (except for completion, which is
//!    documented in `process::pending`).
//! 2. `FD_TABLES` is taken to look up, clone, replace or remove a descriptor.
//! 3. The per-object `SpinLock<FdObject>` is taken after the table guard is
//!    released. Pipe operations clone the end `Arc`, release the object lock
//!    and only then take the pipe state lock.
//! 4. The pipe state lock is below the object lock; wake-ups run after it is
//!    released because they take `PROCESSES -> PENDING`.
//! 5. El registro de FIFOs con nombre (`fifo`) queda por encima del estado de
//!    los pipes y sólo guarda `Weak`, así que nunca mantiene vivo un pipe.
//! 6. VFS and inode locks are only ever taken while a file operation runs.
//!
//! The table guard is never held while a blocking read or write runs: the
//! object `Arc` is cloned and the guard dropped first. Console descriptors 0, 1
//! and 2 start as read-only stdin and write-only stdout/stderr; they are
//! ordinary descriptors and may be closed, duplicated or redirected.
//!
//! Removing a descriptor may drop the last `Arc` of a pipe end, whose `Drop`
//! wakes blocked pipe, `poll` and `epoll` waiters through `PROCESSES`. Table removals therefore detach the
//! removed slots and drop them after `FD_TABLES` is unlocked, preserving the
//! lock order above.

mod char;
mod dma_buf;
mod dup;
mod epoll;
mod eventfd;
mod fifo;
mod flock;
mod inotify;
mod mount;
mod namespace;
pub mod notify_mask;
mod ops;
mod pidfd;
mod pipe;
mod poll;
mod range;
mod readiness;
mod signalfd;
mod socket;
mod table;
mod timerfd;
mod wrappers;

#[cfg(test)]
mod tests;

pub use char::{fd_block_device, fd_char_ioctl, fd_char_mmap};
pub use dma_buf::{DmaBufObject, fd_dma_buf_get_active, fd_dma_buf_install_active};
pub use dma_buf::{fd_dma_buf_get, fd_dma_buf_install, fd_is_dma_buf};
pub use dup::{fd_dup, fd_dup_from, fd_dup2, fd_dup3};
pub use epoll::{
    DEFAULT_EPOLL_LIMIT, EpollState, epoll_collect, epoll_limit, fd_epoll_create, fd_epoll_ctl,
    fd_epoll_state, note_activity, set_epoll_limit, validate_epoll_count,
};
pub use eventfd::{Eventfd, EventfdFlags, fd_eventfd, fd_eventfd_object};
pub use flock::{
    flock_range, posix_record_owner, record_query, record_release_process, record_try_lock,
    record_unlock, try_lock as flock_try_lock,
};
/// Event-record prefix used by out-of-tree ABI tests that parse the serialized
/// record directly. Production services carry no wire layout.
#[cfg(any(test, feature = "test-support"))]
pub const INOTIFY_EVENT_HEADER: usize = 16;
pub use inotify::{
    INOTIFY_QUEUE_CAPACITY, Inotify, NotifyEvent, NotifyEventEncode, NotifyEventSize,
    fd_inotify_add_watch, fd_inotify_add_watch_fd, fd_inotify_init, fd_inotify_object,
    fd_inotify_rm_watch, fd_inotify_state, minimum_record_size as inotify_min_record_size,
    set_notify_codec,
};
pub use inotify::{
    has_active_watches, notify_attrib, notify_create, notify_delete, notify_modify, notify_move,
};
pub use mount::{
    FsConfigCommand, FsContextHook, FsContextOption, FsContextSupport, clear_fs_context_hook,
    fd_fs_check_context, fd_fsconfig, fd_fsmount, fd_fsopen, fd_is_mount_object, fd_mount_fd_path,
    fd_mount_setattr, fd_move_mount_to, fd_open_tree_detached, fd_open_tree_reference,
    set_fs_context_hook,
};
pub use namespace::{NamespaceFd, NamespaceKind, fd_setns};
pub use ops::parse_proc_fd_path;
pub use ops::{
    FdFsClass, LARGE_READ_BYPASS, fd_access, fd_add_seals, fd_add_seals_set, fd_close,
    fd_close_all, fd_close_cloexec, fd_console_readable, fd_copy, fd_dir_path, fd_fallocate,
    fd_flock_target, fd_flock_unlock, fd_fs_class, fd_get_cloexec, fd_get_seals, fd_get_seals_set,
    fd_icmp_socket_alloc, fd_init, fd_inode, fd_install_pty_slave, fd_is_console, fd_is_nonblock,
    fd_is_open, fd_is_tty, fd_lseek, fd_memfd_alloc, fd_next_dir_entry, fd_open, fd_pipe,
    fd_pipe_read, fd_pipe_write, fd_pread, fd_pty, fd_pty_nonblock, fd_pwrite, fd_read,
    fd_recorded_path, fd_reopen, fd_set_cloexec, fd_set_status_flags, fd_socket, fd_socket_alloc,
    fd_stat, fd_status_flags, fd_tcp_socket_alloc, fd_truncate, fd_unix_socket_alloc, fd_write,
};
pub use pidfd::{fd_pidfd_open, fd_pidfd_pid};
pub use pipe::{PIPE_CAPACITY, Pipe, PipeReadEnd, PipeWriteEnd};
pub use poll::{
    SpecialPollProvider, clear_special_poll_provider, fd_poll, fd_readiness,
    set_special_poll_provider,
};
pub use range::{close_range as fd_close_range, set_cloexec_range as fd_set_cloexec_range};
pub use readiness::{EpollOp, Interest, Readiness};
pub use signalfd::{
    QueuedSiginfo, Signalfd, SignalfdEvent, SignalfdEventEncode, SignalfdEventSize,
    encode_signalfd_event, fd_signalfd, fd_signalfd_object, fd_signalfd_update,
    notify_signalfd_signal, set_signalfd_codec, signalfd_event, signalfd_record_size,
    store_queued_siginfo, take_queued_siginfo,
};
pub use socket::{fd_socket_install, fd_tcp_accepted, fd_tcp_accepted_with_limit};
#[cfg(test)]
pub use table::FD_TABLE_STATIC_BYTES;
pub use table::{
    CharObject, FD_MAX, FdObject, FdSlot, FileObject, SealCodec, SealSet, clear_seal_codec,
    set_seal_codec,
};
pub use table::{fd_install_shared, fd_object, same_open_file};
pub use timerfd::epoll_next_deadline as timerfd_epoll_next_deadline;
pub use timerfd::{
    Timerfd, TimerfdCreateFlags, TimerfdSetFlags, fd_timerfd_create, fd_timerfd_object,
    fd_timerfd_state,
};
pub use wrappers::{
    access, close, dup, dup_min, dup2, dup3, eventfd, get_cloexec, is_console, is_open, is_tty,
    lseek, next_dir_entry, open, pipe, pipe_read_end, pipe_write_end, pread, pwrite, read,
    set_cloexec, set_status_flags, signalfd, stat_fd, status_flags, timerfd, write,
};
