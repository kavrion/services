//! Neutral filesystem-notification masks for the descriptor service.
//!
//! The service uses its own compact bit layout, independent from any
//! userspace ABI. The `abi-linux` personality translates its public mask values
//! into these bits when registering a watch and translates queued event masks
//! back when serializing records.

/// Bitmask of notification events and watch-control flags.
pub type NotifyMask = u32;

/// File was accessed.
pub const ACCESS: NotifyMask = 1 << 2;
/// File was modified or truncated.
pub const MODIFY: NotifyMask = 1 << 3;
/// Metadata changed.
pub const ATTRIB: NotifyMask = 1 << 4;
/// Writable descriptor was closed.
pub const CLOSE_WRITE: NotifyMask = 1 << 5;
/// Read-only descriptor was closed.
pub const CLOSE_NOWRITE: NotifyMask = 1 << 6;
/// File was opened.
pub const OPEN: NotifyMask = 1 << 7;
/// File or directory was moved away.
pub const MOVED_FROM: NotifyMask = 1 << 8;
/// File or directory was moved in.
pub const MOVED_TO: NotifyMask = 1 << 9;
/// Entry was created in a watched directory.
pub const CREATE: NotifyMask = 1 << 10;
/// Entry was deleted from a watched directory.
pub const DELETE: NotifyMask = 1 << 11;
/// Watched object itself was deleted.
pub const DELETE_SELF: NotifyMask = 1 << 12;
/// Watched object itself was moved.
pub const MOVE_SELF: NotifyMask = 1 << 13;
/// Backing mount was unmounted.
pub const UNMOUNT: NotifyMask = 1 << 14;
/// Queue overflow marker.
pub const OVERFLOW: NotifyMask = 1 << 15;
/// Watch was removed automatically or explicitly.
pub const IGNORED: NotifyMask = 1 << 16;
/// Watch only a directory.
pub const ONLY_DIR: NotifyMask = 1 << 17;
/// Do not follow a final symlink.
pub const NO_FOLLOW: NotifyMask = 1 << 18;
/// Suppress child events after unlink.
pub const EXCLUDE_UNLINK: NotifyMask = 1 << 19;
/// Fail if the watch already exists.
pub const CREATE_ONLY: NotifyMask = 1 << 20;
/// Merge the new mask into an existing watch.
pub const MERGE: NotifyMask = 1 << 21;
/// Event refers to a directory.
pub const IS_DIR: NotifyMask = 1 << 22;
/// Remove the watch after its first event.
pub const ONE_SHOT: NotifyMask = 1 << 23;
/// Mask of every notification event bit.
pub const EVENT_SET: NotifyMask = 0x0000_3ffc;
