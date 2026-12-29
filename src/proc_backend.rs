//! Neutral per-process metadata cache backing synthetic kernel views.
//!
//! The optional `abi-linux` personality formats and exposes Linux `/proc`
//! contracts from `abi_linux::linux_views`; this service only owns neutral
//! kernel-state bookkeeping shared by every personality: the boot command line,
//! bounded argv/executable snapshots, task names, thread-group membership,
//! hierarchy group paths and the bootstrap heap statistics hook.

use alloc::vec::Vec;
use kernel_core::sync::{Once, SpinLock};

mod commands;
mod support;
mod text;

use commands::*;

pub use commands::{
    ProcessCommand, clear_process_cgroups, encode_cmdline, inherit_command, process_cgroup_path,
    process_command, record_process_command, set_current_cmdline, set_current_exe,
    set_process_cgroup,
};
pub use support::{
    TASK_NAME_MAX, current_comm, retain_thread_groups, set_current_comm, set_task_comm, task_comm,
    thread_group_pairs,
};
pub use text::{heap_stats, set_heap_stats_hook};

/// Maximum stored boot command line, without a trailing NUL.
pub const BOOT_CMDLINE_MAX: usize = 512;

/// Bounded copy of the command line handed over by the boot loader.
struct BootCmdline {
    bytes: [u8; BOOT_CMDLINE_MAX],
    len: usize,
}

impl BootCmdline {
    const EMPTY: Self = Self {
        bytes: [0; BOOT_CMDLINE_MAX],
        len: 0,
    };

    fn set(&mut self, data: &[u8]) {
        let len = data.len().min(BOOT_CMDLINE_MAX);
        self.bytes[..len].copy_from_slice(&data[..len]);
        self.len = len;
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

static BOOT_CMDLINE: SpinLock<BootCmdline> = SpinLock::new(BootCmdline::EMPTY);
static INSTALL: Once = Once::new();

/// Replace the command line served to synthetic view backends.
///
/// The boot path calls this with the loader-supplied command line; host tests
/// use it directly. The value is bounded to [`BOOT_CMDLINE_MAX`] bytes and is
/// copied, so the caller keeps ownership of its buffer.
pub fn set_boot_cmdline(data: &[u8]) {
    BOOT_CMDLINE.lock().set(data);
}

/// Current boot command line payload.
pub fn boot_cmdline() -> Vec<u8> {
    BOOT_CMDLINE.lock().as_slice().to_vec()
}

/// Seed the initial task metadata.
///
/// Idempotent and personality-neutral: Linux view registration and device
/// naming live in `abi-linux`, while every profile can rely on this metadata
/// cache being initialized before a synthetic view is mounted.
pub fn install() {
    INSTALL.call_once(|| {
        update_command(1, Some(b"init\0"), Some(b"/init"));
    });
}

#[cfg(test)]
#[path = "proc_backend/desktop_tests.rs"]
mod desktop_tests;
#[cfg(test)]
#[path = "proc_backend/tests.rs"]
mod tests;
