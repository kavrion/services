//! Neutral per-process security policy support.
//!
//! `no_new_privs` is a kernel-wide process flag that suppresses privilege
//! transitions on `exec`. ABI personalities can register lifecycle hooks at
//! boot to keep their own per-slot policy state (for example syscall filtering
//! in a personality crate) synchronized with process creation and
//! destruction. Without an installed hook the lifecycle notifications are
//! no-ops.

use core::sync::atomic::{AtomicUsize, Ordering};

use kernel_core::KernelResult;
use kernel_core::task::TaskState;

use crate::signals::{self, Disposition, SYSCALL_TRAP};

use super::exit::terminate_slot;
use super::signal::action_for_slot;
use super::table::PROCESSES;

/// Lifecycle callback invoked when a process slot is destroyed or recycled.
pub type SlotHook = fn(usize);
/// Lifecycle callback invoked when a child slot inherits policy state.
pub type InheritHook = fn(usize, usize);

/// Registered slot reset hook; zero means no policy is active.
static POLICY_RESET_HOOK: AtomicUsize = AtomicUsize::new(0);
/// Registered slot inheritance hook; zero means no policy is active.
static POLICY_INHERIT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the boot-time slot reset hook for ABI policies.
///
/// Boot composition installs the hook once; replacing it is only intended for
/// tests and host setups. There is no teardown because the policy state lives
/// for the lifetime of the kernel.
pub fn set_policy_reset_hook(hook: SlotHook) {
    POLICY_RESET_HOOK.store(hook as usize, Ordering::Release);
}

/// Install the boot-time slot inheritance hook for ABI policies.
///
/// Boot composition installs the hook once; replacing it is only intended for
/// tests and host setups. There is no teardown because the policy state lives
/// for the lifetime of the kernel.
pub fn set_policy_inherit_hook(hook: InheritHook) {
    POLICY_INHERIT_HOOK.store(hook as usize, Ordering::Release);
}

/// Notify the active ABI policy that `slot` was destroyed or recycled.
pub fn policy_reset_slot(slot: usize) {
    let raw = POLICY_RESET_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    // SAFETY: only `set_policy_reset_hook` writes this atomic and it always
    // stores a function pointer with the `SlotHook` signature.
    let hook: SlotHook = unsafe { core::mem::transmute(raw) };
    hook(slot);
}

/// Notify the active ABI policy that `child` inherits `parent`'s state.
pub fn policy_inherit_slot(parent: usize, child: usize) {
    let raw = POLICY_INHERIT_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    // SAFETY: only `set_policy_inherit_hook` writes this atomic and it always
    // stores a function pointer with the `InheritHook` signature.
    let hook: InheritHook = unsafe { core::mem::transmute(raw) };
    hook(parent, child);
}

fn current_policy_slot(table: &super::table::ProcessTable) -> usize {
    if table
        .slots
        .get(table.current)
        .and_then(|slot| slot.as_ref())
        .is_some()
    {
        table.current
    } else {
        0
    }
}

/// Return whether the calling slot has `no_new_privs` set.
pub fn no_new_privs() -> bool {
    let table = PROCESSES.lock();
    let slot = current_policy_slot(&table);
    table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .is_some_and(|process| process.no_new_privs)
}

/// Set the irreversible `no_new_privs` flag on the calling slot.
///
/// Before the process table exists this is a successful no-op so early host
/// dispatch tests preserve the historical `prctl` contract.
pub fn set_no_new_privs() -> KernelResult<()> {
    let mut table = PROCESSES.lock();
    let slot = current_policy_slot(&table);
    if let Some(process) = table.slots.get_mut(slot).and_then(|slot| slot.as_mut()) {
        process.no_new_privs = true;
    }
    Ok(())
}

/// Apply a trapping policy verdict to the calling task.
///
/// Forces the internal syscall-trap event pending with its block mask cleared;
/// an ignored event is treated as lethal so the verdict can never be
/// swallowed. A blocked task is made runnable so the trap is delivered.
pub fn force_policy_trap() {
    let mut table = PROCESSES.lock();
    let current = table.current;
    let trap = SYSCALL_TRAP;
    let bit = signals::signal_bit(trap);
    let action = action_for_slot(current, trap);
    if signals::disposition(action, trap) == Disposition::Ignore {
        terminate_slot(&mut table, current, trap, false);
        return;
    }
    let Some(process) = table.slots.get_mut(current).and_then(|slot| slot.as_mut()) else {
        return;
    };
    process.sig_pending |= bit;
    process.sig_blocked &= !bit;
    if process.state == TaskState::Blocked {
        process.state = TaskState::Runnable;
    }
}

/// Terminate the calling task for a security policy violation.
///
/// With `kill_group == false` only the current slot is terminated; with
/// `kill_group == true` every slot sharing its thread-group ID is terminated.
/// Exits carry the internal syscall-trap signal number.
pub fn terminate_current_for_policy(kill_group: bool) {
    let mut table = PROCESSES.lock();
    let current = table.current;
    let trap = SYSCALL_TRAP;
    if !kill_group {
        terminate_slot(&mut table, current, trap, false);
        return;
    }
    let Some(tgid) = table
        .slots
        .get(current)
        .and_then(|slot| slot.as_ref())
        .map(|process| process.tgid)
    else {
        return;
    };
    let mut targets = alloc::vec::Vec::new();
    for (index, slot) in table.slots.iter().enumerate() {
        if slot.as_ref().is_some_and(|process| process.tgid == tgid) {
            targets.push(index);
        }
    }
    for index in targets {
        terminate_slot(&mut table, index, trap, false);
    }
}
