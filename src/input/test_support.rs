//! Test-support helpers for the neutral input service.
//!
//! Enabled in host tests and through the `test-support` feature so the
//! `abi-linux` input ioctl tests can install fake devices and drive the
//! per-open file state without touching hardware.

use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};
use kernel_fs::char::Readiness;
use kernel_gfx::input::{EventQueue, InputEvent, PushOutcome};

use super::model::DeviceState;
use super::{INPUT_WHO, INPUTS, Input, InputDeviceInfo, InputFile, PRESENT, TimestampClock};

/// Remove every installed input device and reset the presence flag.
pub fn reset() {
    INPUTS.lock().clear();
    PRESENT.store(false, core::sync::atomic::Ordering::Release);
}

/// Install one fake device with default state.
pub fn install_info(info: InputDeviceInfo) -> KernelResult<()> {
    install_device(info, DeviceState::new())
}

/// Install one fake device with explicit state.
pub fn install_device(info: InputDeviceInfo, state: DeviceState) -> KernelResult<()> {
    let mut guard = INPUTS.lock();
    guard.push(Input {
        backend: None,
        queue: EventQueue::with_who(INPUT_WHO),
        clients: Vec::new(),
        info,
        state,
        grab: None,
    });
    PRESENT.store(true, core::sync::atomic::Ordering::Release);
    Ok(())
}

/// Number of installed fake devices.
pub fn device_count() -> usize {
    INPUTS.lock().len()
}

/// Mutate the metadata of one installed device.
pub fn mutate_info(device: usize, f: impl FnOnce(&mut InputDeviceInfo)) -> KernelResult<()> {
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    f(&mut input.info);
    Ok(())
}

/// Mutate the live state of one installed device.
pub fn mutate_state(device: usize, f: impl FnOnce(&mut DeviceState)) -> KernelResult<()> {
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    f(&mut input.state);
    Ok(())
}

/// Push one event into the shared (no-client) queue of `device`.
pub fn push_event(
    device: usize,
    event: InputEvent,
    sec: i64,
    usec: i64,
) -> KernelResult<PushOutcome> {
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    Ok(input.queue.push_at(sec, usec, event))
}

/// Open a per-file input state bound to `device`.
pub fn open_file(device: usize) -> KernelResult<Arc<InputFile>> {
    if device >= INPUTS.lock().len() {
        return Err(KernelError::DeviceNotFound);
    }
    Ok(Arc::new(InputFile::new(device)))
}

/// Current exclusive grab owner of `device`.
pub fn grab_owner(device: usize) -> Option<u64> {
    INPUTS.lock().get(device).and_then(|input| input.grab)
}

/// Release a grab for `device`/`file_id` (test convenience).
pub fn release_grab(device: usize, file_id: u64) {
    super::release_grab(device, file_id);
}

/// Push one event into a specific open client's queue.
pub fn push_to_file(
    device: usize,
    file_id: u64,
    event: InputEvent,
    sec: i64,
    usec: i64,
) -> KernelResult<PushOutcome> {
    let guard = INPUTS.lock();
    let input = guard.get(device).ok_or(KernelError::DeviceNotFound)?;
    let client = input
        .clients
        .iter()
        .find(|client| client.id == file_id)
        .ok_or(KernelError::NotFound)?;
    let client = Arc::clone(client);
    drop(guard);
    let mut queue = client.queue.lock();
    Ok(queue.push_at(sec, usec, event))
}

/// Pop neutral events for one file (or the shared queue) without a wire codec.
pub fn read_neutral(
    device: usize,
    file_id: Option<u64>,
    out: &mut [InputEvent],
) -> KernelResult<usize> {
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    input.drain();
    if let (Some(id), Some(owner)) = (file_id, input.grab)
        && owner != id
    {
        return Err(KernelError::WouldBlock);
    }
    let mut count = 0;
    if let Some(client) =
        file_id.and_then(|id| input.clients.iter().find(|client| client.id == id).cloned())
    {
        drop(guard);
        let mut queue = client.queue.lock();
        while count < out.len() {
            let Some(record) = queue.pop() else {
                break;
            };
            out[count] = record.event;
            count += 1;
        }
    } else {
        while count < out.len() {
            let Some(record) = input.queue.pop() else {
                break;
            };
            out[count] = record.event;
            count += 1;
        }
    }
    if count == 0 {
        Err(KernelError::WouldBlock)
    } else {
        Ok(count)
    }
}

/// Readiness seen by `poll` for one file or the shared queue.
pub fn poll_ready(device: usize, file_id: Option<u64>, request: Readiness) -> Readiness {
    super::poll_ready_for(device, file_id, request)
}

/// Default clock for tests.
pub const fn default_clock() -> TimestampClock {
    TimestampClock::Monotonic
}
