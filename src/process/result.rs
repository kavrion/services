//! ABI-neutral result encoding for completed blocked syscalls.
//!
//! Services complete pending syscalls from a [`KernelResult`]: successes keep
//! their value and failures reduce to [`KernelError::as_status`]. The active
//! ABI personality installs an encoder at boot to translate that neutral value
//! into its own syscall result convention. Without an encoder the neutral value
//! is written unchanged.

use core::sync::atomic::{AtomicUsize, Ordering};

use kavrion_abi::AbiId;
use kernel_core::KernelResult;
use kernel_core::arch::x86_64::exceptions::InterruptFrame;
use kernel_core::arch::x86_64::syscall::set_frame_result;

use super::table::ProcessTable;

/// Translates a neutral result value for a personality into its raw frame value.
pub type AbiResultEncoder = fn(AbiId, i64) -> i64;

/// Registered result encoder; zero means the identity.
static RESULT_ENCODER: AtomicUsize = AtomicUsize::new(0);

/// Install the result encoder used when blocked syscalls complete.
///
/// Boot-time hook called once by the kernel composition; replacing the encoder
/// updates subsequent completions.
pub fn set_result_encoder(encoder: AbiResultEncoder) {
    RESULT_ENCODER.store(encoder as usize, Ordering::Release);
}

/// Encode a neutral result value for `abi_id`.
///
/// Returns `neutral` unchanged when no encoder is installed.
pub fn encode_result(abi_id: AbiId, neutral: i64) -> i64 {
    let raw = RESULT_ENCODER.load(Ordering::Acquire);
    if raw == 0 {
        return neutral;
    }
    // SAFETY: only `set_result_encoder` writes this atomic and it always
    // stores a function pointer with the `AbiResultEncoder` signature.
    let encoder: AbiResultEncoder = unsafe { core::mem::transmute(raw) };
    encoder(abi_id, neutral)
}

/// Complete a blocked syscall in `slot` with a neutral [`KernelResult`].
///
/// Success values are written unchanged; failures are encoded from
/// [`KernelError::as_status`] through [`encode_result`] using the slot's ABI
/// personality.
pub fn complete_slot_result(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    result: KernelResult<u64>,
) {
    let abi_id = table
        .slots
        .get(slot)
        .and_then(|slot| slot.as_ref())
        .map_or(AbiId::NATIVE, |process| process.abi_id);
    let raw = result
        .map(|value| value as i64)
        .unwrap_or_else(|error| error.as_status());
    set_frame_result(frame, encode_result(abi_id, raw));
}

/// Complete a blocked syscall in `slot` with a non-negative success value.
pub fn complete_slot_value(
    table: &mut ProcessTable,
    slot: usize,
    frame: *mut InterruptFrame,
    value: i64,
) {
    complete_slot_result(table, slot, frame, Ok(value as u64));
}
