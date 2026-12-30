//! High-stack convenience wrappers over the generic `exec::stack` builder.
//!
//! The concrete auxiliary-vector tags/values are supplied by the registered
//! ABI profile; this module only binds the neutral high-stack window and the
//! executable-name/random-area conventions used by biased images.

use alloc::string::String;

use kernel_core::KernelResult;

use crate::exec::stack::{self, AuxvInput, StackFrame, StackKind};
use crate::user::{USER_HIGH_STACK_BOTTOM, USER_HIGH_STACK_TOP};

/// Build the dynamic initial stack for a biased image.
///
/// The frame layout and auxiliary-vector pairs come from the registered
/// [`StackKind::Dynamic`] profile. `execfn` and `random` areas are always
/// present for this stack kind.
pub fn build_stack(
    argv: &[String],
    envp: &[String],
    execfn: &str,
    auxv: &AuxvInput,
    random: &[u8; 16],
) -> KernelResult<StackFrame> {
    build_stack_with_top(argv, envp, execfn, auxv, random, USER_HIGH_STACK_TOP)
}

/// Build the dynamic initial stack with an explicit randomized top address.
pub fn build_stack_with_top(
    argv: &[String],
    envp: &[String],
    execfn: &str,
    auxv: &AuxvInput,
    random: &[u8; 16],
    stack_top: u64,
) -> KernelResult<StackFrame> {
    if !(USER_HIGH_STACK_BOTTOM..=USER_HIGH_STACK_TOP).contains(&stack_top) {
        return Err(kernel_core::KernelError::InvalidArgument);
    }
    stack::build_registered(
        StackKind::Dynamic,
        argv,
        envp,
        Some(execfn),
        Some(random),
        *auxv,
        stack_top,
        USER_HIGH_STACK_BOTTOM,
    )
}

/// Size in bytes of the dynamic initial stack for `argv`, `envp` and `execfn`.
///
/// Returns `None` when the frame does not fit in the 8 MiB high stack. Without
/// a registered profile the estimate uses zero auxv pairs; the authoritative
/// size before materialization always comes from the registered profile in
/// [`build_stack`].
pub fn stack_size(argv: &[String], envp: &[String], execfn: &str) -> Option<u64> {
    stack::size_registered(
        StackKind::Dynamic,
        argv,
        envp,
        Some(execfn),
        true,
        USER_HIGH_STACK_TOP,
        USER_HIGH_STACK_BOTTOM,
    )
}

/// Fill 16 bytes from the kernel CSPRNG (used by the dynamic stack builder).
pub fn random_bytes() -> [u8; 16] {
    crate::crypto::random::at_random()
}
