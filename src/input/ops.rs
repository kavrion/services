//! Neutral input device operations, event codec and ABI ioctl hooks.
//!
//! The Linux evdev ioctl surface and event/abs wire layouts live in the
//! `abi-linux` personality. It installs an [`InputEventCodec`] for
//! `read`/`write` and an [`InputIoctlHook`] for `ioctl`, then drives the typed
//! [`InputDeviceOps`] methods exposed by the service layer.

use kernel_core::KernelResult;
use kernel_core::sync::SpinLock;
use kernel_gfx::input::InputEvent;

use super::evdev::{
    AbsInfo, InputInfo, KEY_BITS_BYTES, LED_BITS_BYTES, SND_BITS_BYTES, SW_BITS_BYTES,
};

/// Timestamp clock selected for an open input descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimestampClock {
    #[default]
    Monotonic,
    Realtime,
}

/// Codec bridging neutral input events and an ABI wire record.
///
/// `record_size` is the size of one encoded event. `encode` renders one
/// neutral event (with its timestamp and clock selection) into `out`;
/// `decode` parses one output record written by userland into a neutral event.
#[derive(Clone, Copy)]
pub struct InputEventCodec {
    pub record_size: usize,
    pub encode: fn(&InputEvent, TimestampClock, &mut [u8]) -> bool,
    pub decode: fn(&[u8]) -> Option<InputEvent>,
}

static EVENT_CODEC: SpinLock<Option<InputEventCodec>> = SpinLock::new(None);

/// Install the ABI event codec used by `read`/`write` on input files.
pub fn set_event_codec(codec: InputEventCodec) {
    *EVENT_CODEC.lock() = Some(codec);
}

/// Clear the installed event codec (host tests).
pub fn clear_event_codec() {
    *EVENT_CODEC.lock() = None;
}

/// Whether an event codec is installed.
pub fn event_codec_installed() -> bool {
    EVENT_CODEC.lock().is_some()
}

pub(crate) fn event_codec() -> Option<InputEventCodec> {
    *EVENT_CODEC.lock()
}

/// Typed operations exposed by one open input device.
///
/// Errors are neutral [`KernelError`] values; the ABI personality translates
/// them to `errno` values at the syscall boundary.
pub trait InputDeviceOps: Send + Sync {
    /// Snapshot of the device metadata (ids, strings and capability bitmaps).
    fn info(&self) -> KernelResult<InputInfo>;

    /// Timestamp clock selected for this open file.
    fn clock(&self) -> TimestampClock;

    /// Select the timestamp clock for this open file.
    fn set_clock(&self, clock: TimestampClock) -> KernelResult<()>;

    /// Current pressed-key/button bitmap.
    fn key_state(&self) -> KernelResult<[u8; KEY_BITS_BYTES]>;

    /// Current LED bitmap.
    fn led_state(&self) -> KernelResult<[u8; LED_BITS_BYTES]>;

    /// Current sound bitmap.
    fn snd_state(&self) -> KernelResult<[u8; SND_BITS_BYTES]>;

    /// Current switch bitmap.
    fn sw_state(&self) -> KernelResult<[u8; SW_BITS_BYTES]>;

    /// Absolute axis information for `axis`.
    fn abs_info(&self, axis: usize) -> KernelResult<AbsInfo>;

    /// Update absolute axis information for `axis`.
    fn set_abs_info(&self, axis: usize, info: AbsInfo) -> KernelResult<()>;

    /// Current software key-repeat delay and period in milliseconds.
    fn repeat(&self) -> KernelResult<(u32, u32)>;

    /// Update software key-repeat delay and period in milliseconds.
    fn set_repeat(&self, delay_ms: u32, period_ms: u32) -> KernelResult<()>;

    /// Multitouch slot value for `code`, or `InvalidArgument` for non-MT codes.
    fn multitouch_value(&self, code: u16, slot: usize) -> KernelResult<i32>;

    /// Exclusively grab the device for this open file.
    fn grab(&self) -> KernelResult<()>;

    /// Release this open file's exclusive grab.
    fn ungrab(&self) -> KernelResult<()>;

    /// Number of force-feedback effect slots, or 0 when unsupported.
    fn force_feedback_capacity(&self) -> KernelResult<usize>;

    /// Upload an opaque force-feedback effect payload; returns the assigned
    /// slot id. `id` is `None` when the caller requested automatic allocation.
    fn force_feedback_upload(&self, id: Option<u32>, payload: &[u8]) -> KernelResult<u32>;

    /// Erase one force-feedback effect slot.
    fn force_feedback_erase(&self, id: u32) -> KernelResult<()>;
}

/// Handler for raw ABI ioctl requests on an input file.
pub type InputIoctlHook = fn(&dyn InputDeviceOps, u32, u64) -> KernelResult<i64>;

static IOCTL_HOOK: SpinLock<Option<InputIoctlHook>> = SpinLock::new(None);

/// Install the ABI input ioctl dispatcher.
pub fn set_ioctl_hook(hook: InputIoctlHook) {
    *IOCTL_HOOK.lock() = Some(hook);
}

/// Clear the installed input ioctl dispatcher (host tests).
pub fn clear_ioctl_hook() {
    *IOCTL_HOOK.lock() = None;
}

/// Whether an input ioctl dispatcher is installed.
pub fn ioctl_hook_installed() -> bool {
    IOCTL_HOOK.lock().is_some()
}

pub(crate) fn ioctl_hook() -> Option<InputIoctlHook> {
    *IOCTL_HOOK.lock()
}
