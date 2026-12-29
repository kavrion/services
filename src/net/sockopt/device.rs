//! Neutral interface-name value used by device-binding options.

use kernel_core::{KernelError, KernelResult};

use super::MAX_DEVICE_NAME;

/// Fixed-size neutral interface name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceName {
    bytes: [u8; MAX_DEVICE_NAME],
    len: u8,
}

impl DeviceName {
    /// Empty interface name (socket not bound to a device).
    pub const fn empty() -> Self {
        Self {
            bytes: [0; MAX_DEVICE_NAME],
            len: 0,
        }
    }

    /// Create a device name from raw interface bytes.
    ///
    /// Names longer than [`MAX_DEVICE_NAME`] are rejected; the ABI adapter
    /// performs its own wire-length validation before calling this.
    pub fn from_bytes(raw: &[u8]) -> KernelResult<Self> {
        if raw.len() > MAX_DEVICE_NAME {
            return Err(KernelError::InvalidArgument);
        }
        let mut bytes = [0; MAX_DEVICE_NAME];
        bytes[..raw.len()].copy_from_slice(raw);
        let len = u8::try_from(raw.len()).map_err(|_| KernelError::InvalidArgument)?;
        Ok(Self { bytes, len })
    }

    /// Stored interface bytes without any terminator.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Stored interface name as UTF-8, or an empty string when invalid.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Whether the device name is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Length of the stored interface name in bytes.
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }
}
