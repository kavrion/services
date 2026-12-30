//! Fault-tolerant user-memory helpers.
//!
//! Every read/write validates the modelled user range and copies through the
//! TCB [`kernel_core::user_copy`] primitives. No kernel code dereferences a
//! user virtual address: kernel buffers are owned `Vec`s and mutable user
//! buffers are committed through the validated copy path, so SMAP stays active
//! with `RFLAGS.AC` clear and malformed pointers return `Fault` instead of
//! raising a kernel page fault.
//!
//! Host tests (`cfg(test)`/`test-support`) use a real host page mapped inside
//! the modelled user window and the TCB host-test helpers.

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;
use core::ops::{Deref, DerefMut};

use kernel_core::mem::Frame;
use kernel_core::user_space::{USER_HIGH_BASE, USER_HIGH_LIMIT};
use kernel_core::{KernelError, KernelResult};

use kernel_core::arch::x86_64::syscall::{USER_BASE, USER_LIMIT};

/// Maximum length of one `argv`/`envp` string (excluding the NUL).
pub const MAX_EXEC_STRING: usize = 128 * 1024;

/// Maximum number of `argv` entries accepted by `execve`.
pub const MAX_EXEC_ARGS: usize = 4096;
/// Maximum number of `envp` entries accepted by `execve`.
pub const MAX_EXEC_ENVP: usize = 4096;
/// Total byte budget for `argv`/`envp` strings and pointers (2 MiB).
pub const MAX_EXEC_TOTAL: usize = 2 * 1024 * 1024;

const _: () = assert!(MAX_EXEC_STRING == 128 * 1024);
const _: () = assert!(MAX_EXEC_ARGS >= 4096);
const _: () = assert!(MAX_EXEC_ENVP >= MAX_EXEC_ARGS);
const _: () = assert!(MAX_EXEC_TOTAL == 2 * 1024 * 1024);

const PAGE_BYTES: u64 = kernel_core::mem::PAGE_SIZE as u64;
const PAGE_MASK: u64 = PAGE_BYTES - 1;

/// Owned copy of a read-only user buffer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserRead {
    data: Vec<u8>,
}

impl UserRead {
    fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Underlying bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Consume the buffer.
    pub fn into_vec(self) -> Vec<u8> {
        self.data
    }
}

impl Deref for UserRead {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl AsRef<[u8]> for UserRead {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Owned kernel buffer for a writable user range.
///
/// The buffer is initialized from the current user contents so partial updates
/// preserve untouched bytes. Call [`UserWrite::commit`] after filling it to
/// copy the bytes back into user memory and report any validation or write
/// failure. Dropping without committing leaves user memory unchanged.
pub struct UserWrite {
    root: Option<Frame>,
    ptr: u64,
    data: Vec<u8>,
}

impl UserWrite {
    fn with_data(root: Option<Frame>, ptr: u64, data: Vec<u8>) -> Self {
        Self { root, ptr, data }
    }

    /// Mutable view of the kernel buffer.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Immutable view of the kernel buffer.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Copy the buffer back into user memory.
    pub fn commit(self) -> KernelResult<()> {
        self.write_back()
    }

    fn write_back(&self) -> KernelResult<()> {
        if self.data.is_empty() {
            return Ok(());
        }
        backend::write_bytes(self.root, self.ptr, &self.data)
    }
}

impl Deref for UserWrite {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for UserWrite {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// Read a plain-old-data value from a validated user buffer.
pub fn read_user<T: Copy>(ptr: u64) -> KernelResult<T> {
    backend::read_value(ptr)
}

/// Write a plain-old-data value into a validated user buffer.
pub fn write_user<T: Copy>(ptr: u64, value: T) -> KernelResult<()> {
    backend::write_value(ptr, &value)
}

/// Write a little-endian `u64` into a validated user buffer.
pub fn write_user_u64(ptr: u64, value: u64) -> KernelResult<()> {
    backend::write_bytes(None, ptr, &value.to_le_bytes())
}

/// Read eight bytes from a validated user range as a little-endian `u64`.
pub fn read_user_u64(ptr: u64) -> KernelResult<u64> {
    let bytes = read_user::<[u8; 8]>(ptr)?;
    Ok(u64::from_le_bytes(bytes))
}

/// Copy a NUL-terminated string from the user window.
///
/// `max` is the maximum accepted string length, excluding the NUL. Returns
/// `Fault` for a null or out-of-window pointer (or a missing NUL at the window
/// edge), `NameTooLong` when the NUL lies beyond `max`, and `InvalidArgument`
/// for non-UTF-8 data.
pub fn user_cstr(ptr: u64, max: usize) -> KernelResult<String> {
    if ptr == 0 {
        return Err(KernelError::Fault);
    }
    let region_end = user_region_end(ptr).ok_or(KernelError::Fault)?;
    let remaining = region_end - ptr;
    let limit = u64::try_from(max)
        .map_err(|_| KernelError::NameTooLong)?
        .saturating_add(1);
    let scan_len = remaining.min(limit);

    let mut value = Vec::new();
    let mut offset = 0u64;
    while offset < scan_len {
        let current = ptr.checked_add(offset).ok_or(KernelError::Fault)?;
        let in_page = current & PAGE_MASK;
        let chunk = (scan_len - offset).min(PAGE_BYTES - in_page);
        let chunk_len = usize::try_from(chunk).map_err(|_| KernelError::Fault)?;
        let bytes = backend::read_bytes(None, current, chunk_len)?;
        if let Some(nul) = bytes.iter().position(|byte| *byte == 0) {
            let length = usize::try_from(offset).map_err(|_| KernelError::Fault)? + nul;
            if length > max {
                return Err(KernelError::NameTooLong);
            }
            value
                .try_reserve_exact(length)
                .map_err(|_| KernelError::NoMemory)?;
            value.extend_from_slice(&bytes[..nul]);
            let text = core::str::from_utf8(&value).map_err(|_| KernelError::InvalidArgument)?;
            let mut string = String::new();
            string
                .try_reserve_exact(text.len())
                .map_err(|_| KernelError::NoMemory)?;
            string.push_str(text);
            return Ok(string);
        }
        value
            .try_reserve_exact(bytes.len())
            .map_err(|_| KernelError::NoMemory)?;
        value.extend_from_slice(&bytes);
        offset += chunk;
    }

    Err(if remaining < limit {
        KernelError::Fault
    } else {
        KernelError::NameTooLong
    })
}

/// Read a NULL-terminated `u64` pointer array from user memory.
pub fn user_string_array(ptr: u64, max: usize) -> KernelResult<Vec<String>> {
    if ptr == 0 {
        return Ok(Vec::new());
    }
    if user_region_end(ptr).is_none() {
        return Err(KernelError::Fault);
    }

    let mut cursor = ptr;
    read_string_array(
        max,
        || {
            let raw = read_user_u64(cursor)?;
            cursor = cursor.checked_add(8).ok_or(KernelError::Fault)?;
            Ok((raw != 0).then_some(raw))
        },
        |raw| user_cstr(raw, MAX_EXEC_STRING).map_err(exec_string_error),
    )
}

/// Map a string-copy failure inside `execve` to the exec error.
pub fn exec_string_error(error: KernelError) -> KernelError {
    match error {
        KernelError::NameTooLong => KernelError::ArgumentListTooLong,
        other => other,
    }
}

/// Collect up to `max` entries from a lazy string source.
pub fn read_string_array(
    max: usize,
    mut next: impl FnMut() -> KernelResult<Option<u64>>,
    mut decode: impl FnMut(u64) -> KernelResult<String>,
) -> KernelResult<Vec<String>> {
    let mut values = Vec::new();
    while let Some(raw) = next()? {
        if values.len() >= max {
            return Err(KernelError::ArgumentListTooLong);
        }
        values.try_reserve(1).map_err(|_| KernelError::NoMemory)?;
        values.push(decode(raw)?);
    }
    Ok(values)
}

/// Validate a user read-only buffer and copy it into an owned buffer.
pub fn user_slice(ptr: u64, len: usize) -> Option<UserRead> {
    if len == 0 {
        return None;
    }
    backend::read_bytes(None, ptr, len).ok().map(UserRead::new)
}

/// Validate and copy a read-only user buffer against an explicit address-space
/// root (completion paths holding `PROCESSES`).
pub fn user_slice_for(root: Frame, ptr: u64, len: usize) -> Option<UserRead> {
    if len == 0 {
        return None;
    }
    backend::read_bytes(Some(root), ptr, len)
        .ok()
        .map(UserRead::new)
}

/// Validate a writable user buffer and return a kernel buffer to fill.
pub fn user_slice_mut(ptr: u64, len: usize) -> Option<UserWrite> {
    if len == 0 {
        return None;
    }
    backend::write_buffer(None, ptr, len).ok()
}

/// Validate a writable user buffer against an explicit address-space root.
pub fn user_slice_mut_for(root: Frame, ptr: u64, len: usize) -> Option<UserWrite> {
    if len == 0 {
        return None;
    }
    backend::write_buffer(Some(root), ptr, len).ok()
}

/// Whether `[ptr, ptr + len)` is a readable user range in the current address
/// space (faulting lazy pages in when necessary).
pub fn validate_user_read(ptr: u64, len: usize) -> bool {
    backend::validate_range(None, ptr, len, false).is_ok()
}

/// Whether `[ptr, ptr + len)` is a writable user range in the current address
/// space (faulting lazy/COW pages in when necessary).
pub fn validate_user_write(ptr: u64, len: usize) -> bool {
    backend::validate_range(None, ptr, len, true).is_ok()
}

/// Whether `[ptr, ptr + len)` is writable in the address space rooted at
/// `root` (non-blocking completion-path check).
pub fn validate_user_write_for(root: Frame, ptr: u64, len: usize) -> bool {
    backend::validate_range(Some(root), ptr, len, true).is_ok()
}

/// Copy a read-only user range into an owned vector.
pub fn read_user_bytes(ptr: u64, len: usize) -> KernelResult<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    backend::read_bytes(None, ptr, len)
}

/// Copy a kernel slice into a writable user range.
pub fn write_user_bytes(ptr: u64, data: &[u8]) -> KernelResult<()> {
    if data.is_empty() {
        return Ok(());
    }
    backend::write_bytes(None, ptr, data)
}

fn user_region_end(ptr: u64) -> Option<u64> {
    if (USER_BASE..USER_LIMIT).contains(&ptr) {
        Some(USER_LIMIT)
    } else if (USER_HIGH_BASE..USER_HIGH_LIMIT).contains(&ptr) {
        Some(USER_HIGH_LIMIT)
    } else {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
mod backend {
    use super::*;

    fn legacy_range(ptr: u64, len: usize) -> KernelResult<()> {
        let len = u64::try_from(len).map_err(|_| KernelError::Fault)?;
        if len == 0 {
            return Ok(());
        }
        let end = ptr.checked_add(len).ok_or(KernelError::Fault)?;
        let low = ptr >= USER_BASE && end <= USER_LIMIT;
        let high = ptr >= USER_HIGH_BASE && end <= USER_HIGH_LIMIT;
        (low || high).then_some(()).ok_or(KernelError::Fault)
    }

    pub(super) fn validate_range(
        _root: Option<Frame>,
        ptr: u64,
        len: usize,
        _write: bool,
    ) -> KernelResult<()> {
        legacy_range(ptr, len)
    }

    pub(super) fn read_value<T: Copy>(ptr: u64) -> KernelResult<T> {
        legacy_range(ptr, size_of::<T>())?;
        kernel_core::user_copy::host::read_value(ptr)
    }

    pub(super) fn write_value<T: Copy>(ptr: u64, value: &T) -> KernelResult<()> {
        legacy_range(ptr, size_of::<T>())?;
        kernel_core::user_copy::host::write_value(ptr, value)
    }

    pub(super) fn read_bytes(_root: Option<Frame>, ptr: u64, len: usize) -> KernelResult<Vec<u8>> {
        legacy_range(ptr, len)?;
        kernel_core::user_copy::host::read_bytes(ptr, len)
    }

    pub(super) fn write_bytes(_root: Option<Frame>, ptr: u64, data: &[u8]) -> KernelResult<()> {
        legacy_range(ptr, data.len())?;
        kernel_core::user_copy::host::write_bytes(ptr, data)
    }

    pub(super) fn write_buffer(
        _root: Option<Frame>,
        ptr: u64,
        len: usize,
    ) -> KernelResult<UserWrite> {
        legacy_range(ptr, len)?;
        let data = kernel_core::user_copy::host::read_bytes(ptr, len)?;
        Ok(UserWrite::with_data(None, ptr, data))
    }
}

#[cfg(not(any(test, feature = "test-support")))]
mod backend {
    use super::*;

    use kernel_core::paging::IdentityPageMemory;
    use kernel_core::user_copy::{self, DirectMap, copy_from_user_with, copy_to_user_with};
    use kernel_core::user_space::UserAccess;

    fn root_or_fault(root: Option<Frame>) -> KernelResult<Frame> {
        match root {
            Some(root) => Ok(root),
            None => crate::process::current_root().ok_or(KernelError::Fault),
        }
    }

    pub(super) fn read_value<T: Copy>(ptr: u64) -> KernelResult<T> {
        let root = root_or_fault(None)?;
        match user_copy::read_user_value::<T>(root, ptr) {
            Ok(value) => Ok(value),
            Err(KernelError::Fault) => {
                if !crate::process::fault_in_user_range(root, ptr, size_of::<T>(), false) {
                    return Err(KernelError::Fault);
                }
                user_copy::read_user_value::<T>(root, ptr)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn write_value<T: Copy>(ptr: u64, value: &T) -> KernelResult<()> {
        let root = root_or_fault(None)?;
        match user_copy::write_user_value(root, ptr, value) {
            Ok(()) => Ok(()),
            Err(KernelError::Fault) => {
                if !crate::process::fault_in_user_range(root, ptr, size_of::<T>(), true) {
                    return Err(KernelError::Fault);
                }
                user_copy::write_user_value(root, ptr, value)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn validate_range(
        root: Option<Frame>,
        ptr: u64,
        len: usize,
        write: bool,
    ) -> KernelResult<()> {
        let explicit = root.is_some();
        let root = root_or_fault(root)?;
        let faulted = if explicit {
            crate::process::fault_in_user_range_try(root, ptr, len, write)
        } else {
            crate::process::fault_in_user_range(root, ptr, len, write)
        };
        if !faulted {
            return Err(KernelError::Fault);
        }
        let len = u64::try_from(len).map_err(|_| KernelError::Fault)?;
        kernel_core::user_space::validate_user_range(
            &IdentityPageMemory,
            root,
            ptr,
            len,
            if write {
                UserAccess::Write
            } else {
                UserAccess::Read
            },
        )
        .map_err(|_| KernelError::Fault)
    }

    pub(super) fn read_bytes(root: Option<Frame>, ptr: u64, len: usize) -> KernelResult<Vec<u8>> {
        let explicit = root.is_some();
        let root = root_or_fault(root)?;
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .map_err(|_| KernelError::NoMemory)?;
        data.resize(len, 0);
        match copy_from_user_with(&IdentityPageMemory, &DirectMap, root, ptr, &mut data) {
            Ok(()) => Ok(data),
            Err(KernelError::Fault) => {
                let faulted = if explicit {
                    crate::process::fault_in_user_range_try(root, ptr, len, false)
                } else {
                    crate::process::fault_in_user_range(root, ptr, len, false)
                };
                if !faulted {
                    return Err(KernelError::Fault);
                }
                copy_from_user_with(&IdentityPageMemory, &DirectMap, root, ptr, &mut data)?;
                Ok(data)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn write_bytes(root: Option<Frame>, ptr: u64, data: &[u8]) -> KernelResult<()> {
        let explicit = root.is_some();
        let root = root_or_fault(root)?;
        match copy_to_user_with(&IdentityPageMemory, &DirectMap, root, ptr, data) {
            Ok(()) => Ok(()),
            Err(KernelError::Fault) => {
                let faulted = if explicit {
                    crate::process::fault_in_user_range_try(root, ptr, data.len(), true)
                } else {
                    crate::process::fault_in_user_range(root, ptr, data.len(), true)
                };
                if !faulted {
                    return Err(KernelError::Fault);
                }
                copy_to_user_with(&IdentityPageMemory, &DirectMap, root, ptr, data)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn write_buffer(
        root: Option<Frame>,
        ptr: u64,
        len: usize,
    ) -> KernelResult<UserWrite> {
        let explicit = root.is_some();
        let root = root_or_fault(root)?;
        let faulted = if explicit {
            crate::process::fault_in_user_range_try(root, ptr, len, true)
        } else {
            crate::process::fault_in_user_range(root, ptr, len, true)
        };
        if !faulted {
            return Err(KernelError::Fault);
        }
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .map_err(|_| KernelError::NoMemory)?;
        data.resize(len, 0);
        match copy_from_user_with(&IdentityPageMemory, &DirectMap, root, ptr, &mut data) {
            Ok(()) => Ok(UserWrite::with_data(Some(root), ptr, data)),
            Err(KernelError::Fault) => {
                let retry = if explicit {
                    crate::process::fault_in_user_range_try(root, ptr, len, false)
                } else {
                    crate::process::fault_in_user_range(root, ptr, len, false)
                };
                if !retry {
                    return Err(KernelError::Fault);
                }
                copy_from_user_with(&IdentityPageMemory, &DirectMap, root, ptr, &mut data)?;
                Ok(UserWrite::with_data(Some(root), ptr, data))
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_string_error_maps_name_too_long() {
        assert_eq!(
            exec_string_error(KernelError::NameTooLong),
            KernelError::ArgumentListTooLong
        );
        assert_eq!(exec_string_error(KernelError::Fault), KernelError::Fault);
    }

    #[test]
    fn lazy_string_array_enforces_limit_and_memory_errors() {
        let mut index = 0u64;
        let values = read_string_array(
            2,
            || {
                index += 1;
                Ok((index <= 2).then_some(index))
            },
            |raw| Ok(alloc::format!("v{raw}")),
        )
        .unwrap();
        assert_eq!(values, ["v1", "v2"]);
        let result = read_string_array(1, || Ok(Some(1)), |raw| Ok(raw.to_string()));
        assert_eq!(result, Err(KernelError::ArgumentListTooLong));
    }

    #[test]
    fn user_write_buffer_preserves_initial_bytes() {
        let buffer = UserWrite::with_data(None, 0, alloc::vec![1, 2, 3, 4]);
        assert_eq!(buffer.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(buffer.len(), 4);
    }
}
