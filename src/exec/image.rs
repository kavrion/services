//! Neutral executable-image contract and ABI-installed format hooks.
//!
//! `kernel-services` owns path resolution, VFS/initramfs selection, address
//! space replacement and image materialization. The active ABI personality
//! registers an [`ImageFormat`] that parses and validates its executable
//! format, extracts neutral load segments and reports an optional interpreter.
//! A native-only build installs no format hook and therefore never interprets
//! another personality's executable format.
//!
//! Concrete executable-format parsing (including any compatibility ELF64
//! adapter) belongs to the ABI personality; this module only carries the
//! neutral image description and hook contract.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// Supported executable placement class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    /// Position-fixed image mapped at its link addresses.
    Fixed,
    /// Position-independent image that needs a load bias.
    PositionIndependent,
}

/// Permissions requested by one loadable image segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl SegmentPermissions {
    /// Whether the segment would be mapped writable and executable.
    pub const fn is_write_execute(&self) -> bool {
        self.write && self.execute
    }
}

/// One loadable image segment expressed in file and virtual-address terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageSegment {
    /// File offset of the segment contents.
    pub offset: u64,
    /// Number of file-backed bytes (`0..=mem_size`).
    pub file_size: u64,
    /// Virtual address before any load bias.
    pub vaddr: u64,
    /// Memory size including the zero-filled tail.
    pub mem_size: u64,
    pub permissions: SegmentPermissions,
}

/// Neutral description of a parsed executable image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageInfo {
    pub kind: ImageKind,
    /// Entry virtual address before any load bias.
    pub entry: u64,
    /// Loadable segments in image order.
    pub segments: Vec<ImageSegment>,
    /// Optional interpreter path requested by the image.
    pub interpreter: Option<String>,
    /// Virtual address of the program-header table before any load bias.
    pub phdr_vaddr: Option<u64>,
    /// Number of program-header entries.
    pub phnum: u64,
    /// Whether the image requests an executable stack.
    pub executable_stack: bool,
}

/// Hook table registered by the active ABI personality's image format.
#[derive(Clone, Copy, Debug)]
pub struct ImageFormat {
    /// Parse and validate `data`. `Ok(None)` means `data` is not an image of
    /// this format; malformed images return a typed error.
    pub parse: fn(&[u8]) -> KernelResult<Option<ImageInfo>>,
    /// Inspect a leading file probe (`prefix`) of a file whose total size is
    /// `file_size` and whose loader bound is `max_bytes`, returning the number
    /// of leading bytes required to load the image (`None` when not this
    /// format). Services use it to skip trailing non-loaded data in large
    /// files without interpreting a concrete image format.
    pub required_prefix: fn(&[u8], u64, u64) -> KernelResult<Option<u64>>,
}

static IMAGE_FORMAT: SpinLock<Option<ImageFormat>> = SpinLock::new(None);

/// Install the active ABI image-format hook.
pub fn set_image_format_hook(format: ImageFormat) {
    *IMAGE_FORMAT.lock() = Some(format);
}

/// Whether an image-format hook is currently installed.
pub fn image_format_hook_registered() -> bool {
    IMAGE_FORMAT.lock().is_some()
}

/// Clear the image-format hook (host tests and teardown).
pub fn clear_image_format_hook() {
    *IMAGE_FORMAT.lock() = None;
}

/// Parse `data` with the registered image format.
///
/// Returns `Ok(None)` when no hook is installed or the hook does not recognize
/// the bytes as its format.
pub fn parse_image(data: &[u8]) -> KernelResult<Option<ImageInfo>> {
    let format = *IMAGE_FORMAT.lock();
    match format {
        Some(format) => (format.parse)(data),
        None => Ok(None),
    }
}

/// Parse `data` as an executable image or fail with a typed service error.
///
/// A missing hook is `NotSupported` (native-only profile); a recognized hook
/// that does not accept the bytes is `ExecFormatError`.
pub fn parse_image_required(data: &[u8]) -> KernelResult<ImageInfo> {
    if !image_format_hook_registered() {
        return Err(KernelError::NotSupported);
    }
    parse_image(data)?.ok_or(KernelError::ExecFormatError)
}

/// Ask the registered format how many leading bytes of a large file it needs.
pub(crate) fn required_prefix_bytes(
    prefix: &[u8],
    file_size: u64,
    max_bytes: u64,
) -> KernelResult<Option<u64>> {
    let format = *IMAGE_FORMAT.lock();
    match format {
        Some(format) => (format.required_prefix)(prefix, file_size, max_bytes),
        None => Ok(None),
    }
}
