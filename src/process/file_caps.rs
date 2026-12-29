//! Neutral exec-image privilege metadata and policy hooks.
//!
//! The service records the generic privilege markers of an executable (mode
//! set-id bits, ownership, mount no-suid flag and an opaque privilege payload)
//! without interpreting any ABI format. A registered ABI policy hook reads and
//! validates the payload before commit and applies its credential transition
//! after exec. Without a hook the neutral fallback recomputes capabilities
//! with [`Credentials::after_exec`].

use alloc::vec::Vec;

use kernel_core::KernelResult;
use kernel_core::sync::SpinLock;
use kernel_fs::vfs::Inode;

use super::cred::Credentials;
use super::no_new_privs as process_no_new_privs;

/// Opaque privilege payload associated with an executable inode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilePrivilege {
    /// Raw payload owned by the active ABI policy.
    pub data: Vec<u8>,
}

/// Neutral metadata of an executable image used for the exec credential update.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecImage {
    /// Opaque privilege payload stored on the executable inode.
    pub file_privilege: Option<FilePrivilege>,
    /// Executable mode carries a set-user-ID bit.
    pub setuid: bool,
    /// Executable mode carries a set-group-ID bit.
    pub setgid: bool,
    /// Owner user ID of the executable inode.
    pub uid: u32,
    /// Owner group ID of the executable inode.
    pub gid: u32,
    /// The covering mount suppresses privilege transitions.
    pub nosuid: bool,
}

impl ExecImage {
    /// Whether the image carries any privilege marker.
    pub fn has_privilege_markers(&self) -> bool {
        self.file_privilege.is_some() || self.setuid || self.setgid
    }
}

/// Neutral result of applying the exec credential policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecPolicy {
    /// The image is privileged and secure-exec handling should apply.
    pub privileged: bool,
}

/// Hook that reads and validates opaque privilege metadata from an executable.
pub type FilePrivilegeReader = fn(&dyn Inode, Option<&str>) -> KernelResult<Option<FilePrivilege>>;

/// Hook that applies ABI credential transformation for one executable image.
pub type ExecPolicyHook = fn(&mut Credentials, &ExecImage, bool) -> ExecPolicy;

static FILE_PRIVILEGE_READER: SpinLock<Option<FilePrivilegeReader>> = SpinLock::new(None);
static EXEC_POLICY_HOOK: SpinLock<Option<ExecPolicyHook>> = SpinLock::new(None);

/// Register the ABI hook that reads executable privilege metadata.
///
/// Boot composition installs the hook once; replacing it is only intended for
/// tests and host setups.
pub fn set_file_privilege_reader(reader: FilePrivilegeReader) {
    *FILE_PRIVILEGE_READER.lock() = Some(reader);
}

/// Whether an executable privilege reader hook is registered.
pub fn file_privilege_reader_registered() -> bool {
    FILE_PRIVILEGE_READER.lock().is_some()
}

/// Read and validate privilege metadata for `inode` through the active hook.
///
/// Without a registered hook the image has no ABI-interpreted privilege
/// payload.
pub fn read_file_privilege(
    inode: &dyn Inode,
    path: Option<&str>,
) -> KernelResult<Option<FilePrivilege>> {
    let reader = *FILE_PRIVILEGE_READER.lock();
    match reader {
        Some(reader) => reader(inode, path),
        None => Ok(None),
    }
}

/// Register the ABI hook that applies exec-time credential policy.
pub fn set_exec_policy_hook(hook: ExecPolicyHook) {
    *EXEC_POLICY_HOOK.lock() = Some(hook);
}

/// Whether an exec credential policy hook is registered.
pub fn exec_policy_hook_registered() -> bool {
    EXEC_POLICY_HOOK.lock().is_some()
}

/// Apply the active exec credential policy to `creds`.
///
/// The registered hook owns ABI-specific file privilege interpretation and
/// identity transitions. Without a hook the neutral fallback recomputes
/// capabilities with [`Credentials::after_exec`] and reports whether the
/// image carries privilege markers.
pub fn apply_exec_policy(
    creds: &mut Credentials,
    image: &ExecImage,
    no_new_privs: bool,
) -> ExecPolicy {
    let hook = *EXEC_POLICY_HOOK.lock();
    match hook {
        Some(hook) => hook(creds, image, no_new_privs),
        None => {
            creds.after_exec();
            ExecPolicy {
                privileged: image.has_privilege_markers(),
            }
        }
    }
}

/// Apply the active exec credential policy to `creds`.
pub fn apply_exec_credentials(
    creds: &mut Credentials,
    image: &ExecImage,
    no_new_privs: bool,
) -> ExecPolicy {
    apply_exec_policy(creds, image, no_new_privs)
}

/// Apply the active exec credential policy using the live `no_new_privs` flag.
pub fn apply_exec_credentials_current(creds: &mut Credentials, image: &ExecImage) -> ExecPolicy {
    apply_exec_policy(creds, image, process_no_new_privs())
}

#[cfg(test)]
mod tests;
