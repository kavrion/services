//! `execve`: replace the current process image from the VFS or initramfs.
//!
//! The syscall layer resolves the executable path against the per-process
//! logical root and cwd before calling [`execve`]. Regular, non-empty VFS
//! files are used directly; the empty initramfs placeholders in the tmpfs fall
//! back to the read-only cpio archive, preserving the early-boot applet links.
//!
//! The service layer is format-neutral: the active ABI personality registers
//! an [`image::ImageFormat`] that parses its executable format and an
//! [`stack::AuxvProfile`] that supplies the initial-stack auxiliary vector.
//! Interpreter paths are resolved a second time inside the current logical
//! root, so a biased image executed after `chroot /mnt` finds its interpreter
//! under `/mnt`. Images requesting a bias (position-independent mains and
//! any image with an interpreter) use the high-window materializer; fixed
//! images without an interpreter keep the low-window loader.
//!
//! The new image is loaded into a fresh empty address space that shares only
//! the kernel mappings of the running root; no old user page is copied. Only
//! after the image and the generic initial stack load successfully is the
//! process root updated and CR3 switched. A failed load releases the fresh
//! root and leaves the old image untouched.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kernel_core::arch::{current_frame, reset_frame_for_exec};
use kernel_core::mem::PAGE_SIZE;
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder};
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::mount::MountFlags;
use kernel_fs::vfs::{FileType, Inode};
use kernel_libs::cpio::CpioArchive;
use kernel_libs::elf::ElfError;

use crate::dynamic::{self, InterpPlan, MainPlan};
use crate::exec::image::ImageInfo;
use crate::exec::stack::AuxvInput;
use crate::process::{ExecImage, read_file_privilege};
use crate::user::{self, LoadedUser};

mod file;
pub mod image;
pub mod stack;

use file::{load_vfs_executable, read_interpreter};
pub use image::set_image_format_hook;
pub use stack::set_auxv_profile_hook;

/// Maximum number of initramfs symlinks followed by one `execve`.
const MAX_EXEC_SYMLINKS: usize = 8;

/// Hook that interprets an ABI-specific script header before image loading.
///
/// The service calls the hook for every candidate executable image. Returning
/// `Ok(None)` means the bytes are not a script for that ABI; returning
/// `Ok(Some((interpreter, argv)))` asks the service to retry the exec with the
/// interpreter image and the rewritten argument vector. `depth` is the current
/// interpreter nesting depth, starting at zero.
pub type ScriptInvocationHook =
    fn(&[u8], &str, &str, &[String], u8) -> KernelResult<Option<(String, Vec<String>)>>;

static SCRIPT_INVOCATION_HOOK: SpinLock<Option<ScriptInvocationHook>> = SpinLock::new(None);

/// Register the ABI script-format hook.
///
/// The active ABI personality installs it at boot or lazily before the first
/// exec call. Without a hook every image proceeds directly to the image
/// loader, so a native personality never depends on another ABI's script
/// format.
pub fn set_script_invocation_hook(hook: ScriptInvocationHook) {
    *SCRIPT_INVOCATION_HOOK.lock() = Some(hook);
}

/// Whether an ABI script-format hook is currently installed.
pub fn script_invocation_hook_registered() -> bool {
    SCRIPT_INVOCATION_HOOK.lock().is_some()
}

/// Clear the registered script-format hook (host tests and teardown).
pub fn clear_script_invocation_hook() {
    *SCRIPT_INVOCATION_HOOK.lock() = None;
}

/// Whether every exec-time ABI hook (script, image format and auxv profile)
/// is installed.
pub fn exec_hooks_registered() -> bool {
    script_invocation_hook_registered()
        && image::image_format_hook_registered()
        && stack::auxv_profile_hook_registered()
}

fn script_invocation(
    data: &[u8],
    script_global: &str,
    fs_root: &str,
    argv: &[String],
    depth: u8,
) -> KernelResult<Option<(String, Vec<String>)>> {
    let hook = *SCRIPT_INVOCATION_HOOK.lock();
    match hook {
        Some(hook) => hook(data, script_global, fs_root, argv, depth),
        None => Ok(None),
    }
}

/// Execute `path` with `argv` and `envp`, replacing the current image.
///
/// `path` arrives from `sys_execve` already resolved inside the current
/// logical root: an absolute canonical (or lexical, at `/`) global path.
/// Regular non-empty VFS files are preferred; a missing, empty or non-regular
/// entry falls back to the boot initramfs by its root-relative name, so the
/// empty tmpfs placeholders that mirror the cpio applets keep working.
/// `ENOENT` is returned for a missing entry, `EACCES`/`ENOEXEC` for a
/// non-regular entry, `E2BIG` when the initial stack does not fit, and
/// `ENOEXEC` when the image cannot be loaded. All error paths keep the old
/// address space active.
pub fn execve(path: &str, argv: &[String], envp: &[String]) -> KernelResult<()> {
    execve_with_meta(path, argv, envp).map(|_| ())
}

/// Like [`execve`] but returns the executable's credential metadata for the
/// post-exec capabilities/setuid update.
pub fn execve_with_meta(path: &str, argv: &[String], envp: &[String]) -> KernelResult<ExecImage> {
    execve_with_meta_depth(path, argv, envp, 0)
}

fn execve_with_meta_depth(
    path: &str,
    argv: &[String],
    envp: &[String],
    depth: u8,
) -> KernelResult<ExecImage> {
    let frame = current_frame().ok_or(KernelError::InvalidArgument)?;
    let old_root = crate::process::current_root().ok_or(KernelError::InvalidArgument)?;
    let fs_root = crate::process::current_fs_root();
    if crate::vfs::mount_flags_for_path(path).contains(MountFlags::NOEXEC) {
        return Err(KernelError::PermissionDenied);
    }

    // Inside a chroot the VFS rootfs is authoritative. At the boot root the
    // initramfs archive is authoritative: its `/usr`, `/lib` and `/lib64`
    // mounts contain the same files, and the cpio loader is the established
    // path for every early fixture.
    let vfs_image = if fs_root.as_str() != "/" {
        match load_vfs_executable(path) {
            Ok(image) => Some(image),
            Err(
                error @ (KernelError::NoMemory
                | KernelError::PermissionDenied
                | KernelError::SymlinkLoop
                | KernelError::NameTooLong),
            ) => return Err(error),
            Err(_) => None,
        }
    } else {
        None
    };
    let cpio_image: Option<&[u8]> = if vfs_image.is_none() {
        let initramfs = crate::init::initramfs().ok_or(KernelError::NotFound)?;
        let archive = CpioArchive::parse(initramfs).map_err(|_| KernelError::Corrupted)?;
        let logical = crate::vfs::root_relative_global(fs_root.as_str(), path)?;
        let name = normalize_path(&logical).ok_or(KernelError::NotFound)?;
        Some(resolve_executable(&archive, name)?)
    } else {
        None
    };
    let vfs_data = vfs_image.as_ref().map(|image| image.data.as_slice());
    let vfs_selected = vfs_data.is_some_and(|data| !data.is_empty());
    let data = select_executable_image(vfs_data, cpio_image)?;
    if let Some((interpreter_global, new_argv)) =
        script_invocation(data, path, fs_root.as_str(), argv, depth)?
    {
        let next_depth = depth.checked_add(1).ok_or(KernelError::SymlinkLoop)?;
        return execve_with_meta_depth(&interpreter_global, &new_argv, envp, next_depth);
    }
    let credential_source = if vfs_selected {
        let executable = vfs_image.as_ref().ok_or(KernelError::NotFound)?;
        exec_image_from_inode(executable.inode().as_ref(), path)?
    } else {
        ExecImage::default()
    };

    let main_info = image::parse_image_required(data)?;

    // The interpreter image and the biased stack are prepared before cloning
    // the address space, so every size/format error leaves the old image
    // untouched and no VFS or heap allocation runs while frames are locked.
    let interpreter = match main_info.interpreter.as_deref() {
        Some(path) => Some(load_interpreter(path)?),
        None => None,
    };
    let interpreter = match interpreter {
        Some((image, info, _)) => {
            let plan = dynamic::plan_interp_image_aslr(&info, crate::crypto::random::random_u64())
                .ok_or_else(enoexec)?;
            Some((image, info, plan))
        }
        None => None,
    };
    let main_plan = if needs_bias_loader(&main_info, interpreter.is_some()) {
        Some(
            dynamic::plan_main_image_aslr(&main_info, crate::crypto::random::random_u64())
                .ok_or_else(enoexec)?,
        )
    } else {
        None
    };
    let high_stack = match main_plan.as_ref() {
        Some(plan) => {
            let auxv = auxv_for(plan, interpreter.as_ref().map(|(_, _, plan)| plan));
            // Validate the size before allocating the stack buffer.
            let stack_size =
                dynamic::stack_size(argv, envp, path).ok_or(KernelError::ArgumentListTooLong)?;
            let free = user::USER_HIGH_STACK_SIZE
                .checked_sub(stack_size)
                .ok_or(KernelError::ArgumentListTooLong)?;
            let pages = (free / PAGE_SIZE as u64).min(1024);
            let slide_pages = if pages == 0 {
                0
            } else {
                crate::crypto::random::random_u64() % (pages + 1)
            };
            let stack_top = user::USER_HIGH_STACK_TOP - slide_pages * PAGE_SIZE as u64;
            let random = crate::crypto::random::at_random();
            Some(dynamic::build_stack_with_top(
                argv, envp, path, &auxv, &random, stack_top,
            )?)
        }
        None => None,
    };

    // Report an oversized static argv/envp before cloning the address space.
    // The static stack reserve includes its 16-byte AT_RANDOM area.
    if high_stack.is_none() {
        match user::initial_stack_size(argv, envp) {
            Some(size) if size <= user::USER_STACK_SIZE => {}
            _ => return Err(KernelError::ArgumentListTooLong),
        }
    }

    // Serialize the address-space replacement with sibling faults and mm
    // mutations; the fault handler and mmap/mprotect/munmap take the same
    // lock. Release it before resetting descriptors/signals below.
    let mem_guard = crate::process::MEM_LOCK.lock();
    // Build the replacement address space without touching the old image:
    // only kernel mappings are shared, never the parent user pages.
    let new_root = match crate::init::fresh_address_space(old_root) {
        Ok(root) => root,
        Err(error) => {
            return Err(error);
        }
    };

    let loaded = match crate::init::with_frames(|frames| -> KernelResult<LoadedUser> {
        let mut builder = PageTableBuilder::with_root(IdentityPageMemory, frames, new_root)?;
        match (&main_plan, &high_stack) {
            (Some(main), Some(stack)) => {
                let interp = interpreter
                    .as_ref()
                    .map(|(image, info, plan)| (image.as_slice(), info, plan));
                dynamic::load(&mut builder, data, &main_info, main, interp, stack)
                    .map_err(|error| map_loader_error(error, KernelError::ExecFormatError))
            }
            _ => user::load_elf_info(&mut builder, data, &main_info, argv, envp),
        }
    }) {
        Ok(loaded) => loaded,
        Err(error) => {
            crate::init::destroy_address_space(new_root);
            return Err(error);
        }
    };

    // Exec replaces the process image with a single thread: sibling threads
    // end and a non-leader caller takes over the group-leader slot and its
    // shared resources. Do this before the old address space is detached so no
    // slot keeps a stale root.
    if let Err(error) = crate::process::prepare_exec_threads() {
        crate::init::destroy_address_space(new_root);
        return Err(error);
    }
    // From here on the new image is committed. A failure to switch would leave
    // the process table and CR3 out of sync, so the call never returns an
    // error after this point.
    if crate::process::set_current_root(new_root).is_err() {
        halt();
    }
    if kernel_core::cpu::switch_address_space(new_root).is_err() {
        halt();
    }
    // The old address space is no longer reachable from CR3; its user leaves
    // and private tables can be released now. Kernel mappings are shared.
    crate::init::destroy_address_space(old_root);
    if let Some(slot) = crate::process::current_index() {
        crate::process::reset_slot(slot);
        // ld.so and the static-PIE glibc startup apply RELRO with mprotect;
        // register the loader-created high VMAs (large main, interpreter,
        // stack).
        if let Some(main) = main_plan.as_ref() {
            let interp = interpreter
                .as_ref()
                .map(|(image, info, plan)| (image.as_slice(), info, plan));
            dynamic::register_vmas(slot, &main_info, main, interp);
        }
    }
    drop(mem_guard);
    // The new image starts with the loader break, an empty anonymous mmap
    // region at the stack bottom and no TLS. None of these may leak from the
    // previous image.
    if crate::process::set_current_brk(loaded.brk).is_err() {
        halt();
    }
    if crate::process::set_current_mmap_base(user::USER_STACK_BOTTOM).is_err() {
        halt();
    }
    if crate::process::set_current_fs_base(0).is_err() {
        halt();
    }
    // The image does not inherit the blocked or pending masks. Captured
    // handlers go back to the default action while ignore actions are preserved;
    // the cwd and the umask are process state and survive exec.
    if crate::process::reset_signals_for_exec().is_err() {
        halt();
    }
    // Refresh the bounded `/proc/<pid>/cmdline` and `/proc/<pid>/exe` entry
    // only after the new image is committed.
    crate::proc_backend::set_current_cmdline(argv);
    crate::proc_backend::set_current_exe(path);
    // The new image starts with a clean x87/SSE state. Resetting the scratch
    // also makes the syscall-exit hook store the default instead of the old
    // image's registers.
    kernel_core::fpu::reset_scratch();
    if crate::process::reset_fpu_for_exec().is_err() {
        halt();
    }
    // close-on-exec descriptors do not survive a successful exec; the rest of
    // the table (console, inherited redirections) is preserved.
    if let Some(slot) = crate::process::current_index() {
        crate::vfs::fd_close_cloexec(slot);
    }
    if !reset_frame_for_exec(frame, loaded.entry, loaded.stack_top) {
        halt();
    }
    Ok(credential_source)
}

/// Collect neutral privilege and setuid/setgid metadata from an opened inode.
fn exec_image_from_inode(inode: &dyn Inode, path: &str) -> KernelResult<ExecImage> {
    let mode = inode.mode().get();
    let file_privilege = read_file_privilege(inode, Some(path))?;
    Ok(ExecImage {
        file_privilege,
        setuid: mode & 0o4000 != 0,
        setgid: mode & 0o2000 != 0,
        uid: inode.uid(),
        gid: inode.gid(),
        nosuid: crate::vfs::mount_nosuid_for_path(path),
    })
}

/// Collect neutral privilege and setuid/setgid metadata of the VFS executable.
pub fn load_exec_image(path: &str) -> KernelResult<ExecImage> {
    let inode = crate::vfs::inode_at(path)?;
    exec_image_from_inode(inode.as_ref(), path)
}

/// Inspect the VFS executable metadata from one opened inode.
///
/// This follows the same selection and execute-permission rules as `execve`:
/// a usable candidate is a regular non-empty file whose opened inode passes
/// the execute check. Missing, empty or non-regular candidates return
/// `Ok(None)` so callers keep the initramfs fallback; permission, symlink and
/// path errors propagate.
pub fn inspect_vfs_executable(path: &str) -> KernelResult<Option<ExecImage>> {
    let file = match crate::vfs::permissions::open_executable(path) {
        Ok(file) => file,
        Err(
            error @ (KernelError::PermissionDenied
            | KernelError::SymlinkLoop
            | KernelError::NameTooLong
            | KernelError::NoMemory),
        ) => return Err(error),
        Err(_) => return Ok(None),
    };
    let inode = file.inode_ref();
    if inode.file_type() != FileType::File || inode.size() == 0 {
        return Ok(None);
    }
    exec_image_from_inode(inode.as_ref(), path).map(Some)
}

/// Whether an image needs the bias-aware loader instead of the fixed low
/// loader.
///
/// A fixed image without an interpreter keeps the low-window loader. Every
/// position-independent image and any image carrying an interpreter uses the
/// bias-aware materializer so load bias, W^X permissions and the image facts
/// for the auxv profile are applied.
fn needs_bias_loader(info: &ImageInfo, has_interpreter: bool) -> bool {
    has_interpreter || info.kind == image::ImageKind::PositionIndependent
}

/// Build the neutral auxiliary-vector input for a biased main image.
///
/// `phdr` and `entry` describe the main image at its final load bias; `base`
/// is the interpreter bias for an image with an interpreter and zero for a
/// position-independent image without one.
fn auxv_for(plan: &MainPlan, interpreter: Option<&InterpPlan>) -> AuxvInput {
    AuxvInput {
        page_size: PAGE_SIZE as u64,
        phdr: plan.phdr,
        phnum: plan.phnum,
        base: interpreter.map_or(0, |interp| interp.bias),
        entry: plan.entry,
        execfn: 0,
        random: 0,
    }
}

/// Look up `name` in the initramfs, following symlinks before returning data.
///
/// A symlink payload is a path relative to the link directory, or absolute
/// when it starts with `/`. Every target is lexically normalized against `/`,
/// so `..` components can never escape the initramfs root. A missing entry is
/// `ENOENT`, a directory is `EACCES`, another file type is `ENOEXEC`, a
/// non-UTF-8 link payload is `EINVAL` and more than [`MAX_EXEC_SYMLINKS`]
/// traversals are `ELOOP`.
fn resolve_executable<'a>(archive: &CpioArchive<'a>, name: &str) -> KernelResult<&'a [u8]> {
    let mut name = String::from(name);
    let mut hops = 0;
    loop {
        let entry = archive.find(&name).ok_or(KernelError::NotFound)?;
        if entry.is_symlink() {
            if hops == MAX_EXEC_SYMLINKS {
                return Err(KernelError::SymlinkLoop);
            }
            hops += 1;
            let target =
                core::str::from_utf8(entry.data).map_err(|_| KernelError::InvalidArgument)?;
            name = resolve_symlink_target(&name, target)?;
            continue;
        }
        if entry.is_dir() {
            return Err(KernelError::PermissionDenied);
        }
        if !entry.is_file() {
            return Err(KernelError::ExecFormatError);
        }
        return Ok(entry.data);
    }
}

/// Build the next initramfs lookup name for one symlink.
///
/// `name` is the link's cpio name without a leading `/` and `target` its
/// payload. Relative targets are joined with the link directory and the result
/// is normalized as an absolute path, clamped at the initramfs root; the
/// leading `/` is then removed for the cpio lookup. Empty or invalid targets
/// are `ENOENT`, while an over-deep result keeps `ELOOP`.
fn resolve_symlink_target(name: &str, target: &str) -> KernelResult<String> {
    if target.is_empty() {
        return Err(KernelError::NotFound);
    }
    let joined = if target.starts_with('/') {
        String::from(target)
    } else if let Some((parent, _)) = name.rsplit_once('/') {
        if parent.is_empty() {
            format!("/{target}")
        } else {
            format!("/{parent}/{target}")
        }
    } else {
        format!("/{target}")
    };
    let normalized = kernel_fs::path::normalize(&joined).map_err(|error| match error {
        KernelError::InvalidArgument => KernelError::NotFound,
        other => other,
    })?;
    let stripped = normalized.trim_start_matches('/');
    if stripped.is_empty() {
        return Err(KernelError::NotFound);
    }
    Ok(String::from(stripped))
}

/// Strip leading `/` characters and reject an empty path.
fn normalize_path(path: &str) -> Option<&str> {
    let normalized = path.trim_start_matches('/');
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Map every malformed-image or interpreter error to `ENOEXEC`.
fn enoexec() -> KernelError {
    KernelError::ExecFormatError
}

/// Keep allocation failures as `ENOMEM` and collapse loader errors to
/// `fallback`.
fn map_loader_error(error: ElfError, fallback: KernelError) -> KernelError {
    match error {
        ElfError::NoMemory => KernelError::NoMemory,
        _ => fallback,
    }
}

/// Read the interpreter through the VFS and validate its dynamic placement.
///
/// `path` is the absolute path reported by the registered image format. It is
/// resolved inside the current logical root with the process cwd, so after
/// `chroot /mnt` the interpreter is read under `/mnt`. The whole file is
/// copied into a kernel buffer before the address space is cloned or any
/// frame is mapped, as required by the interpreter path.
fn load_interpreter(path: &str) -> KernelResult<(Vec<u8>, ImageInfo, InterpPlan)> {
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    load_interpreter_in_root(root.as_str(), cwd.as_str(), path)
}

/// Root-parameterized [`load_interpreter`] used by host tests.
fn load_interpreter_in_root(
    root: &str,
    cwd: &str,
    path: &str,
) -> KernelResult<(Vec<u8>, ImageInfo, InterpPlan)> {
    let global = crate::vfs::resolve_root_path(root, cwd, path, true)?;
    if crate::vfs::mount_flags_for_path(&global).contains(MountFlags::NOEXEC) {
        return Err(KernelError::PermissionDenied);
    }
    let image = read_interpreter(&global)?;
    let info = image::parse_image_required(&image)?;
    let plan = dynamic::plan_interp_image(&info).ok_or_else(enoexec)?;
    Ok((image, info, plan))
}

/// Select the image to load: a non-empty VFS file wins, otherwise cpio.
///
/// The VFS reader already rejects empty placeholders, so the `Some(&[])` arm
/// only guards direct callers and documents the precedence used by
/// [`execve`].
fn select_executable_image<'a>(
    vfs: Option<&'a [u8]>,
    cpio: Option<&'a [u8]>,
) -> KernelResult<&'a [u8]> {
    if let Some(data) = vfs.filter(|data| !data.is_empty()) {
        return Ok(data);
    }
    cpio.filter(|data| !data.is_empty())
        .ok_or(KernelError::NotFound)
}

fn halt() -> ! {
    loop {
        kernel_core::cpu::halt();
    }
}

#[cfg(test)]
mod loader_tests;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64", not(miri)))]
mod mapping_tests;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
