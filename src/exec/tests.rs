//! Host tests for `execve` path resolution, image selection and VFS roots.

use alloc::string::String;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_fs::vfs::File;

use super::file::{load_vfs_executable, read_executable_with_limit, read_vfs_executable};
use super::test_support;
use super::test_support::{build_image, segment};
use super::*;
use kernel_core::arch::USER_BASE;
use kernel_core::user_space::USER_HIGH_BASE;
use kernel_libs::cpio::{CpioBuilder, DEFAULT_FILE_MODE, DEFAULT_SYMLINK_MODE};
use kernel_libs::elf::{ET_DYN, ET_EXEC, PF_R, PF_X, PT_LOAD};

fn parse_archive(bytes: &[u8]) -> CpioArchive<'_> {
    CpioArchive::parse(bytes).expect("synthetic cpio")
}

#[test]
fn normalize_path_strips_leading_slashes() {
    assert_eq!(normalize_path("/bin/echo"), Some("bin/echo"));
    assert_eq!(normalize_path("bin/echo"), Some("bin/echo"));
    assert_eq!(normalize_path("///bin/echo"), Some("bin/echo"));
    assert_eq!(normalize_path("/"), None);
    assert_eq!(normalize_path(""), None);
}

#[test]
fn execve_requires_an_active_syscall_frame() {
    assert_eq!(
        execve("/bin/echo", &[], &[]),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn symlink_targets_are_normalized_against_the_link_directory() {
    assert_eq!(
        resolve_symlink_target("bin/ls", "busybox").unwrap(),
        "bin/busybox"
    );
    assert_eq!(
        resolve_symlink_target("bin/ls", "/bin/busybox").unwrap(),
        "bin/busybox"
    );
    assert_eq!(
        resolve_symlink_target("bin/ls", "./busybox").unwrap(),
        "bin/busybox"
    );
    assert_eq!(
        resolve_symlink_target("bin/ls", "../bin/busybox").unwrap(),
        "bin/busybox"
    );
    // `..` clamps at the initramfs root instead of escaping it.
    assert_eq!(resolve_symlink_target("ls", "../../x").unwrap(), "x");
    assert_eq!(
        resolve_symlink_target("bin/ls", "../../../../bin/busybox").unwrap(),
        "bin/busybox"
    );
    assert_eq!(
        resolve_symlink_target("bin/ls", "").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        resolve_symlink_target("bin/ls", "/").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        resolve_symlink_target("bin/ls", "/a\0b").unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn resolve_executable_follows_links_and_rejects_special_entries() {
    let mut builder = CpioBuilder::new();
    builder
        .add_file("bin/busybox", DEFAULT_FILE_MODE, b"ELF")
        .expect("busybox");
    builder.add_symlink("bin/ls", "busybox").expect("ls link");
    builder
        .add_symlink("bin/sh", "/bin/busybox")
        .expect("sh link");
    builder.add_dir("bin/empty").expect("dir");
    builder
        .add_file("bin/fifo", 0o010644, b"")
        .expect("non-file");
    let bytes = builder.finish();
    let archive = parse_archive(&bytes);

    assert_eq!(resolve_executable(&archive, "bin/ls").unwrap(), b"ELF");
    assert_eq!(resolve_executable(&archive, "bin/sh").unwrap(), b"ELF");
    assert_eq!(
        resolve_executable(&archive, "bin/empty").unwrap_err(),
        KernelError::PermissionDenied
    );
    assert_eq!(
        resolve_executable(&archive, "bin/fifo").unwrap_err(),
        KernelError::ExecFormatError
    );
    assert_eq!(
        resolve_executable(&archive, "bin/missing").unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn resolve_executable_limits_symlink_chains() {
    let mut builder = CpioBuilder::new();
    for index in 0..8 {
        builder
            .add_symlink(&format!("ok/{index}"), &format!("{}", index + 1))
            .expect("ok link");
    }
    builder
        .add_file("ok/8", DEFAULT_FILE_MODE, b"ELF")
        .expect("chain end");
    for index in 0..9 {
        builder
            .add_symlink(&format!("loop/{index}"), &format!("{}", index + 1))
            .expect("loop link");
    }
    builder
        .add_file("loop/9", DEFAULT_FILE_MODE, b"ELF")
        .expect("loop end");
    builder.add_symlink("cycle/a", "b").expect("cycle a");
    builder.add_symlink("cycle/b", "a").expect("cycle b");
    builder
        .add_file("bad", DEFAULT_SYMLINK_MODE, &[0xff])
        .expect("non-utf8 symlink");
    let bytes = builder.finish();
    let archive = parse_archive(&bytes);

    // Eight hops are allowed, nine are ELOOP.
    assert_eq!(resolve_executable(&archive, "ok/0").unwrap(), b"ELF");
    assert_eq!(
        resolve_executable(&archive, "loop/0").unwrap_err(),
        KernelError::SymlinkLoop
    );
    assert_eq!(
        resolve_executable(&archive, "cycle/a").unwrap_err(),
        KernelError::SymlinkLoop
    );
    assert_eq!(
        resolve_executable(&archive, "bad").unwrap_err(),
        KernelError::InvalidArgument
    );
}

// F6a: VFS executable selection and root-aware interpreter loading.

fn write_vfs_file(path: &str, contents: &[u8]) {
    write_vfs_file_mode(path, contents, 0o755);
}

fn write_vfs_file_mode(path: &str, contents: &[u8], mode: u32) {
    let mut file = crate::vfs::open_file(
        path,
        OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::TRUNC,
        Mode::new(mode),
    )
    .expect("create vfs fixture");
    assert_eq!(
        file.write(contents).expect("write vfs fixture"),
        contents.len()
    );
}

#[test]
fn executable_selection_prefers_vfs_then_cpio() {
    assert_eq!(
        select_executable_image(Some(b"vfs"), Some(b"cpio")).unwrap(),
        b"vfs"
    );
    assert_eq!(
        select_executable_image(None, Some(b"cpio")).unwrap(),
        b"cpio"
    );
    assert_eq!(
        select_executable_image(Some(&[]), Some(b"cpio")).unwrap(),
        b"cpio"
    );
    assert_eq!(
        select_executable_image(None, None).unwrap_err(),
        KernelError::NotFound
    );
}

#[test]
fn vfs_executable_reads_regular_files_and_rejects_placeholders() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    crate::vfs::mkdir("/f6-exec", Mode::new(0o755)).unwrap();

    let image = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    write_vfs_file("/f6-exec/tool", &image);
    assert_eq!(read_vfs_executable("/f6-exec/tool").unwrap(), image);

    // Empty initramfs placeholders and missing files select the cpio path.
    assert!(read_vfs_executable("/bin/echo").is_err());
    assert!(read_vfs_executable("/f6-exec/missing").is_err());
    assert!(read_vfs_executable("/f6-exec").is_err());
}

#[test]
fn executable_with_trailing_debug_data_reads_only_the_loaded_prefix() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::install_image_hooks();
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    let _ = crate::vfs::rmdir("/f6-exec-prefix");
    crate::vfs::mkdir("/f6-exec-prefix", Mode::new(0o755)).unwrap();

    // A valid ELF whose loadable segment ends at 0x200 followed by a large
    // non-loaded tail (mirroring unstripped .debug_* sections).
    let image = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0x100, USER_BASE, 0x100)],
        0x200,
    );
    let mut padded = image.clone();
    padded.extend(core::iter::repeat_n(0u8, 0x800));
    write_vfs_file("/f6-exec-prefix/debug-heavy", &padded);

    let loaded = read_executable_with_limit("/f6-exec-prefix/debug-heavy", 0x200).unwrap();
    assert_eq!(loaded, image);
    // A segment that itself needs more than the limit is rejected.
    assert_eq!(
        read_executable_with_limit("/f6-exec-prefix/debug-heavy", 0x100).unwrap_err(),
        KernelError::ExecFormatError
    );
    // Malformed data beyond the limit is still rejected as ENOEXEC.
    let mut broken = padded;
    broken[0] = 0;
    write_vfs_file("/f6-exec-prefix/broken-large", &broken);
    assert_eq!(
        read_executable_with_limit("/f6-exec-prefix/broken-large", 0x200).unwrap_err(),
        KernelError::ExecFormatError
    );
    let _ = crate::vfs::unlink("/f6-exec-prefix/debug-heavy");
    let _ = crate::vfs::unlink("/f6-exec-prefix/broken-large");
    let _ = crate::vfs::rmdir("/f6-exec-prefix");
}

#[test]
fn exec_permission_is_enforced_for_main_and_interpreter_inodes() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::install_image_hooks();
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    let _ = crate::vfs::rmdir("/f6-perm");
    let _ = crate::vfs::rmdir("/f6-perm/lib64");
    crate::vfs::mkdir("/f6-perm", Mode::new(0o755)).unwrap();
    crate::vfs::mkdir("/f6-perm/lib64", Mode::new(0o755)).unwrap();
    let image = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );

    // A 0644 non-executable file is rejected with EACCES even for root.
    write_vfs_file_mode("/f6-perm/plain", &image, 0o644);
    assert_eq!(
        read_vfs_executable("/f6-perm/plain").unwrap_err(),
        KernelError::PermissionDenied
    );
    assert_eq!(
        load_vfs_executable("/f6-perm/plain").unwrap_err(),
        KernelError::PermissionDenied
    );

    // Executable modes work; kernel reads do not require file read permission.
    write_vfs_file_mode("/f6-perm/tool", &image, 0o755);
    assert_eq!(read_vfs_executable("/f6-perm/tool").unwrap(), image);
    write_vfs_file_mode("/f6-perm/xonly", &image, 0o111);
    assert_eq!(read_vfs_executable("/f6-perm/xonly").unwrap(), image);

    // Interpreters are held to the same execute-permission check.
    let interpreter_image = build_image(
        ET_DYN,
        0,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x1000)],
        0x1000,
    );
    write_vfs_file_mode("/f6-perm/lib64/ld.so", &interpreter_image, 0o644);
    assert_eq!(
        load_interpreter_in_root("/f6-perm", "/", "/lib64/ld.so").unwrap_err(),
        KernelError::PermissionDenied
    );
    crate::vfs::chmod("/f6-perm/lib64/ld.so", Mode::new(0o755)).unwrap();
    let (loaded, _, _) = load_interpreter_in_root("/f6-perm", "/", "/lib64/ld.so").unwrap();
    assert_eq!(loaded, interpreter_image);

    for path in [
        "/f6-perm/plain",
        "/f6-perm/tool",
        "/f6-perm/xonly",
        "/f6-perm/lib64/ld.so",
    ] {
        let _ = crate::vfs::unlink(path);
    }
    let _ = crate::vfs::rmdir("/f6-perm/lib64");
    let _ = crate::vfs::rmdir("/f6-perm");
}

#[test]
fn executable_metadata_stays_bound_to_the_resolved_image_inode() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::install_image_hooks();
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    let _ = crate::vfs::rmdir("/f6-meta");
    crate::vfs::mkdir("/f6-meta", Mode::new(0o755)).unwrap();
    let image = build_image(
        ET_EXEC,
        USER_BASE,
        &[segment(PT_LOAD, PF_R | PF_X, 0, USER_BASE, 0x100)],
        0x1000,
    );
    write_vfs_file_mode("/f6-meta/tool", &image, 0o4755);
    let loaded = load_vfs_executable("/f6-meta/tool").unwrap();
    assert_eq!(loaded.data, image);

    // Replace the pathname with a different non-setuid file after the image
    // was opened. The metadata must still describe the opened inode.
    crate::vfs::unlink("/f6-meta/tool").unwrap();
    write_vfs_file_mode("/f6-meta/tool", &image, 0o755);
    let metadata = exec_image_from_inode(loaded.inode().as_ref(), "/f6-meta/tool").unwrap();
    assert!(metadata.setuid);
    assert!(!metadata.setgid);
    assert_eq!(metadata.uid, loaded.inode().uid());
    assert_eq!(metadata.gid, loaded.inode().gid());

    let _ = crate::vfs::unlink("/f6-meta/tool");
    let _ = crate::vfs::rmdir("/f6-meta");
}

#[test]
fn interpreter_path_is_resolved_inside_the_logical_root() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::install_image_hooks();
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    for directory in ["/f6-root", "/f6-root/lib64"] {
        crate::vfs::mkdir(directory, Mode::new(0o755)).unwrap();
    }
    let image = build_image(
        ET_DYN,
        0,
        &[segment(PT_LOAD, PF_R | PF_X, 0, 0, 0x1000)],
        0x1000,
    );
    write_vfs_file("/f6-root/lib64/ld-test.so", &image);

    let (loaded, info, plan) =
        load_interpreter_in_root("/f6-root", "/", "/lib64/ld-test.so").unwrap();
    assert_eq!(loaded, image);
    assert_eq!(info.kind, image::ImageKind::PositionIndependent);
    assert_eq!(plan.bias, USER_HIGH_BASE);
    assert_eq!(plan.entry, USER_HIGH_BASE);

    // Without the logical root the interpreter is not visible.
    assert_eq!(
        load_interpreter_in_root("/", "/", "/lib64/ld-test.so").unwrap_err(),
        KernelError::NotFound
    );
}

// Logical-root resolver tests live here because `execve` is their first
// production user; `kernel/src/vfs/tests.rs` is outside this change set.

#[test]
fn logical_root_walk_anchors_symlinks_and_clamps_escapes() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    for directory in [
        "/f6-chroot",
        "/f6-chroot/usr",
        "/f6-chroot/usr/lib",
        "/f6-chroot/etc",
        "/f6-chroot/bin",
    ] {
        crate::vfs::mkdir(directory, Mode::new(0o755)).unwrap();
    }
    write_vfs_file("/f6-chroot/usr/lib/os-release", b"ID=arch\n");
    write_vfs_file("/f6-chroot/etc/passwd", b"root:x:0:0\n");
    write_vfs_file("/f6-chroot/target", b"target\n");
    crate::vfs::symlink("usr/lib", "/f6-chroot/lib64").unwrap();
    crate::vfs::symlink("target", "/f6-chroot/link").unwrap();
    crate::vfs::symlink("/etc/passwd", "/f6-chroot/abs").unwrap();
    crate::vfs::symlink("../../etc/passwd", "/f6-chroot/climb").unwrap();
    crate::vfs::symlink("missing", "/f6-chroot/dangling").unwrap();

    let root = "/f6-chroot";
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/lib64/os-release", true).unwrap(),
        "/f6-chroot/usr/lib/os-release"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/f6-chroot/usr", "lib/os-release", true).unwrap(),
        "/f6-chroot/usr/lib/os-release"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/abs", true).unwrap(),
        "/f6-chroot/etc/passwd"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/climb", true).unwrap(),
        "/f6-chroot/etc/passwd"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/../../etc/passwd", true).unwrap(),
        "/f6-chroot/etc/passwd"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/bin/newtool", true).unwrap(),
        "/f6-chroot/bin/newtool"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/dangling", true).unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/dangling", false).unwrap(),
        "/f6-chroot/dangling"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/link", false).unwrap(),
        "/f6-chroot/link"
    );
    assert_eq!(
        crate::vfs::resolve_root_path(root, "/", "/link", true).unwrap(),
        "/f6-chroot/target"
    );
}

#[test]
fn logical_root_paths_map_back_to_the_root_view() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    crate::vfs::init().unwrap();
    assert_eq!(
        crate::vfs::resolve_root_path("/", "/", "/hello.txt", true).unwrap(),
        "/hello.txt"
    );
    assert_eq!(
        crate::vfs::root_relative_global("/", "/hello.txt").unwrap(),
        "/hello.txt"
    );
    assert_eq!(
        crate::vfs::root_relative_global("/mnt", "/mnt/usr/lib/os-release").unwrap(),
        "/usr/lib/os-release"
    );
    assert_eq!(
        crate::vfs::root_relative_global("/mnt", "/mnt").unwrap(),
        "/"
    );
    assert_eq!(
        crate::vfs::root_relative_global("/mnt", "/etc/passwd").unwrap(),
        "/etc/passwd"
    );
    assert_eq!(
        crate::vfs::root_relative_global("/", "").unwrap_err(),
        KernelError::InvalidArgument
    );
}

fn sample_script_hook(
    data: &[u8],
    script: &str,
    fs_root: &str,
    argv: &[String],
    depth: u8,
) -> KernelResult<Option<(String, Vec<String>)>> {
    if !data.starts_with(b"#!") {
        return Ok(None);
    }
    assert_eq!(depth, 0);
    assert_eq!(fs_root, "/");
    assert_eq!(script, "/script");
    assert_eq!(argv.first().map(String::as_str), Some("script"));
    Ok(Some((
        String::from("/bin/sh"),
        vec![String::from("/bin/sh"), String::from("/script")],
    )))
}

#[test]
fn script_invocation_uses_the_registered_abi_hook_only() {
    clear_script_invocation_hook();
    assert!(!script_invocation_hook_registered());
    let argv = [String::from("script")];
    assert_eq!(
        script_invocation(b"#!/bin/sh\n", "/script", "/", &argv, 0),
        Ok(None)
    );

    set_script_invocation_hook(sample_script_hook);
    assert!(script_invocation_hook_registered());
    assert_eq!(
        script_invocation(b"#!/bin/sh\n", "/script", "/", &argv, 0),
        Ok(Some((
            String::from("/bin/sh"),
            vec![String::from("/bin/sh"), String::from("/script")]
        )))
    );
    assert_eq!(
        script_invocation(b"\x7fELF", "/script", "/", &argv, 0),
        Ok(None)
    );

    clear_script_invocation_hook();
    assert!(!script_invocation_hook_registered());
}

#[test]
fn static_stack_size_reserves_the_at_random_area() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::install_image_hooks();
    let argv = [String::from("echo")];
    let envp = [String::from("A=B")];
    let pairs = stack::pair_count(stack::StackKind::Static);
    let with_random = stack::layout(
        &argv,
        &envp,
        None,
        true,
        pairs,
        crate::user::USER_STACK_TOP,
        crate::user::USER_STACK_BOTTOM,
    )
    .expect("layout with random")
    .total as u64;
    let without_random = stack::layout(
        &argv,
        &envp,
        None,
        false,
        pairs,
        crate::user::USER_STACK_TOP,
        crate::user::USER_STACK_BOTTOM,
    )
    .expect("layout without random")
    .total as u64;
    assert_eq!(with_random, without_random + 16);
    assert_eq!(
        crate::user::initial_stack_size(&argv, &envp),
        Some(with_random)
    );
}

#[test]
fn native_profile_without_hooks_does_not_interpret_images() {
    let _hooks = test_support::TEST_HOOK_LOCK.lock();
    test_support::clear_exec_hooks();
    assert!(!exec_hooks_registered());
    assert_eq!(
        image::parse_image_required(b"\x7fELF"),
        Err(KernelError::NotSupported)
    );
    assert_eq!(
        stack::profile_for(stack::StackKind::Dynamic).unwrap_err(),
        KernelError::NotSupported
    );
    test_support::install_image_hooks();
}
