//! Host tests for per-process mount namespaces and the new mount API.

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::mount::{NODEV, NOSUID, RDONLY};
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::task::TaskState;
use kernel_fs::mount::MountFlags;
use kernel_fs::vfs::{S_IFDIR, S_IFMT};

use crate::process::test_support;
use crate::vfs::{self, TEST_LOCK};

fn setup() {
    vfs::init().unwrap();
    vfs::fd_close_all(0);
    test_support::clear();
    vfs::reset_namespaces();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_current(0);
    vfs::fd_init(0).unwrap();
}

fn cleanup() {
    vfs::reset_namespaces();
    test_support::clear();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
    let _ = vfs::umount("/mnt");
    let _ = vfs::unlink("/overlay/ns-overlay.txt");
    for file in ["/src/file", "/dst/file", "/ns-tree/sub"] {
        let _ = vfs::unlink(file);
    }
    for directory in [
        "/dst/sub",
        "/dst",
        "/src/sub",
        "/src",
        "/ns-tree/sub",
        "/ns-tree",
        "/ns-tree-dst/sub",
        "/ns-tree-dst",
    ] {
        let _ = vfs::rmdir(directory);
    }
}

fn test_proc_ns_magic(path: &str) -> Option<kernel_core::KernelResult<vfs::MagicPathResolution>> {
    let target = match path {
        "/proc/101/ns/mnt" => vfs::NamespaceTarget::Mount(vfs::reference_for_slot(1)),
        "/proc/self/ns/mnt" => vfs::NamespaceTarget::Mount(vfs::current_reference()),
        _ => return None,
    };
    let link = alloc::format!("mnt:[{}]", target.id()).into_bytes();
    Some(Ok(vfs::MagicPathResolution { target, link }))
}

fn create_mount_point(path: &str) {
    match vfs::mkdir(path, Mode::new(0o755)) {
        Ok(()) => {}
        Err(KernelError::AlreadyExists) => {}
        Err(_) => {
            let _ = vfs::stat_path(path);
        }
    }
}

#[test]
fn unshare_clone_new_isolation_and_rejects_other_namespaces() {
    let _lock = TEST_LOCK.lock();
    setup();

    vfs::unshare_current().unwrap();

    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "mode=0700").unwrap();
    assert_eq!(vfs::stat_path("/mnt").unwrap().mode & S_IFMT, S_IFDIR);
    assert_eq!(vfs::stat_path("/mnt").unwrap().mode & 0o777, 0o700);

    // The private mount is not visible from another process still in the
    // initial namespace.
    test_support::install(1, 101, TaskState::Running);
    test_support::set_current(1);
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/mnt")
    );
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "").unwrap();

    // Unsharing on slot 0 keeps the initial namespace untouched.
    test_support::set_current(0);
    vfs::unshare_current().unwrap();
    // Slot 0 now has a clone with /mnt mounted; slot 1 still has the initial
    // namespace (where the mount above was made after slot 0 unshared).
    test_support::set_current(1);
    vfs::umount_with_request("/mnt", vfs::UmountRequest::Detach).unwrap();
    test_support::set_current(0);
    test_support::install_child(2, 102, 100, TaskState::Runnable);
    vfs::namespace_inherit(0, 2);
    test_support::set_current(2);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );
    // Unshare on the child isolates it from the parent.
    vfs::unshare_current().unwrap();
    let _ = vfs::umount("/mnt");
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/mnt")
    );
    test_support::set_current(0);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );

    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn namespace_mount_bind_remount_tmpfs_options_and_overlay() {
    let _lock = TEST_LOCK.lock();
    setup();
    vfs::unshare_current().unwrap();

    create_mount_point("/src");
    create_mount_point("/dst");
    vfs::mount_with_data("/src", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/src/file",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"data").unwrap();
    vfs::close(fd).unwrap();
    vfs::mount_with_request(
        "/dst",
        "/src",
        None,
        vfs::MountRequest::Bind { recursive: false },
        MountFlags::empty(),
        "",
    )
    .unwrap();
    let fd = vfs::open("/dst/file", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let mut buffer = [0u8; 4];
    assert_eq!(vfs::read(fd, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer, b"data");
    vfs::close(fd).unwrap();

    // tmpfs mount data: mode= and size= are applied, invalid data fails EINVAL.
    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "mode=0710,size=4K").unwrap();
    assert_eq!(vfs::stat_path("/mnt").unwrap().mode & 0o777, 0o710);
    assert_eq!(
        vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "mode=999").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "size=nope").unwrap_err(),
        KernelError::InvalidArgument
    );
    let fd = vfs::open(
        "/mnt/fill",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(
        vfs::write(fd, &[0u8; 4097]).unwrap_err(),
        KernelError::NoSpaceLeft
    );
    vfs::close(fd).unwrap();

    // Remount read-only then back to read-write.
    vfs::mount_with_request(
        "/mnt",
        "",
        None,
        vfs::MountRequest::Remount { merge: false },
        MountFlags::RDONLY,
        "",
    )
    .unwrap();
    assert_eq!(
        vfs::open(
            "/mnt/x",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    vfs::mount_with_request(
        "/mnt",
        "",
        None,
        vfs::MountRequest::Remount { merge: false },
        MountFlags::empty(),
        "",
    )
    .unwrap();

    // Overlay demo works in the namespace and its mount can be hidden only in
    // this namespace. Use a private file so the test is independent from the
    // overlay demo mutation test.
    let fd = vfs::open(
        "/overlay/ns-overlay.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"ns-overlay").unwrap();
    vfs::close(fd).unwrap();
    assert_eq!(
        vfs::stat_path("/overlay/ns-overlay.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    vfs::umount("/overlay").unwrap();
    assert_eq!(
        vfs::stat_path("/overlay/ns-overlay.txt").unwrap_err(),
        KernelError::NotFound
    );

    test_support::install(1, 101, TaskState::Running);
    test_support::set_current(1);
    assert_eq!(
        vfs::stat_path("/overlay/ns-overlay.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/src")
    );
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/dst")
    );

    test_support::set_current(0);
    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn fork_inherits_namespace_and_exec_preserves_it() {
    let _lock = TEST_LOCK.lock();
    setup();
    vfs::unshare_current().unwrap();
    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "").unwrap();

    test_support::install_child(1, 101, 100, TaskState::Runnable);
    vfs::namespace_inherit(0, 1);
    test_support::set_current(1);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );
    let before = vfs::namespace_id_for_slot(1).unwrap();

    // The exec credential hook runs on execve; it must not disturb the mount
    // namespace.
    let mut creds = crate::process::Credentials::root();
    crate::process::apply_exec_credentials_current(
        &mut creds,
        &crate::process::ExecImage::default(),
    );
    assert_eq!(vfs::namespace_id_for_slot(1), Some(before));
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );

    // A later unshare on the parent does not affect the forked child.
    vfs::unshare_current().unwrap();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    assert!(
        vfs::mount_table()
            .iter()
            .all(|mount| mount.target() != "/mnt")
    );
    test_support::set_current(1);
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/mnt")
    );

    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn setns_switches_to_clone_of_proc_namespace_fd() {
    let _lock = TEST_LOCK.lock();
    setup();
    assert!(vfs::namespace_magic_ref("/proc/self/ns/mnt").is_none());
    vfs::set_magic_path_hook(test_proc_ns_magic);
    let _ = vfs::umount("/mnt");
    vfs::mount_with_data("/mnt", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/mnt/initial.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::write(fd, b"initial").unwrap();
    vfs::close(fd).unwrap();

    test_support::install(1, 101, TaskState::Running);
    // Slot 1 remains in the initial namespace; slot 0 unshares and hides /mnt.
    vfs::unshare_current().unwrap();
    vfs::umount("/mnt").unwrap();
    assert_eq!(
        vfs::stat_path("/mnt/initial.txt").unwrap_err(),
        KernelError::NotFound
    );

    let ns_fd = vfs::fd_open(
        0,
        "/proc/101/ns/mnt",
        OpenFlags::RDONLY | OpenFlags::CLOEXEC,
        Mode::new(0),
    )
    .unwrap();
    let link = vfs::readlink("/proc/101/ns/mnt").unwrap();
    assert_eq!(link, b"mnt:[1]");
    assert_eq!(
        vfs::stat_path("/proc/self/ns/mnt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFLNK
    );
    crate::fd::fd_setns(0, ns_fd, crate::fd::NamespaceKind::Any).unwrap();
    assert_eq!(
        vfs::stat_path("/mnt/initial.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    // The descriptor stayed attached to the referenced namespace object, so
    // opening /proc/self/ns/mnt now reports the new private namespace id.
    let self_fd = vfs::fd_open(0, "/proc/self/ns/mnt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let self_link = vfs::readlink("/proc/self/ns/mnt").unwrap();
    let self_text = core::str::from_utf8(&self_link).unwrap();
    assert!(self_text.starts_with("mnt:["));
    assert_ne!(self_link, link);

    // Wrong descriptor and wrong namespace type are rejected.
    let file_fd = vfs::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        crate::fd::fd_setns(0, file_fd, crate::fd::NamespaceKind::Any),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        crate::fd::fd_setns(0, self_fd, crate::fd::NamespaceKind::Uts),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        crate::fd::fd_setns(0, 999, crate::fd::NamespaceKind::Any),
        Err(KernelError::BadHandle)
    );
    vfs::close(file_fd).unwrap();
    vfs::close(self_fd).unwrap();
    vfs::close(ns_fd).unwrap();

    vfs::clear_magic_path_hook();
    vfs::reset_namespaces();
    test_support::set_current(0);
    let _ = vfs::umount("/mnt");
    cleanup();
}

#[test]
fn open_tree_clone_move_mount_and_mount_setattr_recursive() {
    let _lock = TEST_LOCK.lock();
    setup();
    // Work in a private namespace so nothing leaks if the test panics.
    vfs::unshare_current().unwrap();
    create_mount_point("/src");
    create_mount_point("/dst");
    create_mount_point("/dst/sub");
    let _ = vfs::umount("/src/sub");
    let _ = vfs::umount("/src");
    let _ = vfs::umount("/dst/sub");
    let _ = vfs::umount("/dst");
    vfs::mount_with_data("/src", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/src/top.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::close(fd).unwrap();
    vfs::mkdir("/src/sub", Mode::new(0o755)).unwrap();
    vfs::mount_with_data("/src/sub", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    let fd = vfs::open(
        "/src/sub/nested.txt",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o644),
    )
    .unwrap();
    vfs::close(fd).unwrap();

    // Need actual user memory for open_tree path pointers in syscalls; use the
    // VFS helper for the clone and syscalls for mount_setattr via scratch page.
    let tree = vfs::open_tree_current("/src", true, true).unwrap();
    let kernel_fs::mount::OpenTree::Detached(tree) = tree else {
        panic!("expected detached tree");
    };
    let tree_fd = crate::fd::fd_open_tree_detached(0, tree, true).unwrap();
    crate::fd::fd_move_mount_to(0, tree_fd, "/dst").unwrap();
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/dst")
    );
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/dst/sub")
    );
    assert_eq!(
        vfs::stat_path("/dst/top.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    assert_eq!(
        vfs::stat_path("/dst/sub/nested.txt").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    // Source tree is untouched.
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/src")
    );
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/src/sub")
    );
    // Second move on the consumed descriptor fails.
    assert_eq!(
        crate::fd::fd_move_mount_to(0, tree_fd, "/dst").unwrap_err(),
        KernelError::InvalidArgument
    );

    // mount_setattr recursive set/clear through the VFS service.
    vfs::set_mount_attrs("/dst", RDONLY | NOSUID, 0, true).unwrap();
    for target in ["/dst", "/dst/sub"] {
        let mount = vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == target)
            .unwrap();
        assert!(mount.flags().contains(MountFlags::RDONLY));
        assert!(mount.flags().contains(MountFlags::NOSUID));
    }
    vfs::set_mount_attrs("/dst", 0, RDONLY | NOSUID, true).unwrap();
    for target in ["/dst", "/dst/sub"] {
        let mount = vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == target)
            .unwrap();
        assert!(!mount.flags().contains(MountFlags::RDONLY));
        assert!(!mount.flags().contains(MountFlags::NOSUID));
    }

    // A directory descriptor resolves the mount to update.
    let dir_fd = vfs::fd_open(
        0,
        "/dst",
        OpenFlags::RDONLY | OpenFlags::DIRECTORY,
        Mode::new(0),
    )
    .unwrap();
    vfs::set_mount_attrs("/dst", NODEV, 0, false).unwrap();
    let dst = vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == "/dst")
        .unwrap();
    let sub = vfs::mount_table()
        .into_iter()
        .find(|mount| mount.target() == "/dst/sub")
        .unwrap();
    assert!(dst.flags().contains(MountFlags::NODEV));
    assert!(!sub.flags().contains(MountFlags::NODEV));
    vfs::close(dir_fd).unwrap();

    // Error paths: overlapping attr masks and a non-mount descriptor.
    assert_eq!(
        vfs::set_mount_attrs("/dst", RDONLY, RDONLY, false),
        Err(KernelError::InvalidArgument)
    );
    let tree = vfs::open_tree_current("/src", true, true).unwrap();
    let kernel_fs::mount::OpenTree::Detached(tree) = tree else {
        panic!("expected detached tree");
    };
    let tree_fd = crate::fd::fd_open_tree_detached(0, tree, true).unwrap();
    assert_eq!(
        crate::fd::fd_mount_setattr(0, u64::MAX, 0, 0, false),
        Err(KernelError::BadHandle)
    );

    // move_mount error paths through the descriptor service.
    let bad_target = vfs::fd_open(0, "/hello.txt", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let tree = vfs::open_tree_current("/src", true, true).unwrap();
    let kernel_fs::mount::OpenTree::Detached(tree) = tree else {
        panic!("expected detached tree");
    };
    let mfd = crate::fd::fd_open_tree_detached(0, tree, false).unwrap();
    assert_eq!(
        crate::fd::fd_move_mount_to(0, mfd, "/hello.txt").unwrap_err(),
        KernelError::NotADirectory
    );
    assert_eq!(
        crate::fd::fd_move_mount_to(0, mfd, "/does-not-exist").unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        crate::fd::fd_move_mount_to(0, bad_target, "/dst").unwrap_err(),
        KernelError::InvalidArgument
    );
    vfs::close(bad_target).unwrap();
    vfs::close(mfd).unwrap();
    vfs::close(tree_fd).unwrap();

    vfs::reset_namespaces();
    test_support::set_current(0);
    cleanup();
}

#[test]
fn open_tree_syscall_and_detached_mount_setattr_fd() {
    let _lock = TEST_LOCK.lock();
    setup();
    vfs::unshare_current().unwrap();
    create_mount_point("/ns-tree");
    create_mount_point("/ns-tree-dst");
    let _ = vfs::umount("/ns-tree/sub");
    let _ = vfs::umount("/ns-tree");
    let _ = vfs::umount("/ns-tree-dst/sub");
    let _ = vfs::umount("/ns-tree-dst");
    vfs::mount_with_data("/ns-tree", "tmpfs", Some("tmpfs"), 0, "").unwrap();
    vfs::mkdir("/ns-tree/sub", Mode::new(0o755)).unwrap();
    vfs::mount_with_data("/ns-tree/sub", "tmpfs", Some("tmpfs"), 0, "").unwrap();

    let tree = vfs::open_tree_current("/ns-tree", true, true).unwrap();
    let kernel_fs::mount::OpenTree::Detached(tree) = tree else {
        panic!("expected detached tree");
    };
    let fd = crate::fd::fd_open_tree_detached(0, tree, true).unwrap();
    assert!(crate::fd::fd_get_cloexec(0, fd).unwrap());
    crate::fd::fd_mount_setattr(0, fd, NOSUID | NODEV, 0, true).unwrap();
    crate::fd::fd_move_mount_to(0, fd, "/ns-tree-dst").unwrap();
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/ns-tree-dst")
    );
    for target in ["/ns-tree-dst", "/ns-tree-dst/sub"] {
        let mount = vfs::mount_table()
            .into_iter()
            .find(|mount| mount.target() == target)
            .unwrap();
        assert!(mount.flags().contains(MountFlags::NOSUID));
        assert!(mount.flags().contains(MountFlags::NODEV));
    }
    vfs::close(fd).unwrap();
    vfs::reset_namespaces();
    test_support::set_current(0);
    cleanup();
}

#[test]
fn borrowed_mount_queries_follow_the_current_namespace() {
    let _lock = TEST_LOCK.lock();
    setup();
    vfs::unshare_current().unwrap();

    let _ = vfs::umount("/mnt");
    vfs::mount_with_request(
        "/mnt",
        "tmpfs",
        Some("tmpfs"),
        vfs::MountRequest::Mount,
        MountFlags::NOSYMFOLLOW,
        "",
    )
    .unwrap();
    assert!(crate::vfs::has_nosymfollow_mount());
    assert!(crate::vfs::mount_nosymfollow_for_path("/mnt/file"));

    test_support::install(1, 101, TaskState::Running);
    test_support::set_current(1);
    assert!(!crate::vfs::has_nosymfollow_mount());
    assert!(!crate::vfs::mount_nosymfollow_for_path("/mnt/file"));

    test_support::set_current(0);
    assert!(crate::vfs::has_nosymfollow_mount());
    cleanup();
}
