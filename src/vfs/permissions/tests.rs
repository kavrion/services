//! Host tests for POSIX DAC and capability enforcement in the VFS.

use kavrion_abi::caps::{CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, SETFCAP, SYS_ADMIN};
use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::task::TaskState;
use kernel_fs::mount::MountFlags;
use kernel_fs::vfs::{S_IFBLK, S_IFCHR, S_IFMT};

use crate::vfs::permissions::{
    AccessIdentity, access_fd_mode_with_identity, access_path_mode_nofollow_with_identity,
    access_path_mode_with_identity, clear_capability_gate_hook, clear_mknod_authorization_hook,
    clear_mount_authorization_hook, has_effective_cap, set_capability_gate_hook,
    set_mknod_authorization_hook, set_mount_authorization_hook,
};

use crate::process::test_support;
use crate::process::{CapabilitySets, Credentials};
use crate::vfs::{self, TEST_LOCK};

fn cap_mask(caps: &[u32]) -> u64 {
    let mut mask = 0u64;
    for cap in caps {
        mask |= 1u64 << cap;
    }
    mask
}

fn credentials(uid: u32, gid: u32, caps: &[u32], groups: &[u32]) -> Credentials {
    let mask = cap_mask(caps);
    let mut creds = Credentials::root();
    creds.uid = uid;
    creds.euid = uid;
    creds.suid = uid;
    creds.gid = gid;
    creds.egid = gid;
    creds.sgid = gid;
    creds.fsuid = uid;
    creds.fsgid = gid;
    creds.caps = CapabilitySets::empty();
    creds.caps.effective = mask;
    creds.caps.permitted = mask;
    creds.caps.bounding = CapabilitySets::ALL_KNOWN;
    creds.set_groups(groups).unwrap();
    creds
}

fn access_credentials(
    real_uid: u32,
    effective_uid: u32,
    real_gid: u32,
    effective_gid: u32,
    caps: &[u32],
    groups: &[u32],
) -> Credentials {
    let mut creds = credentials(real_uid, real_gid, caps, groups);
    creds.euid = effective_uid;
    creds.suid = effective_uid;
    creds.egid = effective_gid;
    creds.sgid = effective_gid;
    creds.fsuid = effective_uid;
    creds.fsgid = effective_gid;
    creds
}

fn set_owned_file(path: &str, uid: u32, gid: u32, mode: u32) {
    let _ = vfs::unlink(path);
    make_file(path, 0o600);
    vfs::chown(path, uid, gid).unwrap();
    vfs::chmod(path, Mode::new(mode)).unwrap();
}

fn setup() {
    vfs::init().unwrap();
    vfs::fd_close_all(0);
    test_support::clear();
    vfs::reset_namespaces();
    test_support::install(0, 100, TaskState::Running);
    test_support::set_current(0);
    vfs::fd_init(0).unwrap();
}

fn set_creds(creds: Credentials) {
    test_support::set_credentials(0, creds);
}

fn cleanup() {
    vfs::reset_namespaces();
    test_support::clear();
    vfs::fd_close_all(0);
    let _ = vfs::fd_init(0);
    for file in [
        "/perm-mode",
        "/perm-open/new",
        "/perm-open/dev",
        "/perm-owned",
        "/perm-own",
        "/perm-sticky/victim",
        "/perm-sticky/victim2",
        "/perm-sticky/own",
        "/perm-fd",
        "/perm-ro/file",
        "/perm-access-owned",
        "/perm-access-real",
        "/perm-access-sup-real",
        "/perm-access-sup-shared",
        "/perm-access-sup-other",
        "/perm-access-dac",
        "/perm-access-root",
        "/perm-access-setuid-own",
        "/perm-access-setuid-other",
        "/perm-access-link",
    ] {
        let _ = vfs::unlink(file);
    }
    for directory in [
        "/perm-open",
        "/perm-locked",
        "/perm-sticky",
        "/perm-ro",
        "/perm-shm",
    ] {
        let _ = vfs::umount(directory);
        let _ = vfs::rmdir(directory);
    }
}

fn make_file(path: &str, mode: u32) {
    let _ = vfs::unlink(path);
    let fd = vfs::open(
        path,
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(mode | 0o100000),
    )
    .expect("create file");
    vfs::close(fd).unwrap();
}

fn make_dir(path: &str, mode: u32) {
    let _ = vfs::rmdir(path);
    let _ = vfs::mkdir(path, Mode::new(mode));
}

fn test_mount_authorization() -> kernel_core::KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    if creds.has_cap_effective(SYS_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn test_capability_gate(cap: u32) -> kernel_core::KernelResult<()> {
    let creds = crate::process::current_credentials_or_root();
    if creds.has_cap_effective(cap) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn test_mknod_authorization(mode: u32) -> kernel_core::KernelResult<()> {
    let kind = mode & S_IFMT;
    if (kind == S_IFCHR || kind == S_IFBLK) && !has_effective_cap(kavrion_abi::caps::MKNOD) {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}

struct AuthorizationHooks;

impl AuthorizationHooks {
    fn install() -> Self {
        set_mount_authorization_hook(test_mount_authorization);
        set_capability_gate_hook(test_capability_gate);
        set_mknod_authorization_hook(test_mknod_authorization);
        Self
    }
}

impl Drop for AuthorizationHooks {
    fn drop(&mut self) {
        clear_mount_authorization_hook();
        clear_capability_gate_hook();
        clear_mknod_authorization_hook();
    }
}

#[test]
fn neutral_authorization_defaults_accept_and_hooks_override() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(credentials(1000, 1000, &[], &[]));
    clear_mount_authorization_hook();
    clear_capability_gate_hook();
    clear_mknod_authorization_hook();
    assert_eq!(
        crate::vfs::permissions::require_mount_authorization(),
        Ok(())
    );
    assert_eq!(crate::vfs::permissions::require_cap(SYS_ADMIN), Ok(()));
    assert_eq!(
        crate::vfs::permissions::check_mknod_mode(S_IFCHR | 0o600),
        Ok(())
    );

    let hooks = AuthorizationHooks::install();
    assert_eq!(
        crate::vfs::permissions::require_mount_authorization(),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        crate::vfs::permissions::require_sys_admin(),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        crate::vfs::permissions::require_cap(SYS_ADMIN),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        crate::vfs::permissions::check_mknod_mode(S_IFCHR | 0o600),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(crate::vfs::permissions::check_mknod_mode(0o010644), Ok(()));
    drop(hooks);
    assert_eq!(
        crate::vfs::permissions::require_mount_authorization(),
        Ok(())
    );
    cleanup();
}

#[test]
fn mode_denial_root_bypass_and_dac_capabilities() {
    let _lock = TEST_LOCK.lock();
    setup();
    make_file("/perm-mode", 0o600);

    let owner = credentials(1000, 1000, &[], &[]);
    set_creds(owner);
    assert_eq!(
        vfs::open("/perm-mode", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::PermissionDenied
    );
    assert_eq!(
        vfs::stat_path("/perm-mode").unwrap().mode & S_IFMT,
        kernel_fs::vfs::S_IFREG
    );
    assert_eq!(
        vfs::access_path_mode("/perm-mode", Mode::new(4)).unwrap_err(),
        KernelError::PermissionDenied
    );
    assert!(vfs::access_path_mode("/perm-mode", Mode::new(0)).is_ok());

    // DAC_READ_SEARCH grants read but not write.
    set_creds(credentials(2000, 2000, &[DAC_READ_SEARCH], &[]));
    let fd = vfs::open("/perm-mode", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    vfs::close(fd).unwrap();
    assert_eq!(
        vfs::open("/perm-mode", OpenFlags::WRONLY, Mode::new(0)).unwrap_err(),
        KernelError::PermissionDenied
    );

    // DAC_OVERRIDE grants both; root bypass does too.
    set_creds(credentials(2000, 2000, &[DAC_OVERRIDE], &[]));
    let fd = vfs::open("/perm-mode", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::close(fd).unwrap();

    set_creds(Credentials::root());
    let fd = vfs::open("/perm-mode", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::close(fd).unwrap();
    cleanup();
}

#[test]
fn create_mkdir_mknod_and_ownership_follow_credentials() {
    let _lock = TEST_LOCK.lock();
    let _hooks = AuthorizationHooks::install();
    setup();
    make_dir("/perm-open", 0o777);
    set_creds(credentials(1000, 1000, &[], &[50]));

    let fd = vfs::open(
        "/perm-open/new",
        OpenFlags::CREAT | OpenFlags::RDWR,
        Mode::new(0o600),
    )
    .unwrap();
    vfs::write(fd, b"owned").unwrap();
    vfs::close(fd).unwrap();
    let metadata = vfs::stat_path("/perm-open/new").unwrap();
    assert_eq!(metadata.uid, 1000);
    assert_eq!(metadata.gid, 1000);
    assert_eq!(metadata.mode & 0o777, 0o600);

    // The owner can read/write its own file; a stranger needs permissions.
    let fd = vfs::open("/perm-open/new", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::write(fd, b"more").unwrap();
    vfs::close(fd).unwrap();
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::open("/perm-open/new", OpenFlags::RDONLY, Mode::new(0)).unwrap_err(),
        KernelError::PermissionDenied
    );

    // A non-writable directory denies creation for non-root callers.
    set_creds(Credentials::root());
    make_dir("/perm-locked", 0o755);
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::open(
            "/perm-locked/file",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::PermissionDenied
    );
    assert_eq!(
        vfs::mkdir("/perm-locked/sub", Mode::new(0o755)).unwrap_err(),
        KernelError::PermissionDenied
    );
    assert_eq!(
        vfs::symlink("/target", "/perm-locked/link").unwrap_err(),
        KernelError::PermissionDenied
    );
    // Device nodes additionally require MKNOD.
    assert_eq!(
        vfs::mknod("/perm-open/dev", Mode::new(S_IFCHR | 0o600), 0).unwrap_err(),
        KernelError::NotPermitted
    );

    // FOWNER allows chmod on another user's file but a UID change still
    // requires CHOWN.
    set_creds(Credentials::root());
    make_file("/perm-owned", 0o600);
    set_creds(credentials(1000, 1000, &[FOWNER], &[]));
    vfs::chmod("/perm-owned", Mode::new(0o640)).unwrap();
    assert_eq!(
        vfs::chown("/perm-owned", 1000, 1000).unwrap_err(),
        KernelError::NotPermitted
    );
    set_creds(credentials(1000, 1000, &[CHOWN], &[]));
    vfs::chown("/perm-owned", 1000, 1000).unwrap();

    // Unprivileged callers without SETFCAP cannot set security.capability.
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::require_setfcap().unwrap_err(),
        KernelError::NotPermitted
    );
    set_creds(credentials(1000, 1000, &[SETFCAP], &[]));
    vfs::require_setfcap().unwrap();
    cleanup();
}

#[test]
fn sticky_directory_deletion_rules() {
    let _lock = TEST_LOCK.lock();
    setup();
    make_dir("/perm-sticky", 0o1777);
    set_creds(Credentials::root());
    make_file("/perm-sticky/victim", 0o666);
    vfs::chown("/perm-sticky/victim", 2000, 2000).unwrap();

    set_creds(credentials(3000, 3000, &[], &[]));
    make_file("/perm-sticky/own", 0o666);
    assert_eq!(
        vfs::unlink("/perm-sticky/victim").unwrap_err(),
        KernelError::NotPermitted
    );
    vfs::unlink("/perm-sticky/own").unwrap();

    // The owner of the victim, the sticky directory owner and FOWNER win.
    set_creds(credentials(2000, 2000, &[], &[]));
    vfs::unlink("/perm-sticky/victim").unwrap();
    set_creds(Credentials::root());
    make_file("/perm-sticky/victim2", 0o666);
    vfs::chown("/perm-sticky/victim2", 2000, 2000).unwrap();
    set_creds(credentials(3000, 3000, &[FOWNER], &[]));
    vfs::unlink("/perm-sticky/victim2").unwrap();
    cleanup();
}

#[test]
fn chmod_and_chown_owner_and_capability_checks() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_file("/perm-own", 0o600);
    vfs::chown("/perm-own", 1000, 1000).unwrap();
    vfs::chmod("/perm-own", Mode::new(0o600)).unwrap();

    // Owner can chmod; stranger cannot; FOWNER can.
    set_creds(credentials(1000, 1000, &[], &[50]));
    vfs::chmod("/perm-own", Mode::new(0o640)).unwrap();
    // Owner can change the group to one of its supplementary groups without
    // CHOWN, but cannot change the user ID.
    vfs::chown("/perm-own", 1000, 50).unwrap();
    assert_eq!(
        vfs::chown("/perm-own", 2000, 50).unwrap_err(),
        KernelError::NotPermitted
    );
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::chmod("/perm-own", Mode::new(0o777)).unwrap_err(),
        KernelError::NotPermitted
    );
    assert_eq!(
        vfs::chown("/perm-own", 2000, 2000).unwrap_err(),
        KernelError::NotPermitted
    );
    set_creds(credentials(2000, 2000, &[FOWNER], &[]));
    vfs::chmod("/perm-own", Mode::new(0o644)).unwrap();
    assert_eq!(
        vfs::chown("/perm-own", 2000, 2000).unwrap_err(),
        KernelError::NotPermitted
    );
    set_creds(credentials(2000, 2000, &[CHOWN], &[]));
    vfs::chown("/perm-own", 2000, 2000).unwrap();
    cleanup();
}

#[test]
fn fd_operations_use_open_mode_and_survive_chmod_zero() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_file("/perm-fd", 0o644);

    // DAC is enforced when opening the descriptor, not re-checked on every
    // write/truncate/fallocate of an already-open regular file.
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::PermissionDenied
    );
    let ro = vfs::open("/perm-fd", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    assert_eq!(
        crate::fd::fd_write(0, ro, b"x").unwrap_err(),
        KernelError::BadHandle
    );
    assert_eq!(
        crate::fd::fd_pwrite(0, ro, b"x", 0).unwrap_err(),
        KernelError::BadHandle
    );
    assert_eq!(
        crate::fd::fd_truncate(0, ro, 0).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        crate::fd::fd_fallocate(0, ro, false, 0, 4).unwrap_err(),
        KernelError::BadHandle
    );
    vfs::close(ro).unwrap();

    // A descriptor opened writable stays writable after the owner removes all
    // mode bits: the Wayland SHM-pair pattern (fchmod(fd, 0) then ftruncate).
    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-fd");
    make_file("/perm-fd", 0o600);
    vfs::chown("/perm-fd", 1000, 1000).unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    let fd = vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap();
    vfs::chmod("/perm-fd", Mode::new(0o000)).unwrap();
    crate::fd::fd_truncate(0, fd, 4).unwrap();
    assert_eq!(vfs::write(fd, b"data").unwrap(), 4);
    assert_eq!(crate::fd::fd_pwrite(0, fd, b"xy", 1).unwrap(), 2);
    crate::fd::fd_fallocate(0, fd, false, 0, 8).unwrap();
    assert_eq!(crate::fd::fd_stat(0, fd).unwrap().size, 8);
    vfs::close(fd).unwrap();
    assert_eq!(
        vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::PermissionDenied
    );

    // Opening as a privileged caller and later dropping credentials keeps
    // the access granted at open time, as on Linux.
    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-fd");
    make_file("/perm-fd", 0o600);
    let fd = vfs::open("/perm-fd", OpenFlags::RDWR, Mode::new(0)).unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(vfs::write(fd, b"open-granted").unwrap(), 12);
    crate::fd::fd_truncate(0, fd, 4).unwrap();
    crate::fd::fd_fallocate(0, fd, false, 0, 6).unwrap();
    vfs::close(fd).unwrap();
    cleanup();
}

#[test]
fn default_tmpfs_mount_allows_unprivileged_shm_pair() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_dir("/perm-shm", 0o755);
    vfs::mount_with_data("/perm-shm", "tmpfs", Some("tmpfs"), 0, "mode=1777").unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::stat_path("/perm-shm").unwrap().mode,
        kernel_fs::vfs::S_IFDIR | 0o1777
    );
    // Wayland SHM-pair flow: create in /dev/shm as the user, chmod 0, then
    // truncate the still-writable descriptor.
    let fd = vfs::open(
        "/perm-shm/shm-obj",
        OpenFlags::CREAT | OpenFlags::RDWR | OpenFlags::TRUNC,
        Mode::new(0o600),
    )
    .unwrap();
    vfs::chmod("/perm-shm/shm-obj", Mode::new(0o000)).unwrap();
    crate::fd::fd_truncate(0, fd, 4096).unwrap();
    vfs::close(fd).unwrap();
    set_creds(Credentials::root());
    cleanup();
}

#[test]
fn read_only_mount_erofs_wins_over_permission_checks() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    let _ = vfs::umount("/perm-ro");
    let _ = vfs::rmdir("/perm-ro");
    let _ = vfs::mkdir("/perm-ro", Mode::new(0o755));
    vfs::mount_with_data("/perm-ro", "tmpfs", Some("tmpfs"), 0, "mode=0777").unwrap();
    make_file("/perm-ro/file", 0o644);
    vfs::mount_with_request(
        "/perm-ro",
        "",
        None,
        vfs::MountRequest::Remount { merge: false },
        MountFlags::RDONLY,
        "",
    )
    .unwrap();

    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::open("/perm-ro/file", OpenFlags::WRONLY, Mode::new(0)).unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    assert_eq!(
        vfs::open(
            "/perm-ro/new",
            OpenFlags::CREAT | OpenFlags::WRONLY,
            Mode::new(0o600)
        )
        .unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    assert_eq!(
        vfs::unlink("/perm-ro/file").unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    assert_eq!(
        vfs::mkdir("/perm-ro/sub", Mode::new(0o755)).unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    assert_eq!(
        vfs::chmod("/perm-ro/file", Mode::new(0o777)).unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    assert_eq!(
        vfs::chown("/perm-ro/file", 1000, 1000).unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );
    assert_eq!(
        vfs::truncate_path("/perm-ro/file", 0).unwrap_err(),
        KernelError::ReadOnlyFilesystem
    );

    // Mount and unmount follow the installed authorization hook.
    let hooks = AuthorizationHooks::install();
    assert_eq!(
        vfs::mount_with_request(
            "/perm-ro",
            "",
            None,
            vfs::MountRequest::Remount { merge: false },
            MountFlags::empty(),
            "",
        )
        .unwrap_err(),
        KernelError::NotPermitted
    );
    assert_eq!(
        vfs::umount("/perm-ro").unwrap_err(),
        KernelError::NotPermitted
    );

    set_creds(credentials(1000, 1000, &[SYS_ADMIN], &[]));
    vfs::umount("/perm-ro").unwrap();
    drop(hooks);
    cleanup();
}

#[test]
fn move_mount_path_requires_mount_authorization() {
    let _lock = TEST_LOCK.lock();
    let hooks = AuthorizationHooks::install();
    setup();
    let _ = vfs::umount("/perm-move-src");
    let _ = vfs::umount("/perm-move-dst");
    let _ = vfs::rmdir("/perm-move-src");
    let _ = vfs::rmdir("/perm-move-dst");
    make_dir("/perm-move-src", 0o755);
    make_dir("/perm-move-dst", 0o755);
    vfs::mount("/perm-move-src", "tmpfs", "tmpfs", 0).unwrap();

    set_creds(credentials(1000, 1000, &[], &[]));
    assert_eq!(
        vfs::move_mount_path("/perm-move-src", "/perm-move-dst").unwrap_err(),
        KernelError::NotPermitted
    );
    let mounts = vfs::mount_table();
    assert!(
        mounts
            .iter()
            .any(|mount| mount.target() == "/perm-move-src")
    );
    assert!(
        !mounts
            .iter()
            .any(|mount| mount.target() == "/perm-move-dst")
    );

    set_creds(credentials(1000, 1000, &[SYS_ADMIN], &[]));
    vfs::move_mount_path("/perm-move-src", "/perm-move-dst").unwrap();
    assert!(
        vfs::mount_table()
            .iter()
            .any(|mount| mount.target() == "/perm-move-dst")
    );
    set_creds(Credentials::root());
    vfs::umount("/perm-move-dst").unwrap();
    let _ = vfs::rmdir("/perm-move-src");
    let _ = vfs::rmdir("/perm-move-dst");
    drop(hooks);
    cleanup();
}

#[test]
fn set_times_enforces_owner_fowner_and_current_time_write_rules() {
    use crate::vfs::permissions::TimeChange;

    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-times");
    make_file("/perm-times", 0o400);
    let stamp = kavrion_abi::types::Timespec {
        tv_sec: 111,
        tv_nsec: 222,
    };

    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::set_times("/perm-times", Some(stamp), Some(stamp)).unwrap_err(),
        KernelError::NotPermitted
    );
    assert_eq!(
        crate::vfs::permissions::set_times_with_policy(
            "/perm-times",
            Some(stamp),
            Some(stamp),
            TimeChange::Current,
        )
        .unwrap_err(),
        KernelError::PermissionDenied
    );

    set_creds(Credentials::root());
    vfs::chmod("/perm-times", Mode::new(0o666)).unwrap();
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::set_times("/perm-times", Some(stamp), Some(stamp)).unwrap_err(),
        KernelError::NotPermitted
    );
    crate::vfs::permissions::set_times_with_policy(
        "/perm-times",
        Some(stamp),
        Some(stamp),
        TimeChange::Current,
    )
    .unwrap();
    assert_eq!(vfs::stat_path("/perm-times").unwrap().mtime, stamp);

    set_creds(Credentials::root());
    vfs::chown("/perm-times", 1000, 1000).unwrap();
    vfs::chmod("/perm-times", Mode::new(0o400)).unwrap();
    set_creds(credentials(1000, 1000, &[], &[]));
    let other = kavrion_abi::types::Timespec {
        tv_sec: 333,
        tv_nsec: 444,
    };
    vfs::set_times("/perm-times", Some(other), Some(other)).unwrap();
    assert_eq!(vfs::stat_path("/perm-times").unwrap().mtime, other);
    set_creds(credentials(2000, 2000, &[FOWNER], &[]));
    let fowner = kavrion_abi::types::Timespec {
        tv_sec: 555,
        tv_nsec: 666,
    };
    vfs::set_times("/perm-times", Some(fowner), Some(fowner)).unwrap();
    assert_eq!(vfs::stat_path("/perm-times").unwrap().mtime, fowner);

    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-times");
    cleanup();
}

#[test]
fn open_nofollow_rejects_symlink_and_opens_regular_file() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    make_file("/perm-target", 0o644);
    let _ = vfs::unlink("/perm-link");
    vfs::symlink("/perm-target", "/perm-link").unwrap();

    // Plain O_NOFOLLOW must not follow the final symlink and reports ELOOP.
    assert_eq!(
        vfs::open(
            "/perm-link",
            OpenFlags::RDONLY | OpenFlags::NOFOLLOW,
            Mode::new(0)
        )
        .unwrap_err(),
        KernelError::SymlinkLoop
    );
    // O_PATH|O_NOFOLLOW opens the link itself.
    let fd = vfs::open(
        "/perm-link",
        OpenFlags::PATH | OpenFlags::NOFOLLOW,
        Mode::new(0),
    )
    .unwrap();
    vfs::close(fd).unwrap();
    // The same flags on a regular file succeed.
    let fd = vfs::open(
        "/perm-target",
        OpenFlags::RDONLY | OpenFlags::NOFOLLOW,
        Mode::new(0),
    )
    .unwrap();
    vfs::close(fd).unwrap();
    // O_CREAT|O_EXCL on an existing symlink reports EEXIST.
    assert_eq!(
        vfs::open(
            "/perm-link",
            OpenFlags::RDONLY | OpenFlags::NOFOLLOW | OpenFlags::CREAT | OpenFlags::EXCL,
            Mode::new(0o644)
        )
        .unwrap_err(),
        KernelError::AlreadyExists
    );

    let _ = vfs::unlink("/perm-link");
    let _ = vfs::unlink("/perm-target");
    cleanup();
}

#[test]
fn hard_link_enforces_protected_hardlinks_rules() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-link-src");
    let _ = vfs::unlink("/perm-link-dst/a");
    let _ = vfs::unlink("/perm-link-dst/b");
    let _ = vfs::unlink("/perm-link-dst/c");
    let _ = vfs::unlink("/perm-link-dst/d");
    let _ = vfs::rmdir("/perm-link-dst");
    let _ = vfs::rmdir("/perm-link-dir");
    make_file("/perm-link-src", 0o600);
    make_dir("/perm-link-dst", 0o777);
    make_dir("/perm-link-dir", 0o755);

    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::link("/perm-link-src", "/perm-link-dst/a").unwrap_err(),
        KernelError::NotPermitted
    );
    assert_eq!(
        vfs::link("/perm-link-dir", "/perm-link-dst/d").unwrap_err(),
        KernelError::NotPermitted
    );

    set_creds(Credentials::root());
    vfs::chmod("/perm-link-src", Mode::new(0o666)).unwrap();
    set_creds(credentials(2000, 2000, &[], &[]));
    vfs::link("/perm-link-src", "/perm-link-dst/a").unwrap();
    assert_eq!(vfs::stat_path("/perm-link-dst/a").unwrap().nlink, 2);

    set_creds(Credentials::root());
    vfs::chmod("/perm-link-src", Mode::new(0o4666)).unwrap();
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::link("/perm-link-src", "/perm-link-dst/b").unwrap_err(),
        KernelError::NotPermitted
    );
    set_creds(Credentials::root());
    vfs::chmod("/perm-link-src", Mode::new(0o2666)).unwrap();
    set_creds(credentials(2000, 2000, &[], &[]));
    assert_eq!(
        vfs::link("/perm-link-src", "/perm-link-dst/c").unwrap_err(),
        KernelError::NotPermitted
    );

    set_creds(Credentials::root());
    let _ = vfs::unlink("/perm-link-dst/a");
    let _ = vfs::rmdir("/perm-link-dst");
    let _ = vfs::rmdir("/perm-link-dir");
    let _ = vfs::unlink("/perm-link-src");
    cleanup();
}

#[test]
fn access_identity_selects_real_or_effective_ids() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    set_owned_file("/perm-access-owned", 2000, 2000, 0o600);
    set_owned_file("/perm-access-real", 1000, 1000, 0o600);
    let owned_fd = vfs::open("/perm-access-owned", OpenFlags::RDONLY, Mode::new(0)).unwrap();
    let _ = vfs::unlink("/perm-access-link");
    vfs::symlink("/perm-access-owned", "/perm-access-link").unwrap();

    // Launched set-uid-like process: real UID/GID 1000, effective 2000.
    set_creds(access_credentials(1000, 2000, 1000, 2000, &[], &[]));

    // Effective IDs own /perm-access-owned; the real IDs do not.
    assert_eq!(
        access_path_mode_with_identity("/perm-access-owned", Mode::new(4), AccessIdentity::Real),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-owned",
            Mode::new(4),
            AccessIdentity::Effective
        ),
        Ok(())
    );
    // The legacy entry point defaults to real IDs.
    assert_eq!(
        vfs::access_path_mode("/perm-access-owned", Mode::new(4)),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        access_fd_mode_with_identity(owned_fd, Mode::new(4), AccessIdentity::Real),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        access_fd_mode_with_identity(owned_fd, Mode::new(4), AccessIdentity::Effective),
        Ok(())
    );

    // The real IDs own /perm-access-real; the effective IDs do not.
    assert_eq!(
        access_path_mode_with_identity("/perm-access-real", Mode::new(4), AccessIdentity::Real),
        Ok(())
    );
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-real",
            Mode::new(4),
            AccessIdentity::Effective
        ),
        Err(KernelError::PermissionDenied)
    );

    // Symlink no-follow uses the same view selection.
    assert_eq!(
        access_path_mode_nofollow_with_identity(
            "/perm-access-link",
            Mode::new(4),
            AccessIdentity::Real
        ),
        Ok(())
    );
    let _ = vfs::unlink("/perm-access-link");
    vfs::close(owned_fd).unwrap();
    cleanup();
}

#[test]
fn access_identity_includes_supplementary_groups_and_distinct_gids() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    set_owned_file("/perm-access-sup-real", 3000, 1000, 0o040);
    set_owned_file("/perm-access-sup-shared", 3000, 3000, 0o040);
    set_owned_file("/perm-access-sup-other", 3000, 4000, 0o040);

    // Real GID 1000, effective GID 2000, supplementary group 3000.
    set_creds(access_credentials(1000, 2000, 1000, 2000, &[], &[3000]));

    // Real GID matches the file group only in the real view.
    assert_eq!(
        access_path_mode_with_identity("/perm-access-sup-real", Mode::new(4), AccessIdentity::Real),
        Ok(())
    );
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-sup-real",
            Mode::new(4),
            AccessIdentity::Effective
        ),
        Err(KernelError::PermissionDenied)
    );

    // Supplementary groups are shared by both views.
    for identity in [AccessIdentity::Real, AccessIdentity::Effective] {
        assert_eq!(
            access_path_mode_with_identity("/perm-access-sup-shared", Mode::new(4), identity),
            Ok(())
        );
        assert_eq!(
            access_path_mode_with_identity("/perm-access-sup-other", Mode::new(4), identity),
            Err(KernelError::PermissionDenied)
        );
    }
    cleanup();
}

#[test]
fn access_identity_applies_dac_capabilities_and_root_rules() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    set_owned_file("/perm-access-dac", 2000, 2000, 0o000);
    set_owned_file("/perm-access-root", 2000, 2000, 0o000);

    // Effective DAC_OVERRIDE bypasses mode bits, but access(2)'s real-ID
    // override clears effective capabilities for a non-root real UID.
    set_creds(access_credentials(
        1000,
        1000,
        1000,
        1000,
        &[DAC_OVERRIDE],
        &[],
    ));
    assert_eq!(
        access_path_mode_with_identity("/perm-access-dac", Mode::new(6), AccessIdentity::Effective),
        Ok(())
    );
    assert_eq!(
        access_path_mode_with_identity("/perm-access-dac", Mode::new(6), AccessIdentity::Real),
        Err(KernelError::PermissionDenied)
    );

    // A real UID of zero keeps root/DAC bypass even when effective IDs and
    // capabilities are unprivileged.
    set_creds(access_credentials(0, 1000, 1000, 1000, &[], &[]));
    assert_eq!(
        access_path_mode_with_identity("/perm-access-root", Mode::new(6), AccessIdentity::Real),
        Ok(())
    );
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-root",
            Mode::new(6),
            AccessIdentity::Effective
        ),
        Err(KernelError::PermissionDenied)
    );

    // SECBIT_NO_SETUID_FIXUP freezes the effective capability set.
    let mut frozen = access_credentials(1000, 1000, 1000, 1000, &[DAC_OVERRIDE], &[]);
    frozen
        .policy
        .insert(crate::process::PrivilegePolicy::FREEZE_ID_FIXUP);
    set_creds(frozen);
    assert_eq!(
        access_path_mode_with_identity("/perm-access-dac", Mode::new(6), AccessIdentity::Real),
        Ok(())
    );
    cleanup();
}

#[test]
fn setuid_simulation_uses_real_ids_unless_at_eaccess_is_set() {
    let _lock = TEST_LOCK.lock();
    setup();
    set_creds(Credentials::root());
    set_owned_file("/perm-access-setuid-own", 1000, 1000, 0o600);
    set_owned_file("/perm-access-setuid-other", 2000, 2000, 0o600);

    // Setuid-root image: real UID/GID stay 1000, effective/fs IDs are 0 and
    // the process carries root capabilities.
    let mut setuid_root = access_credentials(1000, 0, 1000, 0, &[], &[]);
    setuid_root.caps = CapabilitySets::root();
    set_creds(setuid_root);

    // access(2) without AT_EACCESS checks as the invoking real UID 1000.
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-setuid-own",
            Mode::new(4),
            AccessIdentity::Real
        ),
        Ok(())
    );
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-setuid-other",
            Mode::new(4),
            AccessIdentity::Real
        ),
        Err(KernelError::PermissionDenied)
    );

    // AT_EACCESS sees the effective root identity and can read the other file.
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-setuid-own",
            Mode::new(4),
            AccessIdentity::Effective
        ),
        Ok(())
    );
    assert_eq!(
        access_path_mode_with_identity(
            "/perm-access-setuid-other",
            Mode::new(4),
            AccessIdentity::Effective
        ),
        Ok(())
    );
    cleanup();
}
