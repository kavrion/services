use super::*;
use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;

static CMDLINE_TEST_LOCK: SpinLock<()> = SpinLock::new(());

#[test]
fn boot_cmdline_is_stored_and_bounded() {
    let _guard = CMDLINE_TEST_LOCK.lock();
    let previous = boot_cmdline();
    set_boot_cmdline(b"root=/dev/vda1 rw init=/sbin/init");
    assert_eq!(boot_cmdline(), b"root=/dev/vda1 rw init=/sbin/init");

    let long = [b'x'; BOOT_CMDLINE_MAX + 16];
    set_boot_cmdline(&long);
    assert_eq!(boot_cmdline().len(), BOOT_CMDLINE_MAX);
    set_boot_cmdline(&previous);
}

#[test]
fn cmdline_is_nul_separated_and_bounded() {
    let argv = [
        String::from("bash"),
        String::from("-c"),
        String::from("true"),
    ];
    let mut buffer = [0u8; 32];
    let len = encode_cmdline(&argv, &mut buffer);
    assert_eq!(&buffer[..len], b"bash\0-c\0true\0");

    let long = [String::from("x"), String::from("y")];
    let mut small = [0u8; 4];
    let len = encode_cmdline(&long, &mut small);
    assert_eq!(&small[..len], b"x\0y\0");
}

#[test]
fn cgroup_path_tracks_updates_parents_and_clears() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 4242, TaskState::Running);
    crate::process::test_support::install_child(1, 4243, 4242, TaskState::Runnable);
    clear_process_cgroups();
    set_process_cgroup(4242, "/user.slice/session-c1.scope");
    assert_eq!(process_cgroup_path(4242), "/user.slice/session-c1.scope");
    // A child inherits its parent's group when it has no explicit entry.
    assert_eq!(process_cgroup_path(4243), "/user.slice/session-c1.scope");
    set_process_cgroup(4242, "system.slice");
    assert_eq!(process_cgroup_path(4242), "/system.slice");
    assert_eq!(process_cgroup_path(9999), "/");
    clear_process_cgroups();
    assert_eq!(process_cgroup_path(4242), "/");
    crate::process::test_support::clear();
}

#[test]
fn inherit_command_copies_parent_command_to_child() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 8000, TaskState::Running);
    crate::process::test_support::install_child(1, 8001, 8000, TaskState::Runnable);
    let argv = [String::from("/bin/parent"), String::from("--flag")];
    let mut bytes = [0u8; CMDLINE_MAX];
    let len = encode_cmdline(&argv, &mut bytes);
    update_command(8000, Some(&bytes[..len]), Some(b"/usr/bin/parent"));
    assert!(process_command(8001).is_none());

    inherit_command(8000, 8001);
    let child = process_command(8001).expect("child command");
    assert_eq!(child.argv, b"/bin/parent\0--flag\0");
    assert_eq!(child.exe, b"/usr/bin/parent");

    let parent = process_command(8000).expect("parent command");
    assert_eq!(parent.argv, b"/bin/parent\0--flag\0");
    assert_eq!(parent.exe, b"/usr/bin/parent");
    crate::process::test_support::clear();
}

#[test]
fn update_command_prunes_dead_pids_before_assigning() {
    let _table = crate::process::test_support::TABLE_TEST_LOCK.lock();
    crate::process::test_support::clear();
    crate::process::test_support::install(0, 8100, TaskState::Running);
    crate::process::test_support::install(1, 8101, TaskState::Running);
    update_command(8100, Some(b"live\0"), Some(b"/bin/live"));
    update_command(8101, Some(b"dead\0"), Some(b"/bin/dead"));
    assert!(process_command(8101).is_some());

    crate::process::test_support::clear();
    crate::process::test_support::install(0, 8100, TaskState::Running);
    update_command(8100, Some(b"live\0"), None);
    assert!(process_command(8101).is_none());
    let live = process_command(8100).expect("live command");
    assert_eq!(live.exe, b"/bin/live");
    assert_eq!(live.argv, b"live\0");
    crate::process::test_support::clear();
}
