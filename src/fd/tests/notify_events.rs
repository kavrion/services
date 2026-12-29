//! Host tests for inotify identity, event delivery, masks and cgroup hooks.

use crate::fd::notify_mask::{
    ATTRIB, CLOSE_WRITE, CREATE, DELETE, DELETE_SELF, EVENT_SET, EXCLUDE_UNLINK, IGNORED, IS_DIR,
    MERGE, MODIFY, MOVE_SELF, MOVED_FROM, MOVED_TO, NO_FOLLOW, ONE_SHOT, ONLY_DIR, OVERFLOW,
    UNMOUNT,
};
use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;

use crate::fd::{
    INOTIFY_QUEUE_CAPACITY, fd_close, fd_close_all, fd_close_cloexec, fd_dup, fd_init,
    fd_inotify_add_watch, fd_inotify_init, fd_inotify_object, fd_inotify_rm_watch, fd_open,
    fd_truncate, fd_write,
};

use super::inotify::{SLOT, cleanup, create_empty, drain, drain_slot, fresh_dir, setup};

#[test]
fn same_inode_reuses_watch_descriptor_across_paths_and_symlinks() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-ident");
    fresh_dir("/ino-ident-dir");
    fresh_dir("/ino-ident-dir/target");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    create_empty("/ino-ident/a");
    crate::vfs::link("/ino-ident/a", "/ino-ident/b").unwrap();
    crate::vfs::symlink("/ino-ident/a", "/ino-ident/link").unwrap();

    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-ident/a", EVENT_SET).unwrap();
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-ident/b", MERGE | CREATE).unwrap(),
        wd
    );
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-ident/link", MERGE | MODIFY).unwrap(),
        wd
    );
    let inotify = fd_inotify_object(SLOT, fd).unwrap();
    let mask = inotify.watch_mask(wd).unwrap();
    assert_ne!(mask & CREATE, 0);
    assert_ne!(mask & MODIFY, 0);

    // The no-follow flag watches the symlink inode itself, not the target inode.
    let link_wd = fd_inotify_add_watch(SLOT, fd, "/ino-ident/link", NO_FOLLOW | EVENT_SET).unwrap();
    assert_ne!(link_wd, wd);

    // A directory symlink follows to the same directory inode unless
    // The no-follow flag is set; the only-dir flag rejects the symlink itself.
    crate::vfs::symlink("/ino-ident-dir/target", "/ino-ident-dir/link").unwrap();
    let dir_wd = fd_inotify_add_watch(SLOT, fd, "/ino-ident-dir/link", EVENT_SET).unwrap();
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-ident-dir/target", MERGE | CREATE).unwrap(),
        dir_wd
    );
    assert_eq!(
        fd_inotify_add_watch(
            SLOT,
            fd,
            "/ino-ident-dir/link",
            NO_FOLLOW | ONLY_DIR | CREATE
        )
        .unwrap_err(),
        KernelError::NotADirectory
    );
    let symlink_wd =
        fd_inotify_add_watch(SLOT, fd, "/ino-ident-dir/link", NO_FOLLOW | CREATE).unwrap();
    assert_ne!(symlink_wd, dir_wd);

    // Renaming the watched inode keeps the same watch descriptor.
    crate::vfs::rename("/ino-ident/a", "/ino-ident/c").unwrap();
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-ident/c", MERGE | DELETE).unwrap(),
        wd
    );

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn close_write_fires_once_when_last_description_closes_and_truncate_modifies() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-close");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-close", EVENT_SET).unwrap();
    let file = crate::vfs::open(
        "/ino-close/f",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & CREATE != 0 && n.as_deref() == Some("f") })
    );

    assert_eq!(crate::vfs::write(file, b"hello").unwrap(), 5);
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & MODIFY != 0 && n.as_deref() == Some("f") })
    );

    fd_truncate(SLOT, file, 2).unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & MODIFY != 0 && n.as_deref() == Some("f") })
    );

    let dup = fd_dup(SLOT, file, 0).unwrap();
    fd_close(SLOT, dup).unwrap();
    assert!(drain(fd).is_empty());

    fd_close(SLOT, file).unwrap();
    let events = drain(fd);
    assert_eq!(
        events
            .iter()
            .filter(|(w, m, _, n)| {
                *w == wd && *m & CLOSE_WRITE != 0 && n.as_deref() == Some("f")
            })
            .count(),
        1
    );

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn bulk_close_paths_emit_close_write() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fd_init(1).unwrap();
    fresh_dir("/ino-bulk");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-bulk", EVENT_SET).unwrap();

    let file = fd_open(
        1,
        "/ino-bulk/a",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(fd_write(1, file, b"x").unwrap(), 1);
    let _ = drain_slot(SLOT, fd);
    fd_close_all(1);
    let events = drain_slot(SLOT, fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| *w == wd && *m & CLOSE_WRITE != 0 && n.as_deref() == Some("a"))
    );

    fd_init(1).unwrap();
    let file = fd_open(
        1,
        "/ino-bulk/b",
        OpenFlags::CREAT | OpenFlags::WRONLY | OpenFlags::CLOEXEC,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(fd_write(1, file, b"y").unwrap(), 1);
    let _ = drain_slot(SLOT, fd);
    fd_close_cloexec(1);
    let events = drain_slot(SLOT, fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| *w == wd && *m & CLOSE_WRITE != 0 && n.as_deref() == Some("b"))
    );

    fd_close_all(1);
    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn child_events_keep_inode_identity_after_directory_rename() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let _ = crate::vfs::rmdir("/ino-moved-new");
    fresh_dir("/ino-moved-dir");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-moved-dir", EVENT_SET).unwrap();

    crate::vfs::mkdir("/ino-moved-dir/sub", Mode::new(0o755)).unwrap();
    let events = drain(fd);
    assert!(events.iter().any(|(w, m, _, n)| {
        *w == wd && *m & CREATE != 0 && *m & IS_DIR != 0 && n.as_deref() == Some("sub")
    }));

    crate::vfs::rename("/ino-moved-dir", "/ino-moved-new").unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & MOVE_SELF != 0 && n.is_none() })
    );

    create_empty("/ino-moved-new/x");
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & CREATE != 0 && n.as_deref() == Some("x") })
    );

    crate::vfs::unlink("/ino-moved-new/x").unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & DELETE != 0 && n.as_deref() == Some("x") })
    );

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn directory_child_events_carry_isdir_and_move_cookie() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-child-dir");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-child-dir", EVENT_SET).unwrap();

    crate::vfs::mkdir("/ino-child-dir/sub", Mode::new(0o755)).unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, wd);
    assert_eq!(events[0].1, CREATE | IS_DIR);
    assert_eq!(events[0].3.as_deref(), Some("sub"));

    crate::vfs::rename("/ino-child-dir/sub", "/ino-child-dir/sub2").unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, wd);
    assert_eq!(events[0].1, MOVED_FROM | IS_DIR);
    assert_eq!(events[0].3.as_deref(), Some("sub"));
    assert_eq!(events[1].0, wd);
    assert_eq!(events[1].1, MOVED_TO | IS_DIR);
    assert_eq!(events[1].3.as_deref(), Some("sub2"));
    assert_eq!(events[0].2, events[1].2);
    assert_ne!(events[0].2, 0);

    crate::vfs::rmdir("/ino-child-dir/sub2").unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, DELETE | IS_DIR);
    assert_eq!(events[0].3.as_deref(), Some("sub2"));

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn delete_self_move_self_and_ignored_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-self");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    create_empty("/ino-self/a");
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-self/a", EVENT_SET).unwrap();
    crate::vfs::unlink("/ino-self/a").unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, wd);
    assert_eq!(events[0].1 & DELETE_SELF, DELETE_SELF);
    assert_eq!(events[0].3, None);
    assert_eq!(events[1].0, wd);
    assert_eq!(events[1].1, IGNORED);
    assert_eq!(
        fd_inotify_rm_watch(SLOT, fd, wd).unwrap_err(),
        KernelError::InvalidArgument
    );

    create_empty("/ino-self/b");
    let moved_wd = fd_inotify_add_watch(SLOT, fd, "/ino-self/b", EVENT_SET).unwrap();
    crate::vfs::rename("/ino-self/b", "/ino-self/c").unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == moved_wd && *m & MOVE_SELF != 0 && n.is_none() })
    );
    // The watch survives a rename and still follows the inode.
    let file = crate::vfs::open("/ino-self/c", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    crate::vfs::write(file, b"z").unwrap();
    crate::vfs::close(file).unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| *w == moved_wd && *m & MODIFY != 0 && n.is_none())
    );
    assert!(fd_inotify_object(SLOT, fd).is_some());

    crate::vfs::mkdir("/ino-self/dir", Mode::new(0o755)).unwrap();
    let dir_wd = fd_inotify_add_watch(SLOT, fd, "/ino-self/dir", EVENT_SET).unwrap();
    crate::vfs::rmdir("/ino-self/dir").unwrap();
    let events = drain(fd);
    assert!(events.iter().any(|(w, m, _, n)| {
        *w == dir_wd && *m & DELETE_SELF != 0 && *m & IS_DIR != 0 && n.is_none()
    }));
    assert!(
        events
            .iter()
            .any(|(w, m, _, _)| { *w == dir_wd && *m == IGNORED })
    );

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn non_directory_watch_ignores_child_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-nondir");

    create_empty("/ino-nondir/a");
    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let _wd = fd_inotify_add_watch(SLOT, fd, "/ino-nondir/a", EVENT_SET).unwrap();

    create_empty("/ino-nondir/b");
    crate::vfs::chmod("/ino-nondir/b", Mode::new(0o600)).unwrap();
    crate::vfs::rename("/ino-nondir/b", "/ino-nondir/c").unwrap();
    crate::vfs::unlink("/ino-nondir/c").unwrap();
    crate::vfs::mkdir("/ino-nondir/sub", Mode::new(0o755)).unwrap();
    crate::vfs::rmdir("/ino-nondir/sub").unwrap();

    assert!(drain(fd).is_empty());
    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn queue_overflow_queues_single_marker_and_clears_after_drain() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-overflow");
    create_empty("/ino-overflow/f");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-overflow/f", EVENT_SET).unwrap();
    for step in 0..(INOTIFY_QUEUE_CAPACITY + 8) {
        let mode = if step % 2 == 0 { 0o600 } else { 0o644 };
        crate::vfs::chmod("/ino-overflow/f", Mode::new(mode)).unwrap();
    }
    let events = drain(fd);
    assert_eq!(events.len(), INOTIFY_QUEUE_CAPACITY);
    let overflow: Vec<_> = events
        .iter()
        .filter(|(w, m, _, _)| *w == -1 && *m & OVERFLOW != 0)
        .collect();
    assert_eq!(overflow.len(), 1);
    assert_eq!(overflow[0].1, OVERFLOW);
    assert_eq!(
        events
            .iter()
            .filter(|(w, m, _, _)| *w == wd && *m == ATTRIB)
            .count(),
        INOTIFY_QUEUE_CAPACITY - 1
    );

    // The marker clears once the queue is fully drained.
    crate::vfs::chmod("/ino-overflow/f", Mode::new(0o640)).unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, wd);
    assert_eq!(events[0].1, ATTRIB);

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn mask_replacement_filters_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-mask");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-mask", CREATE).unwrap();
    create_empty("/ino-mask/a");
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, CREATE);
    assert_eq!(events[0].3.as_deref(), Some("a"));

    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-mask", DELETE).unwrap(),
        wd
    );
    create_empty("/ino-mask/b");
    assert!(drain(fd).is_empty());
    crate::vfs::unlink("/ino-mask/b").unwrap();
    let events = drain(fd);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, DELETE);
    assert_eq!(events[0].3.as_deref(), Some("b"));

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn oneshot_removes_watch_after_first_event() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-oneshot");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-oneshot", ONE_SHOT | CREATE).unwrap();
    create_empty("/ino-oneshot/a");
    let events = drain(fd);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, wd);
    assert_eq!(events[0].1, CREATE);
    assert_eq!(events[0].3.as_deref(), Some("a"));
    assert_eq!(events[1].0, wd);
    assert_eq!(events[1].1, IGNORED);

    create_empty("/ino-oneshot/b");
    assert!(drain(fd).is_empty());
    assert_eq!(
        fd_inotify_rm_watch(SLOT, fd, wd).unwrap_err(),
        KernelError::InvalidArgument
    );
    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn excl_unlink_suppresses_events_for_unlinked_children() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-excl");
    create_empty("/ino-excl/f");

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(
        SLOT,
        fd,
        "/ino-excl",
        MODIFY | CLOSE_WRITE | DELETE | EXCLUDE_UNLINK,
    )
    .unwrap();
    let file = crate::vfs::open("/ino-excl/f", OpenFlags::WRONLY, Mode::new(0)).unwrap();
    assert_eq!(crate::vfs::write(file, b"x").unwrap(), 1);
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & MODIFY != 0 && n.as_deref() == Some("f") })
    );
    crate::vfs::unlink("/ino-excl/f").unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & DELETE != 0 && n.as_deref() == Some("f") })
    );
    assert_eq!(crate::vfs::write(file, b"y").unwrap(), 1);
    crate::vfs::close(file).unwrap();
    assert!(drain(fd).is_empty());

    // Updating the same watch without exclude-unlink reports events for an
    // unlinked but still-open file with its old name.
    assert_eq!(
        fd_inotify_add_watch(SLOT, fd, "/ino-excl", MODIFY | CLOSE_WRITE | DELETE).unwrap(),
        wd
    );
    let file = crate::vfs::open(
        "/ino-excl/g",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    crate::vfs::unlink("/ino-excl/g").unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & DELETE != 0 && n.as_deref() == Some("g") })
    );
    assert_eq!(crate::vfs::write(file, b"z").unwrap(), 1);
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & MODIFY != 0 && n.as_deref() == Some("g") })
    );
    crate::vfs::close(file).unwrap();
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & CLOSE_WRITE != 0 && n.as_deref() == Some("g") })
    );

    fd_close(SLOT, fd).unwrap();
    cleanup();
}

#[test]
fn unmount_queues_unmount_and_ignored() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    fresh_dir("/ino-unmount");
    crate::vfs::mount("/ino-unmount", "tmpfs", "tmpfs", 0).unwrap();
    create_empty("/ino-unmount/a");

    let (_, watches_before) = crate::fd::inotify::live_counts();
    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-unmount/a", EVENT_SET).unwrap();
    assert_eq!(crate::fd::inotify::live_counts().1, watches_before + 1);
    crate::vfs::umount("/ino-unmount").unwrap();
    assert_eq!(crate::fd::inotify::live_counts().1, watches_before);
    let events = drain(fd);
    assert!(
        events
            .iter()
            .any(|(w, m, _, n)| { *w == wd && *m & UNMOUNT != 0 && n.is_none() })
    );
    assert!(
        events
            .iter()
            .any(|(w, m, _, _)| { *w == wd && *m == IGNORED })
    );
    assert_eq!(
        fd_inotify_rm_watch(SLOT, fd, wd).unwrap_err(),
        KernelError::InvalidArgument
    );
    fd_close(SLOT, fd).unwrap();
    let _ = crate::vfs::rmdir("/ino-unmount");
    cleanup();
}

#[test]
fn cgroup_events_modify_is_synthesized_and_rmdir_removes_watch() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let _ = crate::vfs::umount("/ino-cgroup");
    fresh_dir("/ino-cgroup");
    crate::vfs::mount("/ino-cgroup", "cgroup2", "cgroup2", 0).unwrap();
    crate::vfs::mkdir("/ino-cgroup/sub", Mode::new(0o755)).unwrap();

    let fd = fd_inotify_init(SLOT, true, false).unwrap();
    let wd = fd_inotify_add_watch(SLOT, fd, "/ino-cgroup/sub/cgroup.events", MODIFY).unwrap();
    let freeze = crate::vfs::open(
        "/ino-cgroup/sub/cgroup.freeze",
        OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    assert_eq!(crate::vfs::write(freeze, b"1").unwrap(), 1);
    crate::vfs::close(freeze).unwrap();
    let events = drain(fd);
    assert!(events.iter().any(|(event_wd, mask, _, name)| {
        *event_wd == wd && *mask & MODIFY != 0 && name.is_none()
    }));

    let dir_wd = fd_inotify_add_watch(SLOT, fd, "/ino-cgroup/sub", EVENT_SET).unwrap();
    crate::vfs::rmdir("/ino-cgroup/sub").unwrap();
    let events = drain(fd);
    assert!(events.iter().any(|(event_wd, mask, _, name)| {
        *event_wd == dir_wd && *mask & DELETE_SELF != 0 && *mask & IS_DIR != 0 && name.is_none()
    }));
    assert!(
        events
            .iter()
            .any(|(event_wd, mask, _, _)| { *event_wd == dir_wd && *mask == IGNORED })
    );

    fd_close(SLOT, fd).unwrap();
    crate::vfs::umount("/ino-cgroup").unwrap();
    let _ = crate::vfs::rmdir("/ino-cgroup");
    cleanup();
}
