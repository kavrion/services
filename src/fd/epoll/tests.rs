//! Host tests for epoll control operations and readiness.

use super::*;
use crate::fd::{
    EpollOp, Interest, Readiness, fd_close, fd_close_all, fd_init, fd_lseek, fd_memfd_alloc,
    fd_open, fd_pipe, fd_read, fd_write,
};
use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::{Mode, seek};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_ctl_add_mod_del_and_errors() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    assert!(crate::fd::fd_get_cloexec(SLOT, epfd).unwrap());
    assert_eq!(
        fd_read(SLOT, epfd, &mut [0u8; 4]).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_write(SLOT, epfd, b"x").unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_lseek(SLOT, epfd, 0, seek::SET).unwrap_err(),
        KernelError::NotSeekable
    );
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();

    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, read_fd, Interest::READABLE, 0x11).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, read_fd, Interest::READABLE, 0).unwrap_err(),
        KernelError::AlreadyExists
    );
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Modify,
        read_fd,
        Interest::READABLE,
        0x22,
    )
    .unwrap();
    fd_epoll_ctl(SLOT, epfd, EpollOp::Delete, read_fd, Interest::NONE, 0).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Delete, read_fd, Interest::NONE, 0).unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Modify, read_fd, Interest::NONE, 0).unwrap_err(),
        KernelError::NotFound
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, 63, Interest::NONE, 0).unwrap_err(),
        KernelError::BadHandle
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, epfd, Interest::NONE, 0).unwrap_err(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        fd_epoll_ctl(SLOT, read_fd, EpollOp::Add, write_fd, Interest::NONE, 0).unwrap_err(),
        KernelError::InvalidArgument
    );

    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_ctl_rejects_regular_files_and_accepts_memfd() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let file = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, file, Interest::READABLE, 0).unwrap_err(),
        KernelError::NotPermitted
    );
    fd_close(SLOT, file).unwrap();

    // Anonymous memfd files are shmem-backed and support poll.
    let memfd = fd_memfd_alloc(SLOT, false, false).unwrap();
    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, memfd, Interest::READABLE, 1).unwrap();
    assert!(!epoll_collect(SLOT, &fd_epoll_state(SLOT, epfd).unwrap(), 8).is_empty());
    fd_close(SLOT, memfd).unwrap();
}

struct TestSpecialProvider;

impl crate::fd::SpecialPollProvider for TestSpecialProvider {
    fn handles(&self, path: &str) -> bool {
        path.ends_with("/test-mounts") || path.ends_with("/test-idle")
    }

    fn open_state(&self, _path: &str) -> u64 {
        crate::vfs::mount_generation()
    }

    fn readiness(
        &self,
        path: &str,
        request: Readiness,
        state: &mut u64,
        consume: bool,
    ) -> Readiness {
        if path.ends_with("/test-mounts") {
            let generation = crate::vfs::mount_generation();
            if *state != generation {
                if consume {
                    *state = generation;
                }
                if request.contains(Readiness::READABLE) {
                    return Readiness::READABLE;
                }
            }
            Readiness::NONE
        } else {
            Readiness::NONE
        }
    }
}

fn install_test_special_provider() {
    crate::fd::set_special_poll_provider(alloc::sync::Arc::new(TestSpecialProvider));
}

#[test]
fn epoll_ctl_accepts_provider_special_path_without_spurious_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    crate::fd::clear_special_poll_provider();
    let fixture = crate::vfs::open(
        "/test-idle",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o644),
    )
    .unwrap();
    crate::vfs::close(fixture).unwrap();
    install_test_special_provider();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let idle = fd_open(SLOT, "/test-idle", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, idle, Interest::PRIORITY, 0x73).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_close(SLOT, idle).unwrap();
    fd_close(SLOT, epfd).unwrap();
    crate::fd::clear_special_poll_provider();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_et_reports_one_edge_until_readiness_cycles() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        read_fd,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0xee,
    )
    .unwrap();

    // Not ready yet: the first write produces exactly one edge.
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"a").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 8),
        [(Readiness::READABLE, 0xee)]
    );
    // Still readable with no new activity: no duplicate report.
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // New data arriving while the pipe is still readable is a fresh
    // wakeup and reports again, as edge-triggered epoll does.
    fd_write(SLOT, write_fd, b"b").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 8),
        [(Readiness::READABLE, 0xee)]
    );
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // Draining to empty re-arms the interest; new data reports again.
    let mut bytes = [0u8; 2];
    assert_eq!(fd_read(SLOT, read_fd, &mut bytes).unwrap(), 2);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"c").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 8),
        [(Readiness::READABLE, 0xee)]
    );

    // Re-arming through modify forgets the previous edge; the
    // descriptor is still readable so it is reported once more.
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Modify,
        read_fd,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0xef,
    )
    .unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 8),
        [(Readiness::READABLE, 0xef)]
    );
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_collect_reports_pipe_readiness_and_data() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, read_fd, Interest::READABLE, 0xabc).unwrap();

    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"x").unwrap();
    let ready = epoll_collect(SLOT, &state, 8);
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].0, Readiness::READABLE);
    assert_eq!(ready[0].1, 0xabc);

    // Closing the watched descriptor removes the stale interest.
    fd_close(SLOT, read_fd).unwrap();
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    assert_eq!(state.len(), 0);

    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn provider_special_path_epoll_reports_one_edge_per_generation_change() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    crate::fd::clear_special_poll_provider();
    let fixture = crate::vfs::open(
        "/test-mounts",
        OpenFlags::CREAT | OpenFlags::WRONLY,
        Mode::new(0o444),
    )
    .unwrap();
    crate::vfs::close(fixture).unwrap();
    install_test_special_provider();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let special = fd_open(SLOT, "/test-mounts", OpenFlags::RDONLY, Mode::new(0o444)).unwrap();
    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, special, Interest::READABLE, 0x42).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    // Opening the file snapshots the current generation: no initial edge.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    crate::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x42)]
    );
    // Edge-triggered: the same generation is not reported twice.
    assert!(epoll_collect(SLOT, &state, 4).is_empty());

    crate::vfs::umount("/tmp").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x42)]
    );

    // Other regular files remain rejected with EPERM.
    let hello = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_epoll_ctl(SLOT, epfd, EpollOp::Add, hello, Interest::READABLE, 0).unwrap_err(),
        KernelError::NotPermitted
    );
    fd_close(SLOT, hello).unwrap();
    fd_close(SLOT, special).unwrap();
    fd_close(SLOT, epfd).unwrap();
    crate::fd::clear_special_poll_provider();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_et_ignores_unrelated_descriptor_activity() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let (read_a, write_a) = fd_pipe(SLOT, false, false).unwrap();
    let (read_b, write_b) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        read_a,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0xa,
    )
    .unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        read_b,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0xb,
    )
    .unwrap();

    fd_write(SLOT, write_a, b"one").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(Readiness::READABLE, 0xa)]);
    // Activity on B must not re-arm the still-ready A.
    fd_write(SLOT, write_b, b"two").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(Readiness::READABLE, 0xb)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // A partial read on A leaves it ready with fewer bytes: that is not
    // new data and must not produce an edge on its own.
    let mut byte = [0u8; 1];
    assert_eq!(fd_read(SLOT, read_a, &mut byte).unwrap(), 1);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    // New bytes arriving while A stays readable do form a new edge.
    fd_write(SLOT, write_a, b"more").unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(Readiness::READABLE, 0xa)]);

    fd_close(SLOT, read_a).unwrap();
    fd_close(SLOT, write_a).unwrap();
    fd_close(SLOT, read_b).unwrap();
    fd_close(SLOT, write_b).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_oneshot_disarms_until_mod() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        read_fd,
        Interest::READABLE | Interest::ONESHOT,
        0x55,
    )
    .unwrap();

    assert!(epoll_collect(SLOT, &state, 8).is_empty());
    fd_write(SLOT, write_fd, b"x").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 8),
        [(Readiness::READABLE, 0x55)]
    );
    // Still readable, but disarmed after the one-shot delivery.
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // A readiness cycle does not rearm a one-shot registration.
    let mut byte = [0u8; 1];
    assert_eq!(fd_read(SLOT, read_fd, &mut byte).unwrap(), 1);
    fd_write(SLOT, write_fd, b"y").unwrap();
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    // MOD rearms it and reports the current readiness once.
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Modify,
        read_fd,
        Interest::READABLE | Interest::ONESHOT,
        0x66,
    )
    .unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 8),
        [(Readiness::READABLE, 0x66)]
    );
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_eventfd_counter_edges_are_per_registration() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, true).unwrap();
    let first = crate::fd::fd_eventfd(SLOT, 0, crate::fd::EventfdFlags::NONE).unwrap();
    let second = crate::fd::fd_eventfd(SLOT, 0, crate::fd::EventfdFlags::NONE).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        first,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0x1,
    )
    .unwrap();
    fd_epoll_ctl(
        SLOT,
        epfd,
        EpollOp::Add,
        second,
        Interest::READABLE | Interest::EDGE_TRIGGERED,
        0x2,
    )
    .unwrap();
    let one = 1u64.to_le_bytes();
    fd_write(SLOT, first, &one).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(Readiness::READABLE, 0x1)]);
    let two = 2u64.to_le_bytes();
    fd_write(SLOT, second, &two).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(Readiness::READABLE, 0x2)]);
    // More counter data on the first eventfd is a fresh edge.
    fd_write(SLOT, first, &one).unwrap();
    assert_eq!(epoll_collect(SLOT, &state, 8), [(Readiness::READABLE, 0x1)]);
    assert!(epoll_collect(SLOT, &state, 8).is_empty());

    fd_close(SLOT, first).unwrap();
    fd_close(SLOT, second).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_drops_stale_interest_when_fd_number_is_reused() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let epfd = fd_epoll_create(SLOT, false).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, read_fd, Interest::READABLE, 0x11).unwrap();

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    let (new_read, new_write) = fd_pipe(SLOT, false, false).unwrap();
    assert_eq!(new_read, read_fd);
    // The closed descriptor's interest must not make ADD fail with EEXIST.
    fd_epoll_ctl(SLOT, epfd, EpollOp::Add, new_read, Interest::READABLE, 0x22).unwrap();
    let state = fd_epoll_state(SLOT, epfd).unwrap();
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_write(SLOT, new_write, b"x").unwrap();
    assert_eq!(
        epoll_collect(SLOT, &state, 4),
        [(Readiness::READABLE, 0x22)]
    );

    // A closed and reused descriptor is dropped during collection too.
    fd_close(SLOT, new_read).unwrap();
    fd_close(SLOT, new_write).unwrap();
    let (third_read, third_write) = fd_pipe(SLOT, false, false).unwrap();
    assert_eq!(third_read, new_read);
    assert!(epoll_collect(SLOT, &state, 4).is_empty());
    fd_close(SLOT, third_read).unwrap();
    fd_close(SLOT, third_write).unwrap();
    fd_close(SLOT, epfd).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn epoll_limit_is_configurable_and_validates_event_counts() {
    assert_eq!(DEFAULT_EPOLL_LIMIT, usize::MAX);
    assert_eq!(epoll_limit(), usize::MAX);
    assert_eq!(validate_epoll_count(usize::MAX), Ok(()));
    assert_eq!(validate_epoll_count(1024), Ok(()));
    assert_eq!(validate_epoll_count(1025), Ok(()));
    set_epoll_limit(4);
    assert_eq!(epoll_limit(), 4);
    assert_eq!(validate_epoll_count(4), Ok(()));
    assert_eq!(validate_epoll_count(5), Err(KernelError::InvalidArgument));
    set_epoll_limit(DEFAULT_EPOLL_LIMIT);
    assert_eq!(epoll_limit(), usize::MAX);
}
