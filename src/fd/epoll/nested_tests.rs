//! Host tests for polling epoll descriptors and nested epoll instances.

use super::*;
use crate::fd::{
    EpollOp, Interest, Readiness, fd_close, fd_close_all, fd_init, fd_pipe, fd_read, fd_write,
};

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

#[test]
fn nested_epoll_and_poll_on_epoll_fd_report_ready_events() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    let inner = fd_epoll_create(SLOT, true).unwrap();
    let outer = fd_epoll_create(SLOT, true).unwrap();
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    let inner_state = fd_epoll_state(SLOT, inner).unwrap();
    let outer_state = fd_epoll_state(SLOT, outer).unwrap();
    fd_epoll_ctl(SLOT, inner, EpollOp::Add, read_fd, Interest::READABLE, 0x11).unwrap();
    fd_epoll_ctl(SLOT, outer, EpollOp::Add, inner, Interest::READABLE, 0x22).unwrap();

    assert_eq!(
        crate::fd::fd_poll(SLOT, inner, Readiness::READABLE),
        Readiness::NONE
    );
    assert!(epoll_collect(SLOT, &outer_state, 8).is_empty());

    fd_write(SLOT, write_fd, b"x").unwrap();
    assert_eq!(
        crate::fd::fd_poll(SLOT, inner, Readiness::READABLE),
        Readiness::READABLE
    );
    assert_eq!(
        epoll_collect(SLOT, &outer_state, 8),
        [(Readiness::READABLE, 0x22)]
    );
    assert_eq!(
        epoll_collect(SLOT, &inner_state, 8),
        [(Readiness::READABLE, 0x11)]
    );

    let mut byte = [0u8; 1];
    assert_eq!(fd_read(SLOT, read_fd, &mut byte).unwrap(), 1);
    assert_eq!(
        crate::fd::fd_poll(SLOT, inner, Readiness::READABLE),
        Readiness::NONE
    );
    assert!(epoll_collect(SLOT, &outer_state, 8).is_empty());

    fd_close(SLOT, read_fd).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    fd_close(SLOT, inner).unwrap();
    fd_close(SLOT, outer).unwrap();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

struct NestedSpecialProvider;

impl crate::fd::SpecialPollProvider for NestedSpecialProvider {
    fn handles(&self, path: &str) -> bool {
        path.ends_with("/test-mounts")
    }

    fn open_state(&self, _path: &str) -> u64 {
        crate::vfs::mount_generation()
    }

    fn readiness(
        &self,
        _path: &str,
        request: Readiness,
        state: &mut u64,
        consume: bool,
    ) -> Readiness {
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
    }
}

#[test]
fn polling_nested_epoll_does_not_consume_special_provider_edge() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();
    crate::fd::clear_special_poll_provider();
    let fixture = crate::vfs::open(
        "/test-mounts",
        kavrion_abi::flags::OpenFlags::CREAT | kavrion_abi::flags::OpenFlags::WRONLY,
        kavrion_abi::types::Mode::new(0o444),
    )
    .unwrap();
    crate::vfs::close(fixture).unwrap();
    crate::fd::set_special_poll_provider(alloc::sync::Arc::new(NestedSpecialProvider));
    let inner = fd_epoll_create(SLOT, true).unwrap();
    let outer = fd_epoll_create(SLOT, true).unwrap();
    let special = crate::fd::fd_open(
        SLOT,
        "/test-mounts",
        kavrion_abi::flags::OpenFlags::RDONLY,
        kavrion_abi::types::Mode::new(0o444),
    )
    .unwrap();
    let inner_state = fd_epoll_state(SLOT, inner).unwrap();
    let outer_state = fd_epoll_state(SLOT, outer).unwrap();
    fd_epoll_ctl(SLOT, inner, EpollOp::Add, special, Interest::READABLE, 0x42).unwrap();
    fd_epoll_ctl(SLOT, outer, EpollOp::Add, inner, Interest::READABLE, 0x24).unwrap();
    assert_eq!(
        crate::fd::fd_poll(SLOT, inner, Readiness::READABLE),
        Readiness::NONE
    );

    crate::vfs::mount("/tmp", "tmpfs", "tmpfs", 0).unwrap();
    // Peeking the outer epoll must not consume the inner special edge.
    assert_eq!(
        crate::fd::fd_poll(SLOT, outer, Readiness::READABLE),
        Readiness::READABLE
    );
    assert_eq!(
        epoll_collect(SLOT, &outer_state, 8),
        [(Readiness::READABLE, 0x24)]
    );
    assert_eq!(
        epoll_collect(SLOT, &inner_state, 8),
        [(Readiness::READABLE, 0x42)]
    );
    assert_eq!(
        crate::fd::fd_poll(SLOT, outer, Readiness::READABLE),
        Readiness::NONE
    );

    fd_close(SLOT, special).unwrap();
    fd_close(SLOT, inner).unwrap();
    fd_close(SLOT, outer).unwrap();
    crate::vfs::umount("/tmp").unwrap();
    crate::fd::clear_special_poll_provider();
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}
