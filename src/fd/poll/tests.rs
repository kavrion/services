//! Host tests for descriptor readiness.

use super::*;
use crate::fd::{PIPE_CAPACITY, fd_close, fd_close_all, fd_init, fd_open, fd_pipe, fd_write};
use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;

const SLOT: usize = 0;

fn setup() {
    crate::vfs::init().unwrap();
    fd_init(SLOT).unwrap();
}

fn cleanup() {
    fd_close_all(SLOT);
    fd_init(SLOT).unwrap();
}

#[test]
fn console_and_file_descriptors_are_ready_in_their_direction() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    assert_eq!(
        fd_poll(SLOT, 0, Readiness::READABLE | Readiness::WRITABLE),
        Readiness::NONE
    );
    assert_eq!(
        fd_poll(SLOT, 1, Readiness::READABLE | Readiness::WRITABLE),
        Readiness::WRITABLE
    );
    assert_eq!(fd_poll(SLOT, 2, Readiness::READABLE), Readiness::NONE);

    let file = fd_open(SLOT, "/hello.txt", OpenFlags::RDONLY, Mode::new(0o644)).unwrap();
    assert_eq!(
        fd_poll(SLOT, file, Readiness::READABLE | Readiness::WRITABLE),
        Readiness::READABLE | Readiness::WRITABLE
    );
    assert_eq!(
        fd_poll(SLOT, file, Readiness::WRITABLE),
        Readiness::WRITABLE
    );
    assert_eq!(fd_poll(SLOT, 63, Readiness::READABLE), Readiness::INVALID);
    assert_eq!(
        fd_poll(SLOT, u64::MAX, Readiness::READABLE),
        Readiness::INVALID
    );

    cleanup();
}

#[test]
fn devfs_console_file_poll_is_writable_but_waits_for_input() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    let fd = fd_open(SLOT, "/dev/console", OpenFlags::RDWR, Mode::new(0)).unwrap();
    assert_eq!(fd_poll(SLOT, fd, Readiness::READABLE), Readiness::NONE);
    assert_eq!(fd_poll(SLOT, fd, Readiness::WRITABLE), Readiness::WRITABLE);
    assert_eq!(
        fd_poll(SLOT, fd, Readiness::READABLE | Readiness::WRITABLE),
        Readiness::WRITABLE
    );

    cleanup();
}

#[test]
fn pipe_readiness_tracks_data_space_eof_and_broken_peers() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    setup();

    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    // Empty buffer with a live writer and free space with a live reader.
    assert_eq!(fd_poll(SLOT, read_fd, Readiness::READABLE), Readiness::NONE);
    assert_eq!(
        fd_poll(SLOT, write_fd, Readiness::WRITABLE),
        Readiness::WRITABLE
    );

    fd_write(SLOT, write_fd, b"abc").unwrap();
    assert_eq!(
        fd_poll(SLOT, read_fd, Readiness::READABLE),
        Readiness::READABLE
    );
    // A full buffer blocks writes; both peers still exist.
    let full = [0x5a; PIPE_CAPACITY - 3];
    fd_write(SLOT, write_fd, &full).unwrap();
    assert_eq!(
        fd_poll(SLOT, write_fd, Readiness::WRITABLE),
        Readiness::NONE
    );
    assert_eq!(
        fd_poll(SLOT, read_fd, Readiness::READABLE),
        Readiness::READABLE
    );

    // No readers: writes fail with EPIPE, reported as ERR|HUP.
    fd_close(SLOT, read_fd).unwrap();
    assert_eq!(
        fd_poll(SLOT, write_fd, Readiness::WRITABLE),
        Readiness::ERROR | Readiness::HANGUP
    );
    fd_close(SLOT, write_fd).unwrap();

    // No writers: an empty read side reports EOF and HUP.
    let (read_fd, write_fd) = fd_pipe(SLOT, false, false).unwrap();
    fd_close(SLOT, write_fd).unwrap();
    assert_eq!(fd_poll(SLOT, read_fd, Readiness::NONE), Readiness::HANGUP);
    assert_eq!(
        fd_poll(SLOT, read_fd, Readiness::READABLE),
        Readiness::READABLE | Readiness::HANGUP
    );
    fd_close(SLOT, read_fd).unwrap();

    cleanup();
}
