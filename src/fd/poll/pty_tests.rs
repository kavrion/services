//! Host tests for PTY descriptor readiness.

use alloc::sync::Arc;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_fs::vfs::S_IFCHR;

use crate::console::{DEFAULT_WINDOW_SIZE, WindowSize};
use crate::fd::{Readiness, fd_close, fd_close_all, fd_dup, fd_init};
use crate::pty::{
    DevPathPolicy, PTY_CAPACITY, PtyEnd, PtyPair, PtyPath, PtySide, classify_path,
    clear_dev_path_policy, open_master, open_slave, reset_for_test, set_dev_path_policy,
};
use crate::vfs::TEST_LOCK;

const TEST_DEV_PATH_POLICY: DevPathPolicy = DevPathPolicy {
    pty_masters: &["/dev/ptmx", "/dev/pts/ptmx"],
    pty_slaves: Some("/dev/pts/"),
    controlling_tty: Some("/dev/tty"),
    stdio_aliases: &[("/dev/stdin", 0), ("/dev/stdout", 1), ("/dev/stderr", 2)],
    fd_alias_prefix: Some("/dev/fd/"),
    extra_fd_alias: None,
};

fn pair() -> Arc<PtyPair> {
    Arc::new(PtyPair::new(0))
}

fn endpoints(pair: &Arc<PtyPair>) -> (PtyEnd, PtyEnd) {
    (
        PtyEnd::master(Arc::clone(pair), OpenFlags::RDWR),
        PtyEnd::slave(Arc::clone(pair), OpenFlags::RDWR),
    )
}

fn raw_mode(pair: &PtyPair) {
    let mut config = pair.config();
    config.local.canonical = false;
    config.local.echo = false;
    config.local.signals = false;
    pair.set_config(config);
}

#[test]
fn classify_ptmx_and_pts_numbers() {
    let _guard = TEST_LOCK.lock();
    clear_dev_path_policy();
    assert_eq!(classify_path("/dev/ptmx"), None);
    assert_eq!(classify_path("/dev/pts/0"), None);
    set_dev_path_policy(TEST_DEV_PATH_POLICY);
    assert_eq!(classify_path("/dev/ptmx"), Some(PtyPath::Master));
    assert_eq!(classify_path("/dev/pts/ptmx"), Some(PtyPath::Master));
    assert_eq!(classify_path("/dev/pts/0"), Some(PtyPath::Slave(0)));
    assert_eq!(classify_path("/dev/pts/12"), Some(PtyPath::Slave(12)));
    assert_eq!(classify_path("/dev/pts/"), None);
    assert_eq!(classify_path("/dev/pts"), None);
    assert_eq!(classify_path("/dev/pts/x"), None);
    assert_eq!(classify_path("/dev/pts/1/2"), None);
    assert_eq!(classify_path("/dev/ptmx/1"), None);
    assert_eq!(classify_path("dev/ptmx"), None);
    assert_eq!(classify_path("/dev/pts/99999999999"), None);
    clear_dev_path_policy();
}

#[test]
fn dev_path_policy_configures_fd_aliases_and_default_is_empty() {
    let _guard = TEST_LOCK.lock();
    clear_dev_path_policy();
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/stdin", 7), None);
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/fd/3", 7), None);
    set_dev_path_policy(TEST_DEV_PATH_POLICY);
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/stdin", 7), Some(0));
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/stdout", 7), Some(1));
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/stderr", 7), Some(2));
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/fd/3", 7), Some(3));
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/fd/x", 7), None);
    assert_eq!(crate::fd::parse_proc_fd_path("/dev/fd/", 7), None);
    clear_dev_path_policy();
}

#[test]
fn canonical_mode_echoes_and_buffers_lines() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    let (master, slave) = endpoints(&pair);

    assert_eq!(master.write(b"hi\n").unwrap(), 3);
    let mut echoed = [0u8; 8];
    assert_eq!(master.read(&mut echoed).unwrap(), 4);
    assert_eq!(&echoed[..4], b"hi\r\n");

    let mut line = [0u8; 8];
    assert_eq!(slave.read(&mut line).unwrap(), 3);
    assert_eq!(&line[..3], b"hi\n");
}

#[test]
fn canonical_edit_ctrl_d_and_erase() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    let (master, slave) = endpoints(&pair);

    assert_eq!(master.write(b"ab\x7fc\n").unwrap(), 5);
    let mut line = [0u8; 8];
    assert_eq!(slave.read(&mut line).unwrap(), 3);
    assert_eq!(&line[..3], b"ac\n");

    assert_eq!(master.write(b"ab\x04").unwrap(), 3);
    assert_eq!(slave.read(&mut line).unwrap(), 2);
    assert_eq!(&line[..2], b"ab");
    assert_eq!(slave.read(&mut line).unwrap_err(), KernelError::WouldBlock);

    assert_eq!(master.write(b"\x04").unwrap(), 1);
    assert_eq!(slave.read(&mut line).unwrap(), 0);
    assert_eq!(master.write(b"x\n").unwrap(), 2);
    assert_eq!(slave.read(&mut line).unwrap(), 2);
}

#[test]
fn non_canonical_delivers_immediately() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    raw_mode(&pair);
    let (master, slave) = endpoints(&pair);

    assert_eq!(master.write(b"abc").unwrap(), 3);
    let mut input = [0u8; 8];
    assert_eq!(slave.read(&mut input).unwrap(), 3);
    assert_eq!(&input[..3], b"abc");
}

#[test]
fn isig_queues_signals_and_consumes_bytes() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    pair.set_pgrp(7);
    let (master, slave) = endpoints(&pair);

    assert_eq!(master.write(&[0x03]).unwrap(), 1);
    assert_eq!(pair.last_signal(), Some(crate::signals::INTERRUPT));
    assert_eq!(pair.last_signal_pgrp(), 7);
    assert_eq!(
        slave.read(&mut [0u8; 1]).unwrap_err(),
        KernelError::WouldBlock
    );

    assert_eq!(master.write(&[0x1c]).unwrap(), 1);
    assert_eq!(pair.last_signal(), Some(crate::signals::QUIT));

    raw_mode(&pair);
    assert_eq!(master.write(&[0x03]).unwrap(), 1);
    let mut raw = [0u8; 1];
    assert_eq!(slave.read(&mut raw).unwrap(), 1);
    assert_eq!(raw[0], 0x03);
}

#[test]
fn queues_are_bounded_and_drain() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    raw_mode(&pair);
    let (master, slave) = endpoints(&pair);
    let block = [0x5au8; PTY_CAPACITY];

    assert_eq!(master.write(&block).unwrap(), PTY_CAPACITY);
    assert_eq!(master.write(b"x").unwrap_err(), KernelError::WouldBlock);
    let mut drain = [0u8; PTY_CAPACITY];
    assert_eq!(slave.read(&mut drain).unwrap(), PTY_CAPACITY);
    assert_eq!(master.write(b"x").unwrap(), 1);

    assert_eq!(slave.write(&block).unwrap(), PTY_CAPACITY);
    assert_eq!(slave.write(b"x").unwrap_err(), KernelError::WouldBlock);
    assert_eq!(master.read(&mut drain).unwrap(), PTY_CAPACITY);
    assert_eq!(slave.write(b"x").unwrap(), 1);
}

#[test]
fn closing_ends_reports_eof_and_eio() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    let (master, slave) = endpoints(&pair);
    drop(slave);

    assert_eq!(master.write(b"x").unwrap_err(), KernelError::Io);
    assert_eq!(master.read(&mut [0u8; 1]).unwrap(), 0);
    assert!(master.ready().hangup && master.ready().error);

    let other = Arc::new(PtyPair::new(0));
    let (master, slave) = endpoints(&other);
    drop(master);
    assert_eq!(slave.write(b"x").unwrap_err(), KernelError::Io);
    assert_eq!(slave.read(&mut [0u8; 1]).unwrap_err(), KernelError::Io);
    assert!(slave.ready().hangup && slave.ready().error);
}

#[test]
fn poll_readiness_tracks_queues() {
    let _guard = TEST_LOCK.lock();
    let pair = pair();
    raw_mode(&pair);
    let (master, slave) = endpoints(&pair);

    assert!(!slave.ready().readable);
    assert!(slave.ready().writable);
    assert!(!master.ready().readable);

    master.write(b"a").unwrap();
    assert!(slave.ready().readable);
    let mut byte = [0u8; 1];
    slave.read(&mut byte).unwrap();
    assert!(!slave.ready().readable);

    slave.write(b"b").unwrap();
    assert!(master.ready().readable);
    master.read(&mut byte).unwrap();
    assert!(!master.ready().readable);
}

#[test]
fn state_is_per_pair() {
    let _guard = TEST_LOCK.lock();
    let first = pair();
    let second = pair();
    let mut config = first.config();
    config.local.echo = false;
    first.set_config(config);
    assert!(!first.config().local.echo);
    assert!(second.config().local.echo);

    let window_size = WindowSize {
        rows: 50,
        cols: 132,
        width_pixels: 0,
        height_pixels: 0,
    };
    first.set_window_size(window_size);
    first.set_pgrp(9);
    first.set_controlling_terminal(9, 9);
    assert_eq!(first.window_size(), window_size);
    assert_eq!(second.window_size(), DEFAULT_WINDOW_SIZE);
    assert_eq!(first.pgrp(), 9);
    assert_eq!(first.sid(), 9);
    assert_eq!(second.pgrp(), 0);
}

#[test]
fn pair_numbers_are_reused_after_close() {
    let _guard = TEST_LOCK.lock();
    reset_for_test();

    let pair = open_master().unwrap();
    assert_eq!(pair.number(), 0);
    assert!(pair.locked());
    assert_eq!(open_slave(0).err(), Some(KernelError::PermissionDenied));
    assert_eq!(open_slave(1).err(), Some(KernelError::NotFound));
    pair.set_locked(false);
    let second = open_master().unwrap();
    assert_eq!(second.number(), 1);

    let (master, slave) = endpoints(&pair);
    drop(second);
    drop(slave);
    drop(master);
    assert_eq!(open_master().unwrap().number(), 0);
    reset_for_test();
}

#[test]
fn fd_layer_opens_intercepts_and_rejects() {
    let _guard = TEST_LOCK.lock();
    set_dev_path_policy(TEST_DEV_PATH_POLICY);
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    reset_for_test();

    let master = crate::fd::fd_open(
        0,
        "/dev/ptmx",
        OpenFlags::RDWR | OpenFlags::NONBLOCK,
        Mode::new(0),
    )
    .unwrap();
    let metadata = crate::fd::fd_stat(0, master).unwrap();
    assert_eq!(metadata.mode, S_IFCHR | 0o620);
    assert_eq!(metadata.ino, 1);
    assert_eq!(metadata.size, 0);
    assert_eq!(crate::fd::fd_is_tty(0, master), Some(true));
    assert_eq!(
        crate::fd::fd_status_flags(0, master).unwrap(),
        OpenFlags::RDWR.bits() | OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(
        crate::fd::fd_lseek(0, master, 0, 0).unwrap_err(),
        KernelError::NotSeekable
    );
    assert_eq!(
        crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::PermissionDenied
    );
    assert_eq!(
        crate::fd::fd_open(0, "/dev/pts/9", OpenFlags::RDWR, Mode::new(0)).unwrap_err(),
        KernelError::NotFound
    );

    let (pair, side) = crate::fd::fd_pty(0, master).unwrap();
    assert_eq!(side, PtySide::Master);
    pair.set_locked(false);
    let slave = crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap();
    assert_eq!(crate::fd::fd_is_tty(0, slave), Some(true));
    assert_eq!(
        crate::fd::fd_poll(0, slave, Readiness::WRITABLE),
        Readiness::WRITABLE
    );
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::WRITABLE),
        Readiness::WRITABLE
    );

    let duplicate = fd_dup(0, master, 0).unwrap();
    let (same, _) = crate::fd::fd_pty(0, duplicate).unwrap();
    assert!(Arc::ptr_eq(&pair, &same));
    fd_close(0, master).unwrap();
    crate::vfs::write(duplicate, b"hi\n").unwrap();
    let mut line = [0u8; 8];
    assert_eq!(crate::vfs::read(slave, &mut line).unwrap(), 3);
    assert_eq!(&line[..3], b"hi\n");

    fd_close(0, duplicate).unwrap();
    fd_close(0, slave).unwrap();
    fd_close_all(0);
    fd_init(0).unwrap();
    reset_for_test();
    clear_dev_path_policy();
}

#[test]
fn fd_poll_tracks_pty_queue_readiness_and_drain() {
    let _guard = TEST_LOCK.lock();
    set_dev_path_policy(TEST_DEV_PATH_POLICY);
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    reset_for_test();

    let master = crate::fd::fd_open(0, "/dev/ptmx", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (pair, _) = crate::fd::fd_pty(0, master).unwrap();
    pair.set_locked(false);
    let slave = crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap();

    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::READABLE),
        Readiness::NONE
    );
    crate::vfs::write(slave, b"hi\n").unwrap();
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::READABLE),
        Readiness::READABLE
    );
    let mut buffer = [0u8; 16];
    assert_eq!(crate::vfs::read(master, &mut buffer).unwrap(), 4);
    assert_eq!(&buffer[..4], b"hi\r\n");
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::READABLE),
        Readiness::NONE
    );

    crate::vfs::write(master, b"x\n").unwrap();
    assert_eq!(
        crate::fd::fd_poll(0, slave, Readiness::READABLE),
        Readiness::READABLE
    );
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::READABLE),
        Readiness::READABLE
    );
    assert_eq!(crate::vfs::read(slave, &mut buffer).unwrap(), 2);
    assert_eq!(&buffer[..2], b"x\n");
    assert_eq!(crate::vfs::read(master, &mut buffer).unwrap(), 3);
    assert_eq!(&buffer[..3], b"x\r\n");
    assert_eq!(
        crate::fd::fd_poll(0, slave, Readiness::READABLE),
        Readiness::NONE
    );
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::READABLE),
        Readiness::NONE
    );

    fd_close(0, slave).unwrap();
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::READABLE),
        Readiness::READABLE | Readiness::HANGUP | Readiness::ERROR
    );
    fd_close(0, master).unwrap();
    fd_close_all(0);
    fd_init(0).unwrap();
    reset_for_test();
    clear_dev_path_policy();
}

#[test]
fn fd_poll_reports_pty_hangup() {
    let _guard = TEST_LOCK.lock();
    set_dev_path_policy(TEST_DEV_PATH_POLICY);
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    reset_for_test();

    let master = crate::fd::fd_open(0, "/dev/ptmx", OpenFlags::RDWR, Mode::new(0)).unwrap();
    let (pair, _) = crate::fd::fd_pty(0, master).unwrap();
    pair.set_locked(false);
    let slave = crate::fd::fd_open(0, "/dev/pts/0", OpenFlags::RDWR, Mode::new(0)).unwrap();
    fd_close(0, slave).unwrap();
    assert_eq!(
        crate::fd::fd_poll(0, master, Readiness::NONE),
        Readiness::HANGUP | Readiness::ERROR
    );
    fd_close(0, master).unwrap();
    fd_close_all(0);
    fd_init(0).unwrap();
    reset_for_test();
    clear_dev_path_policy();
}
