//! Host tests for PTY path classification, queues and controlling terminals.

use alloc::sync::Arc;

use kavrion_abi::flags::OpenFlags;
use kernel_core::KernelError;

use crate::pty::{PtyEnd, PtyPair, PtyPath, classify_path_in_root, dev_path_in_root};

#[test]
fn root_relative_paths_are_classified_for_chrooted_processes() {
    assert_eq!(
        classify_path_in_root("/", "/dev/ptmx"),
        Some(PtyPath::Master)
    );
    assert_eq!(
        classify_path_in_root("/", "/dev/pts/ptmx"),
        Some(PtyPath::Master)
    );
    assert_eq!(
        classify_path_in_root("/mnt", "/mnt/dev/ptmx"),
        Some(PtyPath::Master)
    );
    assert_eq!(
        classify_path_in_root("/mnt", "/mnt/dev/pts/ptmx"),
        Some(PtyPath::Master)
    );
    assert_eq!(
        classify_path_in_root("/mnt", "/mnt/dev/pts/0"),
        Some(PtyPath::Slave(0))
    );
    assert_eq!(
        classify_path_in_root("/mnt", "/mnt/dev/pts/12"),
        Some(PtyPath::Slave(12))
    );
    assert_eq!(dev_path_in_root("/mnt", "/mnt/dev/tty"), Some("/dev/tty"));
    assert_eq!(
        dev_path_in_root("/mnt", "/mnt/dev/ttyS0"),
        Some("/dev/ttyS0")
    );

    assert_eq!(classify_path_in_root("/mnt", "/mntx/dev/ptmx"), None);
    assert_eq!(classify_path_in_root("/mnt", "/mnt"), None);
    assert_eq!(classify_path_in_root("/mnt", "/dev/ptmx"), None);
    assert_eq!(classify_path_in_root("/mnt", "/mnt/dev/pts/x"), None);
    assert_eq!(dev_path_in_root("/mnt", "/dev/tty"), None);
}

#[test]
fn flush_input_drops_queued_bytes_and_pending_edit() {
    let pair = Arc::new(PtyPair::new(0));
    let master = PtyEnd::master(Arc::clone(&pair), OpenFlags::RDWR);
    let slave = PtyEnd::slave(Arc::clone(&pair), OpenFlags::RDWR);

    master.write(b"partial").expect("write partial");
    master.write(b"\nline\n").expect("write line");
    // The newline pushes both the partial edit and the complete line.
    pair.flush_input();

    let mut buffer = [0u8; 16];
    assert_eq!(
        slave.read(&mut buffer),
        Err(KernelError::WouldBlock),
        "input queues must be empty"
    );
    // Closing the master reports EIO after the flush instead of EOF/bytes.
    drop(master);
    assert_eq!(slave.read(&mut buffer), Err(KernelError::Io));
}

#[test]
fn flush_output_drops_master_output_queue() {
    let pair = Arc::new(PtyPair::new(0));
    let master = PtyEnd::master(Arc::clone(&pair), OpenFlags::RDWR);
    let slave = PtyEnd::slave(Arc::clone(&pair), OpenFlags::RDWR);

    slave.write(b"prompt").expect("write slave");
    pair.flush_output();
    assert_eq!(
        master.read(&mut [0u8; 16]),
        Err(KernelError::WouldBlock),
        "master output queue must be empty"
    );
    slave.write(b"ok").expect("write after flush");
    let mut buffer = [0u8; 8];
    assert_eq!(master.read(&mut buffer), Ok(2));
    assert_eq!(&buffer[..2], b"ok");
}

#[test]
fn controlling_terminal_roundtrip_and_clear() {
    let pair = PtyPair::new(0);
    assert_eq!(pair.sid(), 0);
    pair.set_controlling_terminal(5, 7);
    assert_eq!(pair.pgrp(), 5);
    assert_eq!(pair.sid(), 7);
    pair.clear_controlling_terminal();
    assert_eq!(pair.pgrp(), 0);
    assert_eq!(pair.sid(), 0);
}
