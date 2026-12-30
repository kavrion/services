//! Host tests for PTY path classification, queues and controlling terminals.

use alloc::sync::Arc;

use kavrion_abi::flags::OpenFlags;
use kernel_core::KernelError;

use crate::pty::{
    DevPathPolicy, PtyEnd, PtyPair, PtyPath, classify_path, classify_path_in_root,
    clear_dev_path_policy, dev_path_in_root, set_dev_path_policy,
};

const TEST_DEV_PATH_POLICY: DevPathPolicy = DevPathPolicy {
    pty_masters: &["/dev/ptmx", "/dev/pts/ptmx"],
    pty_slaves: Some("/dev/pts/"),
    controlling_tty: Some("/dev/tty"),
    stdio_aliases: &[("/dev/stdin", 0), ("/dev/stdout", 1), ("/dev/stderr", 2)],
    fd_alias_prefix: Some("/dev/fd/"),
    extra_fd_alias: None,
};

#[test]
fn root_relative_paths_are_classified_for_chrooted_processes() {
    clear_dev_path_policy();
    assert_eq!(classify_path("/dev/ptmx"), None);
    set_dev_path_policy(TEST_DEV_PATH_POLICY);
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
    clear_dev_path_policy();
}

fn strip_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                let start = index;
                index += 1;
                while index < bytes.len() {
                    match bytes[index] {
                        b'\\' => index = (index + 2).min(bytes.len()),
                        b'"' => {
                            index += 1;
                            break;
                        }
                        _ => index += 1,
                    }
                }
                out.push_str(&text[start..index]);
            }
            b'\'' => {
                let start = index;
                index += 1;
                if index < bytes.len() && bytes[index] == b'\\' {
                    index = (index + 2).min(bytes.len());
                } else if index < bytes.len() {
                    index += 1;
                }
                if index < bytes.len() && bytes[index] == b'\'' {
                    index += 1;
                }
                out.push_str(&text[start..index]);
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                out.push(' ');
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                let mut depth = 1usize;
                while index < bytes.len() && depth > 0 {
                    if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                        depth += 1;
                        index += 2;
                    } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        depth -= 1;
                        index += 2;
                    } else {
                        if bytes[index] == b'\n' {
                            out.push('\n');
                        }
                        index += 1;
                    }
                }
                out.push(' ');
            }
            _ => {
                let ch = text[index..].chars().next().unwrap();
                out.push(ch);
                index += ch.len_utf8();
            }
        }
    }
    out
}

fn collect_production_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("tests") {
                continue;
            }
            collect_production_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if name == "tests.rs" || name == "test_support.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            out.push(path);
        }
    }
}

fn service_production_texts() -> Vec<(std::path::PathBuf, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_production_sources(&root, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no services production sources found");
    files
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path).unwrap();
            (path, strip_comments(&source))
        })
        .collect()
}

#[test]
fn neutral_services_production_has_no_linux_magic_path_literals() {
    let tokens = [
        concat!("\"", "/proc/", "\""),
        concat!("\"", "ns", "\""),
        concat!("\"", "self", "\""),
        concat!("\"", "thread-self", "\""),
        concat!("\"", "mnt", "\""),
        concat!("\"", "uts", "\""),
        concat!(":", "["),
    ];
    for (path, text) in service_production_texts() {
        for token in tokens {
            assert!(
                !text.contains(token),
                "{}: neutral services production contains magic-path token {token:?}",
                path.display()
            );
        }
    }
}

#[test]
fn neutral_services_production_has_no_linux_dev_alias_literals() {
    let tokens = [
        concat!("\"", "/dev/ptmx"),
        concat!("\"", "/dev/pts"),
        concat!("\"", "/dev/tty"),
        concat!("\"", "/dev/stdin"),
        concat!("\"", "/dev/stdout"),
        concat!("\"", "/dev/stderr"),
        concat!("\"", "/dev/fd"),
    ];
    for (path, text) in service_production_texts() {
        for token in tokens {
            assert!(
                !text.contains(token),
                "{}: neutral services production contains device alias token {token:?}",
                path.display()
            );
        }
    }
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
