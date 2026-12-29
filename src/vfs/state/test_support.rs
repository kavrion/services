//! Host-test fixed-device catalog for the neutral VFS fixture tree.
//!
//! Production builds receive their catalog from the active ABI provider (the
//! Linux profile installs its own catalog); the neutral fallback catalog in
//! `kernel-fs` is empty. This fixture keeps the host tests that exercise devfs
//! paths working without importing ABI policy into production code.

use kernel_fs::devfs::{DevCatalog, FixedDir, FixedKind, FixedNode};

const TEST_DEV_NODES: [FixedNode; 11] = [
    FixedNode {
        name: "console",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 5,
        minor: 1,
    },
    FixedNode {
        name: "full",
        kind: FixedKind::Full,
        permissions: 0o666,
        major: 1,
        minor: 7,
    },
    FixedNode {
        name: "null",
        kind: FixedKind::Null,
        permissions: 0o666,
        major: 1,
        minor: 3,
    },
    FixedNode {
        name: "ptmx",
        kind: FixedKind::Ptmx,
        permissions: 0o666,
        major: 5,
        minor: 2,
    },
    FixedNode {
        name: "random",
        kind: FixedKind::Random,
        permissions: 0o666,
        major: 1,
        minor: 8,
    },
    FixedNode {
        name: "tty",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 5,
        minor: 0,
    },
    FixedNode {
        name: "tty0",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 4,
        minor: 0,
    },
    FixedNode {
        name: "tty1",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 4,
        minor: 1,
    },
    FixedNode {
        name: "ttyS0",
        kind: FixedKind::Console,
        permissions: 0o600,
        major: 4,
        minor: 64,
    },
    FixedNode {
        name: "urandom",
        kind: FixedKind::Random,
        permissions: 0o666,
        major: 1,
        minor: 9,
    },
    FixedNode {
        name: "zero",
        kind: FixedKind::Zero,
        permissions: 0o666,
        major: 1,
        minor: 5,
    },
];

const TEST_DEV_DIRS: [FixedDir; 2] = [
    FixedDir {
        name: "pts",
        mode: 0o755,
    },
    FixedDir {
        name: "shm",
        mode: 0o1777,
    },
];

static TEST_DEV_CATALOG: DevCatalog = DevCatalog {
    nodes: &TEST_DEV_NODES,
    dirs: &TEST_DEV_DIRS,
    extra_numbers: &[],
    tpm: None,
    block_major: 254,
    block_permissions: 0o660,
    char_permissions: 0o600,
    root_permissions: 0o755,
};

pub(super) fn install_if_unset() {
    let catalog = kernel_fs::devfs::catalog();
    if catalog.nodes.is_empty() && catalog.dirs.is_empty() {
        kernel_fs::devfs::set_catalog(&TEST_DEV_CATALOG);
    }
}
