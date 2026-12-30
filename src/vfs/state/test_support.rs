//! Host-test fixed-device catalog and neutral VFS fixture layout.
//!
//! Production builds receive their catalog and root layout from the active
//! ABI provider; the neutral fallback catalog in `kernel-fs` is empty and the
//! neutral root has no extra directories. This fixture keeps the host tests
//! that exercise devfs paths, the fixture tree and textual option forwarding
//! working without importing ABI policy into production code.

use alloc::vec::Vec;

use kavrion_abi::types::Mode;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::devfs::{DevCatalog, FixedDir, FixedKind, FixedNode};
use kernel_fs::mount::MountFlags;
use kernel_fs::tmpfs::{Tmpfs, TmpfsMountOptions};
use kernel_fs::vfs::Vfs;
use kernel_fs::{CpioEntrySpec, CpioFs, DevFs, OverlayFs};

use crate::fd::{FsContextHook, FsContextOption, FsContextSupport};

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

fn create_file(vfs: &Vfs, path: &str, mode: u32, contents: &[u8]) -> KernelResult<()> {
    let inode = vfs.create(path, Mode::new(mode))?;
    if !contents.is_empty() {
        inode.write(0, contents)?;
    }
    Ok(())
}

fn test_root_layout(vfs: &mut Vfs) -> KernelResult<()> {
    for directory in [
        "/etc", "/tmp", "/run", "/bin", "/overlay", "/persist", "/usr", "/lib", "/lib64", "/host",
    ] {
        vfs.mkdir(directory, Mode::new(0o755))?;
    }
    vfs.mkdir("/dev", Mode::new(0o755))?;
    vfs.mount_fs("/dev", &DevFs::new(), "devtmpfs", MountFlags::empty())?;
    vfs.mkdir("/mnt", Mode::new(0o555))?;
    create_file(vfs, "/hello.txt", 0o644, b"hello from tmpfs\n")?;
    create_file(vfs, "/motd", 0o644, b"welcome to kavrion\n")?;
    setup_test_cpio(vfs)?;
    setup_test_overlay(vfs)
}

fn setup_test_cpio(vfs: &mut Vfs) -> KernelResult<()> {
    let Some(bytes) = crate::init::initramfs() else {
        return Ok(());
    };
    let archive =
        crate::libs::cpio::CpioArchive::parse(bytes).map_err(|_| KernelError::Corrupted)?;
    let mut entries = Vec::with_capacity(archive.len());
    for entry in archive.entries() {
        entries.push(CpioEntrySpec {
            name: entry.name,
            mode: entry.mode,
            data: entry.data,
        });
    }
    for (target, prefix) in [("/usr", "usr"), ("/lib", "lib"), ("/lib64", "lib64")] {
        let filesystem = CpioFs::new(prefix, &entries)?;
        vfs.mount_fs(target, &filesystem, "initramfs", MountFlags::RDONLY)?;
    }
    Ok(())
}

fn setup_test_overlay(vfs: &mut Vfs) -> KernelResult<()> {
    let lower_fs = Tmpfs::new();
    let upper_fs = Tmpfs::new();
    let work_fs = Tmpfs::new();
    let lower = lower_fs.root();
    let upper = upper_fs.root();
    let work = work_fs.root();
    let hello = lower.create("hello.txt", Mode::new(0o644))?;
    hello.write(0, b"hello from overlay\n")?;
    let dir = lower.mkdir("dir", Mode::new(0o755))?;
    let a = dir.create("a", Mode::new(0o644))?;
    a.write(0, b"a\n")?;
    let overlay = OverlayFs::new(lower, upper, work)?;
    vfs.mount_fs("/overlay", &overlay, "overlay", MountFlags::empty())
}

/// Mount a read-only fixture exposing `/tmp/link -> /hello.txt`.
pub fn mount_readlink_fixture() -> KernelResult<()> {
    const ENTRIES: [CpioEntrySpec; 1] = [CpioEntrySpec {
        name: "link",
        mode: 0o120777,
        data: b"/hello.txt",
    }];
    let filesystem = CpioFs::new("", &ENTRIES)?;
    super::VFS
        .lock()
        .mount_fs("/tmp", &filesystem, "readlink-test", MountFlags::empty())
}

fn test_parse_mount_options(data: &str) -> KernelResult<TmpfsMountOptions> {
    let mut options = TmpfsMountOptions::default();
    for raw in data.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let Some((key, value)) = token.split_once('=') else {
            if matches!(token, "mode" | "size" | "uid" | "gid" | "nr_inodes") {
                return Err(KernelError::InvalidArgument);
            }
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "mode" => options.mode = Some(test_parse_octal_mode(value)?),
            "size" => {
                if let Some(percent) = value.strip_suffix('%') {
                    options.size = None;
                    options.size_percent = Some(test_parse_percent(percent)?);
                } else {
                    options.size_percent = None;
                    options.size = Some(test_parse_size(value)?);
                }
            }
            "uid" => options.uid = Some(test_parse_decimal_u32(value)?),
            "gid" => options.gid = Some(test_parse_decimal_u32(value)?),
            "nr_inodes" => options.nr_inodes = Some(test_parse_positive_count(value)?),
            _ => {}
        }
    }
    Ok(options)
}

fn test_parse_octal_mode(value: &str) -> KernelResult<Mode> {
    if value.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut mode: u32 = 0;
    for byte in value.bytes() {
        if !(b'0'..=b'7').contains(&byte) {
            return Err(KernelError::InvalidArgument);
        }
        mode = mode
            .checked_mul(8)
            .and_then(|current| current.checked_add(u32::from(byte - b'0')))
            .ok_or(KernelError::InvalidArgument)?;
        if mode > 0o7777 {
            return Err(KernelError::InvalidArgument);
        }
    }
    Ok(Mode::new(mode))
}

fn test_parse_size(value: &str) -> KernelResult<u64> {
    if value.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let bytes = value.as_bytes();
    let (digits, multiplier) = match bytes[bytes.len() - 1] {
        b'K' | b'k' => (&value[..value.len() - 1], 1024u64),
        b'M' | b'm' => (&value[..value.len() - 1], 1024u64 * 1024),
        b'G' | b'g' => (&value[..value.len() - 1], 1024u64 * 1024 * 1024),
        _ => (value, 1u64),
    };
    let amount = test_parse_decimal_u64(digits)?;
    amount
        .checked_mul(multiplier)
        .ok_or(KernelError::InvalidArgument)
}

fn test_parse_decimal_u64(value: &str) -> KernelResult<u64> {
    if value.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut amount: u64 = 0;
    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return Err(KernelError::InvalidArgument);
        }
        amount = amount
            .checked_mul(10)
            .and_then(|current| current.checked_add(u64::from(byte - b'0')))
            .ok_or(KernelError::InvalidArgument)?;
    }
    Ok(amount)
}

fn test_parse_decimal_u32(value: &str) -> KernelResult<u32> {
    u32::try_from(test_parse_decimal_u64(value)?).map_err(|_| KernelError::InvalidArgument)
}

fn test_parse_percent(value: &str) -> KernelResult<u8> {
    let amount = test_parse_decimal_u64(value)?;
    if !(1..=100).contains(&amount) {
        return Err(KernelError::InvalidArgument);
    }
    u8::try_from(amount).map_err(|_| KernelError::InvalidArgument)
}

fn test_parse_positive_count(value: &str) -> KernelResult<u64> {
    let amount = test_parse_size(value)?;
    if amount == 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(amount)
}

fn is_test_tmpfs_option(key: &str) -> bool {
    matches!(
        key,
        "source"
            | "size"
            | "nr_blocks"
            | "nr_inodes"
            | "mode"
            | "uid"
            | "gid"
            | "mpol"
            | "huge"
            | "inode64"
            | "inode32"
            | "noswap"
            | "ro"
            | "rw"
            | "relatime"
            | "noatime"
            | "nodiratime"
            | "strictatime"
            | "lazytime"
            | "nosuid"
            | "suid"
            | "nodev"
            | "dev"
            | "noexec"
            | "exec"
            | "nosymfollow"
            | "sync"
            | "dirsync"
            | "mand"
            | "silent"
            | "loud"
            | "quota"
            | "usrquota"
            | "grpquota"
            | "usrquota_works"
            | "casefold"
            | "xattr"
            | "user_xattr"
    )
}

fn apply_test_flag_option(flags: &mut MountFlags, key: &str) {
    match key {
        "ro" => *flags |= MountFlags::RDONLY,
        "rw" => *flags = flags.without(MountFlags::RDONLY),
        "nosuid" => *flags |= MountFlags::NOSUID,
        "suid" => *flags = flags.without(MountFlags::NOSUID),
        "nodev" => *flags |= MountFlags::NODEV,
        "dev" => *flags = flags.without(MountFlags::NODEV),
        "noexec" => *flags |= MountFlags::NOEXEC,
        "exec" => *flags = flags.without(MountFlags::NOEXEC),
        "noatime" => {
            *flags = flags
                .without(MountFlags::RELATIME)
                .without(MountFlags::NOATIME);
            *flags |= MountFlags::NOATIME;
        }
        "nodiratime" => *flags |= MountFlags::NODIRATIME,
        "relatime" => {
            *flags = flags
                .without(MountFlags::NOATIME)
                .without(MountFlags::NODIRATIME);
            *flags |= MountFlags::RELATIME;
        }
        "strictatime" => {
            *flags = flags
                .without(MountFlags::RELATIME)
                .without(MountFlags::NOATIME)
                .without(MountFlags::NODIRATIME);
        }
        "sync" => *flags |= MountFlags::SYNCHRONOUS,
        "mand" => *flags |= MountFlags::MANDLOCK,
        _ => {}
    }
}

fn test_tmpfs_option(
    option: FsContextOption<'_>,
    options: &mut TmpfsMountOptions,
    flags: &mut MountFlags,
) -> KernelResult<()> {
    match option {
        FsContextOption::Flag(key) => {
            if key.is_empty() || !is_test_tmpfs_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            apply_test_flag_option(flags, key);
            Ok(())
        }
        FsContextOption::String(key, value) => {
            if key.is_empty() || !is_test_tmpfs_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            match key {
                "mode" => options.mode = Some(test_parse_octal_mode(value)?),
                "size" => {
                    if let Some(percent) = value.strip_suffix('%') {
                        options.size = None;
                        options.size_percent = Some(test_parse_percent(percent)?);
                    } else {
                        options.size_percent = None;
                        options.size = Some(test_parse_size(value)?);
                    }
                }
                "uid" => options.uid = Some(test_parse_decimal_u32(value)?),
                "gid" => options.gid = Some(test_parse_decimal_u32(value)?),
                "nr_inodes" => options.nr_inodes = Some(test_parse_positive_count(value)?),
                _ => {}
            }
            Ok(())
        }
        FsContextOption::Binary(key) | FsContextOption::Path(key, _) | FsContextOption::Fd(key) => {
            if key.is_empty() || !is_test_tmpfs_option(key) {
                return Err(KernelError::InvalidArgument);
            }
            Ok(())
        }
    }
}

fn test_support_unknown(_fstype: &str) -> FsContextSupport {
    FsContextSupport::Unknown
}

fn test_validate_external(_fstype: &str, _option: FsContextOption<'_>) -> KernelResult<()> {
    Err(KernelError::InvalidArgument)
}

fn test_realize_external(_fstype: &str) -> KernelResult<kernel_fs::vfs::InodeRef> {
    Err(KernelError::InvalidArgument)
}

fn test_mount_name(_fstype: &str) -> Option<&'static str> {
    None
}

fn test_apply_flag(key: &str, flags: &mut MountFlags) -> KernelResult<()> {
    if key.is_empty() || !is_test_tmpfs_option(key) {
        return Err(KernelError::InvalidArgument);
    }
    apply_test_flag_option(flags, key);
    Ok(())
}

static TEST_FS_CONTEXT_HOOK: FsContextHook = FsContextHook {
    support: test_support_unknown,
    validate: test_validate_external,
    realize: test_realize_external,
    mount_name: test_mount_name,
    tmpfs_option: test_tmpfs_option,
    apply_flag: test_apply_flag,
};

pub(super) fn install_if_unset() {
    let catalog = kernel_fs::devfs::catalog();
    if catalog.nodes.is_empty() && catalog.dirs.is_empty() {
        kernel_fs::devfs::set_catalog(&TEST_DEV_CATALOG);
    }
    if super::ROOT_LAYOUT_HOOK.lock().is_none() {
        super::set_root_layout_hook(test_root_layout);
        crate::fd::set_fs_context_hook(TEST_FS_CONTEXT_HOOK);
        kernel_fs::tmpfs::set_mount_option_parser(test_parse_mount_options);
    }
}
