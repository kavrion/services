//! Host regression tests for file-backed mapping descriptor permissions.
#![cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]

use alloc::string::String;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_core::frame::BitmapFrameAllocator;
use kernel_core::mem::{Frame, PAGE_SIZE};
use kernel_core::paging::{IdentityPageMemory, PageTableBuilder, PageTableEntry, PageTableMemory};

use crate::process::mm::{mmap_for_test, mprotect_for_test, munmap_for_test};
use crate::process::vma::{Vma, VmaKind};
use crate::process::{MapFlags, Protection};

const SLOT: usize = crate::process::MAX_PROCESSES - 2;
const PAGE: u64 = PAGE_SIZE as u64;
const PROT_READ: Protection = Protection::READ;
const PROT_WRITE: Protection = Protection::WRITE;

mod host_pool {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const ADDR: usize = 0x0600_0000;
    const LEN: usize = 0x0040_0000;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_PRIVATE: i32 = 0x02;
    const MAP_ANONYMOUS: i32 = 0x20;
    const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
    }

    static POOL: AtomicUsize = AtomicUsize::new(0);

    pub fn pool() -> (u64, u64) {
        let existing = POOL.load(Ordering::Relaxed);
        if existing != 0 {
            return (existing as u64, LEN as u64);
        }
        // SAFETY: test-only fixed anonymous mapping below 16 GiB for the
        // identity-mapped frame allocator; arguments match the Linux x86_64
        // mmap ABI.
        let pointer = unsafe {
            mmap(
                ADDR as *mut c_void,
                LEN,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        assert_ne!(pointer as isize, -1, "host frame pool mmap failed");
        assert_eq!(pointer as usize, ADDR);
        POOL.store(pointer as usize, Ordering::Relaxed);
        (pointer as u64, LEN as u64)
    }
}

struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        crate::process::reset_slot(SLOT);
        crate::fd::fd_close_all(SLOT);
        crate::init::with_frames(|frames| *frames = BitmapFrameAllocator::new());
    }
}

fn setup() -> (Frame, Cleanup) {
    crate::vfs::init().unwrap();
    crate::fd::fd_init(SLOT).unwrap();
    crate::process::reset_slot(SLOT);
    let (base, len) = host_pool::pool();
    let root = crate::init::with_frames(|frames| {
        let regions = [kernel_boot::MemoryRegion {
            start: base,
            len,
            kind: kernel_boot::MemoryKind::Conventional,
        }];
        frames.init(&regions).unwrap();
        let builder = PageTableBuilder::new(IdentityPageMemory, &mut *frames).unwrap();
        builder.root()
    });
    (root, Cleanup)
}

fn create_file(name: &str, contents: &[u8]) -> String {
    let path = alloc::format!("/tmp/{name}");
    let fd = crate::vfs::fd_open(
        SLOT,
        &path,
        OpenFlags::RDWR | OpenFlags::CREAT,
        Mode::new(0o644),
    )
    .unwrap();
    crate::fd::fd_truncate(SLOT, fd, PAGE).unwrap();
    let inode = crate::vfs::fd_inode(SLOT, fd).unwrap();
    assert_eq!(inode.write(0, contents).unwrap(), contents.len());
    crate::fd::fd_close(SLOT, fd).unwrap();
    path
}

fn open_file(path: &str, flags: OpenFlags) -> u64 {
    crate::vfs::fd_open(SLOT, path, flags, Mode::new(0o644)).unwrap()
}

fn assert_file_contents(path: &str, expected: &[u8]) {
    let inode = crate::vfs::inode_at(path).unwrap();
    let mut buffer = [0u8; 64];
    assert!(expected.len() <= buffer.len());
    let read = inode.read(0, &mut buffer[..expected.len()]).unwrap();
    assert_eq!(read, expected.len());
    assert_eq!(&buffer[..read], expected);
}

fn vma_at(slot: usize, address: u64) -> Option<Vma> {
    crate::process::with_table(slot, |vmas| {
        vmas.as_slice()
            .iter()
            .flatten()
            .find(|vma| vma.start <= address && address < vma.end)
            .copied()
    })
    .flatten()
}

fn leaf(root: Frame, address: u64) -> PageTableEntry {
    let memory = IdentityPageMemory;
    let address = address & !(PAGE - 1);
    let pml4 = memory.table(root).entries[((address >> 39) & 0x1ff) as usize];
    assert!(pml4.is_present() && !pml4.is_huge());
    let pdpt = memory.table(Frame(pml4.address())).entries[((address >> 30) & 0x1ff) as usize];
    assert!(pdpt.is_present() && !pdpt.is_huge());
    let pd = memory.table(Frame(pdpt.address())).entries[((address >> 21) & 0x1ff) as usize];
    assert!(pd.is_present() && !pd.is_huge());
    let entry = memory.table(Frame(pd.address())).entries[((address >> 12) & 0x1ff) as usize];
    assert!(entry.is_present() && !entry.is_huge());
    entry
}

fn write_phys(physical: u64, offset: usize, bytes: &[u8]) {
    assert_ne!(physical, 0);
    assert!(offset + bytes.len() <= PAGE_SIZE);
    // SAFETY: `physical` is the page-aligned address of a page-cache page
    // pinned by the live mapping; the helper writes only inside that page and
    // no Rust reference to the page is live.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (physical as *mut u8).add(offset),
            bytes.len(),
        );
    }
}

#[test]
fn opath_and_write_only_descriptors_reject_file_mappings() {
    let _vma = crate::process::VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let path = create_file("perm_opath_wronly", b"original");

    let opath = open_file(&path, OpenFlags::PATH);
    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_READ,
            MapFlags::file_private(),
            opath as i64,
            0,
        ),
        Err(KernelError::BadHandle)
    );
    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_READ,
            MapFlags::file_shared(),
            opath as i64,
            0,
        ),
        Err(KernelError::BadHandle)
    );
    assert_file_contents(&path, b"original");

    let write_only = open_file(&path, OpenFlags::WRONLY);
    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_READ,
            MapFlags::file_private(),
            write_only as i64,
            0,
        ),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_READ,
            MapFlags::file_shared(),
            write_only as i64,
            0,
        ),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_WRITE,
            MapFlags::file_shared(),
            write_only as i64,
            0,
        ),
        Err(KernelError::PermissionDenied)
    );
    assert_file_contents(&path, b"original");
    assert!(vma_at(SLOT, crate::user::USER_HIGH_MMAP_TOP - PAGE).is_none());
}

#[test]
fn read_only_descriptor_rejects_shared_writable_and_mprotect_escalation() {
    let _vma = crate::process::VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let path = create_file("perm_rdonly_shared", b"original");
    let fd = open_file(&path, OpenFlags::RDONLY);

    assert_eq!(
        mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            PROT_READ | PROT_WRITE,
            MapFlags::file_shared(),
            fd as i64,
            0,
        ),
        Err(KernelError::PermissionDenied)
    );
    assert_file_contents(&path, b"original");

    let mapping = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_READ,
        MapFlags::file_shared(),
        fd as i64,
        0,
    )
    .unwrap();
    let vma = vma_at(SLOT, mapping).expect("shared read-only VMA");
    assert_eq!(vma.kind, VmaKind::File);
    assert!(vma.shared && !vma.may_write && !vma.shared_dirty);

    assert_eq!(
        mprotect_for_test(SLOT, root, mapping, PAGE, PROT_READ | PROT_WRITE),
        Err(KernelError::PermissionDenied)
    );
    let vma = vma_at(SLOT, mapping).expect("VMA survives rejected mprotect");
    assert_eq!(vma.protection(), PROT_READ);
    assert!(!leaf(root, mapping).is_writable());
    assert_file_contents(&path, b"original");

    munmap_for_test(SLOT, root, mapping, PAGE).unwrap();
    assert_file_contents(&path, b"original");

    // Private mappings of an O_RDONLY descriptor remain valid, including
    // writable copy-on-write mappings accepted by Linux.
    for protection in [PROT_READ, PROT_READ | PROT_WRITE] {
        let private = mmap_for_test(
            SLOT,
            root,
            SLOT,
            0,
            PAGE,
            protection,
            MapFlags::file_private(),
            fd as i64,
            0,
        )
        .unwrap();
        assert!(vma_at(SLOT, private).is_some());
        munmap_for_test(SLOT, root, private, PAGE).unwrap();
    }
}

#[test]
fn vma_table_protect_rejects_shared_write_without_may_write() {
    use crate::process::vma::VmaTable;

    let mut table = VmaTable::new();
    let vma = Vma::file(0x1000, 0x2000, PROT_READ, (7, 42), 0)
        .with_shared(true)
        .with_may_write(false);
    assert_eq!(table.insert(vma), Ok(()));
    assert_eq!(
        table.protect_range(0x1000, 0x2000, PROT_READ | PROT_WRITE),
        Err(KernelError::PermissionDenied)
    );
    assert_eq!(table.get(0), Some(vma));
}

#[test]
fn writable_descriptor_shared_mapping_and_mprotect_succeed() {
    let _vma = crate::process::VMA_TEST_LOCK.lock();
    let _vfs = crate::vfs::TEST_LOCK.lock();
    let (root, _cleanup) = setup();
    let path = create_file("perm_writable_shared", b"original");
    let fd = open_file(&path, OpenFlags::RDWR);

    let mapping = mmap_for_test(
        SLOT,
        root,
        SLOT,
        0,
        PAGE,
        PROT_READ,
        MapFlags::file_shared(),
        fd as i64,
        0,
    )
    .unwrap();
    let vma = vma_at(SLOT, mapping).expect("shared read-only VMA");
    assert!(vma.shared && vma.may_write && !vma.shared_dirty);

    mprotect_for_test(SLOT, root, mapping, PAGE, PROT_READ | PROT_WRITE).unwrap();
    let vma = vma_at(SLOT, mapping).expect("escalated shared VMA");
    assert_eq!(vma.protection(), PROT_READ | PROT_WRITE);
    assert!(vma.shared && vma.shared_dirty && vma.may_write);
    let leaf = leaf(root, mapping);
    assert!(leaf.is_shared() && leaf.is_writable());

    write_phys(leaf.address().get(), 0, b"updated");
    munmap_for_test(SLOT, root, mapping, PAGE).unwrap();
    assert_file_contents(&path, b"updated");
}
