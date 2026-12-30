//! Shared synthetic ELF builders and neutral hook fakes for service tests.
//!
//! The service crate cannot depend on an ABI personality. Host tests and the
//! `test-support` feature therefore install a neutral format hook built on the
//! `kernel-libs` ELF parser plus a small neutral auxv profile, while the Linux
//! interpreter/auxv/stack contracts are tested in `abi-linux`.

use alloc::vec;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_libs::elf::Elf64Header;
use kernel_libs::elf::{
    EHDR_SIZE, EI_CLASS, EI_DATA, EI_VERSION, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ET_DYN, ET_EXEC,
    EV_CURRENT, PF_R, PF_W, PF_X, PHDR_SIZE, PT_GNU_STACK, PT_LOAD,
};

use crate::exec::image::{ImageFormat, ImageInfo, ImageKind, ImageSegment, SegmentPermissions};
use crate::exec::stack::{AuxvInput, AuxvPair, AuxvProfile, StackKind};

/// `PT_GNU_RELRO` is not part of the minimal parser constants but appears in
/// real glibc static-PIE fixtures such as `/usr/bin/ldconfig`.
const PT_GNU_RELRO: u32 = 0x6474_e552;

/// First file-backed byte pattern of the synthetic static-PIE RX segment.
pub const RX_OFFSET: usize = 0x1000;
/// 16-byte marker copied into the synthetic RX segment.
pub const RX_MARKER: [u8; 16] = *b"static-pie-rx!!!";
/// File offset of the synthetic static-PIE RW segment.
pub const RW_OFFSET: usize = 0x2f20;
/// Virtual address of the synthetic static-PIE RW segment (`vaddr - offset`
/// is one page, like the real `/usr/bin/ldconfig` fixture).
pub const RW_VADDR: usize = 0x3f20;
/// Offset inside the mapped RW page where the segment data starts.
pub const RW_PAGE_OFFSET: usize = 0xf20;
/// 16-byte marker copied into the synthetic RW segment.
pub const RW_MARKER: [u8; 16] = *b"static-pie-rw!!!";

pub fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(raw)
}

pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

pub fn segment(kind: u32, flags: u32, offset: u64, vaddr: u64, size: u64) -> Segment {
    Segment {
        kind,
        flags,
        offset,
        vaddr,
        filesz: size,
        memsz: size,
    }
}

pub fn build_image(e_type: u16, entry: u64, segments: &[Segment], len: usize) -> Vec<u8> {
    let table_end = EHDR_SIZE + segments.len() * PHDR_SIZE;
    let mut bytes = vec![0u8; len.max(table_end)];

    bytes[..4].copy_from_slice(&ELF_MAGIC);
    bytes[EI_CLASS] = ELFCLASS64;
    bytes[EI_DATA] = ELFDATA2LSB;
    bytes[EI_VERSION] = EV_CURRENT as u8;
    put_u16(&mut bytes, 16, e_type);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, EV_CURRENT);
    put_u64(&mut bytes, 24, entry);
    put_u64(&mut bytes, 32, EHDR_SIZE as u64);
    put_u16(&mut bytes, 52, EHDR_SIZE as u16);
    put_u16(&mut bytes, 54, PHDR_SIZE as u16);
    put_u16(&mut bytes, 56, segments.len() as u16);

    for (index, phase) in segments.iter().enumerate() {
        let at = EHDR_SIZE + index * PHDR_SIZE;
        put_u32(&mut bytes, at, phase.kind);
        put_u32(&mut bytes, at + 4, phase.flags);
        put_u64(&mut bytes, at + 8, phase.offset);
        put_u64(&mut bytes, at + 16, phase.vaddr);
        put_u64(&mut bytes, at + 24, phase.vaddr);
        put_u64(&mut bytes, at + 32, phase.filesz);
        put_u64(&mut bytes, at + 40, phase.memsz);
        put_u64(&mut bytes, at + 48, 0x1000);
    }
    bytes
}

/// Build a synthetic `ET_DYN` static PIE without `PT_INTERP`.
///
/// It mirrors the layout class of `/usr/bin/ldconfig`: a readable first
/// `PT_LOAD` covering the ELF header and program-header table, separate RX and
/// RO load segments, an RW load with a `.bss` tail, `PT_GNU_RELRO` over the
/// start of the writable segment and a non-executable `PT_GNU_STACK`. The
/// entry point is the start of the RX segment at `0x1000`.
pub fn static_pie_image() -> Vec<u8> {
    let mut bytes = build_image(
        ET_DYN,
        RX_OFFSET as u64,
        &[
            segment(PT_LOAD, PF_R, 0, 0, 0x400),
            segment(
                PT_LOAD,
                PF_R | PF_X,
                RX_OFFSET as u64,
                RX_OFFSET as u64,
                0x200,
            ),
            segment(PT_LOAD, PF_R, 0x2000, 0x2000, 0x100),
            Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_W,
                offset: RW_OFFSET as u64,
                vaddr: RW_VADDR as u64,
                filesz: 0x100,
                memsz: 0x300,
            },
            segment(PT_GNU_RELRO, PF_R, RW_OFFSET as u64, RW_VADDR as u64, 0x80),
            segment(PT_GNU_STACK, PF_R | PF_W, 0, 0, 0),
        ],
        0x4000,
    );
    bytes[RX_OFFSET..RX_OFFSET + RX_MARKER.len()].copy_from_slice(&RX_MARKER);
    bytes[RW_OFFSET..RW_OFFSET + RW_MARKER.len()].copy_from_slice(&RW_MARKER);
    bytes
}

/// Serializes tests that temporarily mutate the global exec hooks.
pub static TEST_HOOK_LOCK: SpinLock<()> = SpinLock::new(());

fn parse_test_image_info(header: &Elf64Header, elf: &[u8]) -> Option<ImageInfo> {
    header.validate_image(elf).ok()?;
    let kind = match header.e_type {
        ET_EXEC => ImageKind::Fixed,
        ET_DYN => ImageKind::PositionIndependent,
        _ => return None,
    };
    let mut segments = Vec::new();
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || phase.p_memsz == 0 {
            continue;
        }
        segments.push(ImageSegment {
            offset: phase.p_offset,
            file_size: phase.p_filesz,
            vaddr: phase.p_vaddr,
            mem_size: phase.p_memsz,
            permissions: SegmentPermissions {
                read: phase.is_readable(),
                write: phase.is_writable(),
                execute: phase.is_executable(),
            },
        });
    }
    let table_len = u64::from(header.e_phnum).checked_mul(PHDR_SIZE as u64)?;
    let table_end = header.e_phoff.checked_add(table_len)?;
    let mut phdr_vaddr = None;
    for index in 0..usize::from(header.e_phnum) {
        let phase = header.program_header(elf, index).ok()?;
        if !phase.is_load() || !phase.is_readable() || phase.p_memsz == 0 {
            continue;
        }
        let file_end = phase.p_offset.checked_add(phase.p_filesz)?;
        if phase.p_offset > header.e_phoff || table_end > file_end {
            continue;
        }
        let delta = header.e_phoff.checked_sub(phase.p_offset)?;
        let vaddr = phase.p_vaddr.checked_add(delta)?;
        let memory_end = phase.p_vaddr.checked_add(phase.p_memsz)?;
        if vaddr.checked_add(table_len)? > memory_end {
            continue;
        }
        phdr_vaddr = Some(vaddr);
        break;
    }
    Some(ImageInfo {
        kind,
        entry: header.e_entry,
        segments,
        interpreter: None,
        phdr_vaddr,
        phnum: u64::from(header.e_phnum),
        executable_stack: false,
    })
}

/// Parse a synthetic image into neutral [`ImageInfo`] using the neutral ELF
/// parser (test-only adapter).
pub fn parsed_image(image: &[u8]) -> Option<ImageInfo> {
    if image.len() < 4 || image[..4] != ELF_MAGIC {
        return None;
    }
    let header = Elf64Header::parse(image).ok()?;
    parse_test_image_info(&header, image)
}

fn test_parse_image(data: &[u8]) -> KernelResult<Option<ImageInfo>> {
    if data.len() < 4 || data[..4] != ELF_MAGIC {
        return Ok(None);
    }
    let header = Elf64Header::parse(data).map_err(|_| KernelError::ExecFormatError)?;
    parse_test_image_info(&header, data)
        .map(Some)
        .ok_or(KernelError::ExecFormatError)
}

fn test_required_prefix(
    prefix: &[u8],
    file_size: u64,
    max_bytes: u64,
) -> KernelResult<Option<u64>> {
    if prefix.len() < 4 || prefix[..4] != ELF_MAGIC {
        return Ok(None);
    }
    let header = Elf64Header::parse(prefix).map_err(|_| KernelError::ExecFormatError)?;
    header
        .validate()
        .map_err(|_| KernelError::ExecFormatError)?;
    let table_size = u64::from(header.e_phnum)
        .checked_mul(PHDR_SIZE as u64)
        .ok_or(KernelError::ExecFormatError)?;
    let table_end = header
        .e_phoff
        .checked_add(table_size)
        .ok_or(KernelError::ExecFormatError)?;
    if table_end > file_size || table_end > max_bytes || table_end > prefix.len() as u64 {
        return Err(KernelError::ExecFormatError);
    }
    let mut needed = table_end.max(EHDR_SIZE as u64);
    for index in 0..usize::from(header.e_phnum) {
        let phase = header
            .program_header(prefix, index)
            .map_err(|_| KernelError::ExecFormatError)?;
        if phase.p_filesz == 0 {
            continue;
        }
        let end = phase
            .p_offset
            .checked_add(phase.p_filesz)
            .ok_or(KernelError::ExecFormatError)?;
        if end > file_size || end > max_bytes {
            return Err(KernelError::ExecFormatError);
        }
        needed = needed.max(end);
    }
    Ok(Some(needed))
}

fn fill_static(input: &AuxvInput, out: &mut [AuxvPair]) {
    if let Some(pair) = out.first_mut() {
        *pair = AuxvPair {
            tag: 0,
            value: input.entry,
        };
    }
}

fn fill_dynamic(input: &AuxvInput, out: &mut [AuxvPair]) {
    if out.len() >= 2 {
        out[0] = AuxvPair {
            tag: 1,
            value: input.phdr,
        };
        out[1] = AuxvPair { tag: 0, value: 0 };
    }
}

fn test_auxv_profile(kind: StackKind) -> Option<AuxvProfile> {
    match kind {
        StackKind::Static => Some(AuxvProfile {
            pairs: 1,
            fill: fill_static,
        }),
        StackKind::Dynamic => Some(AuxvProfile {
            pairs: 2,
            fill: fill_dynamic,
        }),
    }
}

/// Install neutral fake image-format and auxv-profile hooks for host tests.
pub fn install_image_hooks() {
    crate::exec::image::set_image_format_hook(ImageFormat {
        parse: test_parse_image,
        required_prefix: test_required_prefix,
    });
    crate::exec::stack::set_auxv_profile_hook(test_auxv_profile);
}

/// Clear every exec hook installed by [`install_image_hooks`] and scripts.
pub fn clear_exec_hooks() {
    crate::exec::image::clear_image_format_hook();
    crate::exec::stack::clear_auxv_profile_hook();
    crate::exec::clear_script_invocation_hook();
}
