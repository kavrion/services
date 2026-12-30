//! VT-d DMA remapping and interrupt-remapping bring-up.
//!
//! The ACPI inventory keeps the DRHD register bases. This module maps each
//! unit, builds an identity second-level domain covering the UEFI memory map,
//! enables translation, and leaves the unit programmed for the lifetime of the
//! kernel. DMA-capable devices are therefore translated even though the
//! kernel does not yet isolate their DMA ranges.
//!
//! When a unit advertises `ECAP.IR` (QEMU with `intel-iommu,intremap=on`),
//! the e1000e source also gets a private context domain and an interrupt
//! remapping table entry, and MSI-X is programmed with the remappable handle
//! format. Without `intremap=on`, `ECAP.IR` is zero and the whole path stays
//! off, so the normal direct-MSI boot is unchanged. NVMe and xHCI keep their
//! current polling/direct-MSI behaviour; interrupt remapping for them is
//! pending.
//!
//! Device domains: the e1000e, NVMe and xHCI BDFs found on PCI bus 0 get
//! separate VT-d domain IDs and context entries while the rest of the bus
//! stays on the passthrough domain. Their second-level tables are still full
//! identity maps, so per-device DMA range isolation is pending; today this
//! only separates the context entries and domain IDs.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kernel_boot::{MemoryKind, MemoryRegion};
use kernel_core::console::Console;
use kernel_core::mem::{Frame, PhysAddr};
use kernel_core::mmio::MmioRegion;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult, PhysRange};
use kernel_drivers::e1000e::pci_ids;
use kernel_drivers::pci::{PciClass, PciEnumerator, PciScanConfig};
use kernel_drivers::vtd::{self, HandleTable, IrtEntry, VtdMemory};

use crate::console::KernelConsole;
use crate::mmio_mapper::ActivePageTablesMapper;

/// Page size used by the second-level tables.
const PAGE_SIZE: u64 = 4096;
/// Register window mapped for one remapping unit.
const IOMMU_MMIO_LEN: u64 = 0x1000;
/// MSI vector used by the e1000e (first vector of the kernel MSI window).
const E1000E_MSI_VECTOR: u8 = kernel_core::arch::x86_64::msi::MSI_VECTOR_BASE;
/// Interrupt-remapping table size advertised through `IRTA`.
const IRT_ENTRIES: usize = 32;
/// Upper bound of interrupt handles the kernel can allocate.
const MAX_INTERRUPT_HANDLES: usize = 64;
/// PCI class base: mass storage.
const PCI_CLASS_STORAGE: u8 = 0x01;
/// PCI subclass: NVM express.
const PCI_CLASS_NVM: u8 = 0x08;
/// PCI programming interface: NVMe.
const PCI_CLASS_NVME_INTERFACE: u8 = 0x02;
/// PCI class base: serial bus controller.
const PCI_CLASS_SERIAL_BUS: u8 = 0x0c;
/// PCI subclass: USB controller.
const PCI_CLASS_USB: u8 = 0x03;
/// PCI programming interface: xHCI.
const PCI_CLASS_USB3_INTERFACE: u8 = 0x30;

/// Remapping state exported to the e1000e adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptRoute {
    pub handle: u16,
    pub vector: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveInterruptRoute {
    sid: u16,
    route: InterruptRoute,
}

/// Source ID currently remapped through VT-d, if any.
static INTERRUPT_ROUTE: SpinLock<Option<ActiveInterruptRoute>> = SpinLock::new(None);
/// Bounded IRTE handle allocator shared by all remapping units.
static INTERRUPT_HANDLE_TABLE: SpinLock<HandleTable<MAX_INTERRUPT_HANDLES>> =
    SpinLock::new(HandleTable::new());

/// One active remapping unit kept for runtime fault polling and strict
/// per-device domain replacement.
struct IommuUnit {
    regs: MmioRegion,
    info: vtd::VtdInfo,
    unit: usize,
    active: vtd::IommuDomain,
    next_domain: u16,
}

/// Programmed remapping units. Empty when no DMAR table is present.
static UNITS: SpinLock<Vec<IommuUnit>> = SpinLock::new(Vec::new());
/// Lock-free presence flag for the common no-IOMMU path.
static HAS_IOMMU: AtomicBool = AtomicBool::new(false);
/// Throttles fault-record MMIO polling from the timer path.
static FAULT_POLL_TICKS: AtomicUsize = AtomicUsize::new(0);
/// Poll remapping-unit fault registers every N timer ticks.
const FAULT_POLL_INTERVAL: usize = 16;

/// Interrupt-remapping route for `sid`, or `None` when direct MSI is in use.
pub fn interrupt_route(sid: u16) -> Option<InterruptRoute> {
    match *INTERRUPT_ROUTE.lock() {
        Some(active) if active.sid == sid => Some(active.route),
        _ => None,
    }
}

/// Physical-memory backend for the VT-d table builder.
struct FrameMemory;

impl VtdMemory for FrameMemory {
    fn alloc_zeroed_page(&mut self) -> KernelResult<PhysAddr> {
        let frame =
            crate::init::with_frames(|frames| frames.alloc_frame()).ok_or(KernelError::NoMemory)?;
        let start = frame.start();
        if start.get() == 0 {
            return Err(KernelError::NoMemory);
        }
        kernel_core::phys::zero_identity(start.get(), 4096)?;
        Ok(start)
    }

    fn free_page(&mut self, phys: PhysAddr) -> KernelResult<()> {
        if phys.get() == 0 || phys.get() & (PAGE_SIZE - 1) != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let frame = Frame::from_number(phys.get() / PAGE_SIZE);
        crate::init::with_frames(|frames| frames.free_frame(frame));
        Ok(())
    }

    fn write(&mut self, phys: PhysAddr, data: &[u8]) -> KernelResult<()> {
        kernel_core::phys::write_identity(phys.get(), data)
    }

    fn read(&self, phys: PhysAddr, out: &mut [u8]) -> KernelResult<()> {
        kernel_core::phys::read_identity(phys.get(), out)
    }
}

/// PCI device classes that get a private VT-d context domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceKind {
    E1000e,
    Nvme,
    Xhci,
}

impl DeviceKind {
    const ALL: [Self; 3] = [Self::E1000e, Self::Nvme, Self::Xhci];

    fn matches(self, vendor: u16, device: u16, class: PciClass) -> bool {
        match self {
            Self::E1000e => pci_ids::is_supported(vendor, device),
            Self::Nvme => {
                class.base == PCI_CLASS_STORAGE
                    && class.subclass == PCI_CLASS_NVM
                    && class.interface == PCI_CLASS_NVME_INTERFACE
            }
            Self::Xhci => {
                class.base == PCI_CLASS_SERIAL_BUS
                    && class.subclass == PCI_CLASS_USB
                    && class.interface == PCI_CLASS_USB3_INTERFACE
            }
        }
    }
}

/// Program every DRHD with a passthrough domain, private device domains and,
/// when the hardware advertises it, interrupt remapping for the e1000e.
pub fn init(regions: &[MemoryRegion], console: &KernelConsole) {
    let Some(platform) = crate::acpi::platform() else {
        return;
    };
    if platform.dmar_count == 0 {
        return;
    }
    console.write_str("kernel: iommu rmrr=");
    console.write_u64(platform.dmar_rmrr as u64);
    console.write_str(" atsr=");
    console.write_u64(platform.dmar_atsr as u64);
    console.write_str("\n");
    let ranges = identity_ranges(regions);
    if ranges.is_empty() {
        console.write_str("kernel: iommu remap error no-ranges\n");
        return;
    }

    let mut mapper = match ActivePageTablesMapper::new() {
        Ok(mapper) => mapper,
        Err(error) => {
            log_error(console, crate::acpi::error_tag(error), 0);
            return;
        }
    };
    let targets = crate::acpi::with_pci_config(find_target_devices);
    let e1000e_sid = targets
        .iter()
        .find(|(_, kind)| *kind == DeviceKind::E1000e)
        .map(|(sid, _)| *sid);
    let mut ir_handle: Option<u16> = None;
    let mut programmed = 0usize;
    for (index, &base) in platform.dmar_bases[..platform.dmar_count]
        .iter()
        .enumerate()
    {
        let mut regs = match MmioRegion::map(&mut mapper, PhysAddr::new(base), IOMMU_MMIO_LEN) {
            Ok(region) => region,
            Err(error) => {
                log_error(console, crate::acpi::error_tag(error), index);
                continue;
            }
        };
        let info = match vtd::VtdInfo::probe(&regs) {
            Ok(info) => info,
            Err(error) => {
                log_error(console, crate::acpi::error_tag(error), index);
                continue;
            }
        };
        log_info(console, &info, ranges.len());
        match vtd::program_passthrough(&mut regs, &mut FrameMemory, &ranges) {
            Ok(domain) => {
                let faults = vtd::fault_count(&regs).unwrap_or(0);
                console.write_str("kernel: iommu remap ok unit=");
                console.write_u64(index as u64);
                console.write_str(" domain=");
                console.write_u64(u64::from(domain.domain_id().get()));
                console.write_str(" ranges=");
                console.write_u64(ranges.len() as u64);
                console.write_str(" faults=");
                console.write_u64(u64::from(faults));
                console.write_str("\n");
                programmed += 1;

                let devices = program_device_domains(
                    console, &mut regs, &domain, &ranges, &info, &targets, index,
                );
                console.write_str("kernel: iommu domains=");
                console.write_u64(devices as u64);
                console.write_str(" unit=");
                console.write_u64(index as u64);
                console.write_str("\n");

                if info.supports_ir() && info.caching_mode() {
                    program_interrupt_remapping(
                        console,
                        &mut regs,
                        &info,
                        index,
                        e1000e_sid,
                        &mut ir_handle,
                    );
                }
                let next_domain = u16::try_from(targets.len().saturating_add(1)).unwrap_or(1);
                UNITS.lock().push(IommuUnit {
                    regs,
                    info,
                    unit: index,
                    active: domain,
                    next_domain,
                });
                HAS_IOMMU.store(true, Ordering::Release);
            }
            Err(error) => {
                log_error(console, crate::acpi::error_tag(error), index);
                let _ = vtd::disable(&mut regs);
            }
        }
    }
    if programmed == 0 {
        console.write_str("kernel: iommu remap error no-unit\n");
    }
}

/// Create and install one identity context domain per supported device.
fn program_device_domains(
    console: &KernelConsole,
    regs: &mut MmioRegion,
    active: &vtd::IommuDomain,
    ranges: &[PhysRange],
    info: &vtd::VtdInfo,
    targets: &[(u16, DeviceKind)],
    unit: usize,
) -> usize {
    let mut devices = 0usize;
    for (offset, &(sid, kind)) in targets.iter().enumerate() {
        let Ok(id) = u16::try_from(offset + 1) else {
            continue;
        };
        let id = vtd::DomainId::new(id);
        let result = vtd::IommuDomain::identity_for_sid(&mut FrameMemory, id, ranges, info, sid)
            .and_then(|device| {
                vtd::program_device_domain(
                    &mut FrameMemory,
                    active,
                    &device,
                    core::slice::from_ref(&sid),
                )
                // The device domain owns no drop glue: its tables stay allocated
                // for the lifetime of the kernel, just like the passthrough ones.
            });
        match result {
            Ok(()) => {
                devices += 1;
                console.write_str("kernel: iommu domain ok unit=");
                console.write_u64(unit as u64);
                console.write_str(" sid=");
                console.write_hex(u64::from(sid));
                console.write_str(" id=");
                console.write_u64(u64::from(id.get()));
                console.write_str(kind_name(kind));
                console.write_str("\n");
            }
            Err(error) => {
                console.write_str("kernel: iommu domain error ");
                console.write_str(crate::acpi::error_tag(error));
                console.write_str(" unit=");
                console.write_u64(unit as u64);
                console.write_str(" sid=");
                console.write_hex(u64::from(sid));
                console.write_str("\n");
            }
        }
    }
    if devices > 0
        && let Err(error) = vtd::invalidate_context_cache_global(regs)
    {
        console.write_str("kernel: iommu domain cache error ");
        console.write_str(crate::acpi::error_tag(error));
        console.write_str(" unit=");
        console.write_u64(unit as u64);
        console.write_str("\n");
    }
    devices
}

const fn kind_name(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::E1000e => " dev=e1000e",
        DeviceKind::Nvme => " dev=nvme",
        DeviceKind::Xhci => " dev=xhci",
    }
}

/// Build the IRT, program the e1000e IRTE, enable IR and publish the route.
fn program_interrupt_remapping(
    console: &KernelConsole,
    regs: &mut MmioRegion,
    info: &vtd::VtdInfo,
    unit: usize,
    e1000e_sid: Option<u16>,
    ir_handle: &mut Option<u16>,
) {
    let Some(sid) = e1000e_sid else {
        console.write_str("kernel: iommu ir skip reason=no-e1000e unit=");
        console.write_u64(unit as u64);
        console.write_str("\n");
        return;
    };
    let handle = match *ir_handle {
        Some(handle) => handle,
        None => match INTERRUPT_HANDLE_TABLE.lock().allocate_handle() {
            Some(handle) => {
                *ir_handle = Some(handle);
                handle
            }
            None => {
                console.write_str("kernel: iommu ir error no-handle unit=");
                console.write_u64(unit as u64);
                console.write_str("\n");
                return;
            }
        },
    };
    match enable_interrupt_remapping(regs, info, sid, handle) {
        Ok(()) => {
            *INTERRUPT_ROUTE.lock() = Some(ActiveInterruptRoute {
                sid,
                route: InterruptRoute {
                    handle,
                    vector: E1000E_MSI_VECTOR,
                },
            });
            console.write_str("kernel: iommu ir ok unit=");
            console.write_u64(unit as u64);
            console.write_str(" handle=");
            console.write_u64(u64::from(handle));
            console.write_str(" vector=");
            console.write_hex(u64::from(E1000E_MSI_VECTOR));
            console.write_str(" sid=");
            console.write_hex(u64::from(sid));
            console.write_str("\n");
        }
        Err(error) => {
            if INTERRUPT_ROUTE.lock().is_none() {
                let _ = INTERRUPT_HANDLE_TABLE.lock().free_handle(handle);
                *ir_handle = None;
            }
            console.write_str("kernel: iommu ir error ");
            console.write_str(crate::acpi::error_tag(error));
            console.write_str(" unit=");
            console.write_u64(unit as u64);
            console.write_str("\n");
        }
    }
}

fn enable_interrupt_remapping(
    regs: &mut MmioRegion,
    info: &vtd::VtdInfo,
    sid: u16,
    handle: u16,
) -> KernelResult<()> {
    let apic_base = kernel_core::arch::x86_64::timer::apic_base();
    let apic_id = kernel_core::arch::x86_64::apic::LocalApic::new(apic_base).id() as u8;
    let irta = FrameMemory.alloc_zeroed_page()?;
    let entry = IrtEntry::for_msi(sid, E1000E_MSI_VECTOR, apic_id);
    let result = vtd::write_irt_entry(
        &mut FrameMemory,
        irta,
        IRT_ENTRIES,
        usize::from(handle),
        entry,
    )
    .and_then(|()| vtd::enable_interrupt_remapping(regs, info, irta, IRT_ENTRIES));
    if let Err(error) = result {
        let _ = vtd::disable_interrupt_remapping(regs);
        let _ = FrameMemory.free_page(irta);
        return Err(error);
    }
    Ok(())
}

/// Drain and log pending VT-d fault records on every programmed unit.
///
/// Called from the timer path (throttled) and after domain programming. A
/// fault record reports the source ID, reason and faulting page address before
/// the record is cleared so new faults can be queued.
pub fn poll_faults() {
    if !HAS_IOMMU.load(Ordering::Acquire) {
        return;
    }
    let tick = FAULT_POLL_TICKS.fetch_add(1, Ordering::Relaxed);
    if !tick.is_multiple_of(FAULT_POLL_INTERVAL) {
        return;
    }
    let mut units = UNITS.lock();
    for unit in units.iter_mut() {
        drain_unit_faults(unit);
    }
}

fn drain_unit_faults(unit: &mut IommuUnit) {
    for _ in 0..8 {
        let count = match vtd::fault_count(&unit.regs) {
            Ok(count) => count,
            Err(_) => return,
        };
        if count == 0 {
            return;
        }
        if let Ok(Some(fault)) = vtd::read_fault(&unit.regs, &unit.info) {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: iommu fault unit=");
            console.write_u64(unit.unit as u64);
            console.write_str(" sid=");
            console.write_hex(u64::from(fault.source_id()));
            console.write_str(" reason=");
            console.write_hex(u64::from(fault.reason()));
            console.write_str(" addr=");
            console.write_hex(fault.page_address().get());
            console.write_str("\n");
        }
        if vtd::clear_faults(&mut unit.regs).is_err() {
            return;
        }
    }
}

/// Replace a device's identity VT-d domain with a strict DMA window.
///
/// When no remapping unit is present this only validates the arguments and
/// returns `Ok(())`. With an active IOMMU it installs a fresh private domain
/// whose second-level table maps only `[phys, phys + len)` for `sid`,
/// invalidates the context cache and fails if the restricted domain cannot be
/// programmed. Callers must invoke this before enabling bus-master DMA so the
/// device can never fall back to a full-RAM identity domain.
pub fn restrict_device_dma(sid: u16, phys: u64, len: u64) -> KernelResult<()> {
    restrict_device_dma_areas(sid, &[(phys, len)])
}

/// Replace a device's identity VT-d domain with strict DMA windows.
///
/// `areas` lists `(physical_address, length)` DMA regions owned by the
/// device. With an active IOMMU every range is mapped in a fresh private
/// domain and the context cache is invalidated; without an IOMMU this only
/// validates the arguments and returns `Ok(())`.
pub fn restrict_device_dma_areas(sid: u16, areas: &[(u64, u64)]) -> KernelResult<()> {
    if areas.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut ranges = Vec::with_capacity(areas.len());
    for &(phys, len) in areas {
        if phys == 0 || len == 0 {
            return Err(KernelError::InvalidArgument);
        }
        let start = phys & !(PAGE_SIZE - 1);
        let end = phys
            .checked_add(len)
            .ok_or(KernelError::InvalidArgument)?
            .checked_add(PAGE_SIZE - 1)
            .ok_or(KernelError::InvalidArgument)?
            & !(PAGE_SIZE - 1);
        if end <= start {
            return Err(KernelError::InvalidArgument);
        }
        ranges.push(PhysRange::new(start, end - start));
    }
    ranges.sort_by_key(|range| range.start);
    if !HAS_IOMMU.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut units = UNITS.lock();
    if units.is_empty() {
        return Err(KernelError::NotFound);
    }
    let mut programmed = 0usize;
    for unit in units.iter_mut() {
        let id = vtd::DomainId::new(unit.next_domain);
        if unit.info.validate_domain(id).is_err() {
            return Err(KernelError::NoMemory);
        }
        let device =
            vtd::IommuDomain::identity_for_sid(&mut FrameMemory, id, &ranges, &unit.info, sid)?;
        match vtd::program_device_domain(
            &mut FrameMemory,
            &unit.active,
            &device,
            core::slice::from_ref(&sid),
        ) {
            Ok(()) => {
                if let Err(error) = vtd::invalidate_context_cache_global(&mut unit.regs) {
                    let _ = device.teardown(&mut FrameMemory);
                    return Err(error);
                }
                unit.next_domain = unit
                    .next_domain
                    .checked_add(1)
                    .ok_or(KernelError::NoMemory)?;
                programmed += 1;
            }
            Err(error) => {
                let _ = device.teardown(&mut FrameMemory);
                return Err(error);
            }
        }
    }
    if programmed == 0 {
        return Err(KernelError::NotFound);
    }
    let console = &crate::console::EARLY_CONSOLE;
    console.write_str("kernel: iommu dma restricted sid=");
    console.write_hex(u64::from(sid));
    console.write_str(" ranges=");
    console.write_u64(ranges.len() as u64);
    console.write_str(" base=");
    console.write_hex(ranges[0].start);
    console.write_str(" len=");
    console.write_u64(ranges[0].len);
    console.write_str("\n");
    Ok(())
}

fn log_info(console: &KernelConsole, info: &vtd::VtdInfo, ranges: usize) {
    console.write_str("kernel: iommu info ver=");
    console.write_hex(u64::from(info.version()));
    console.write_str(" sagaw=");
    console.write_hex(u64::from(info.sagaw()));
    console.write_str(" cap=");
    console.write_hex(info.cap());
    console.write_str(" ecap=");
    console.write_hex(info.ecap());
    console.write_str(" mgaw=");
    console.write_u64(u64::from(info.mgaw()));
    console.write_str(" nd=");
    console.write_u64(u64::from(info.nd()));
    console.write_str(" ranges=");
    console.write_u64(ranges as u64);
    console.write_str("\n");
}

fn log_error(console: &KernelConsole, tag: &str, index: usize) {
    console.write_str("kernel: iommu remap error ");
    console.write_str(tag);
    console.write_str(" unit=");
    console.write_u64(index as u64);
    console.write_str("\n");
}

/// Enumerate the PCI hierarchy for devices that receive private domains.
fn find_target_devices(config: &mut crate::acpi::PciAccess) -> Vec<(u16, DeviceKind)> {
    let mut targets = Vec::new();
    let Ok(inventory) = PciEnumerator::new(PciScanConfig::full()).scan(config) else {
        return targets;
    };
    for device in inventory.iter() {
        for kind in DeviceKind::ALL {
            if kind.matches(device.vendor, device.device, device.class) {
                targets.push((device.address.bdf(), kind));
                break;
            }
        }
    }
    targets
}

fn identity_ranges(regions: &[MemoryRegion]) -> Vec<PhysRange> {
    let mut ranges = Vec::new();
    for region in regions {
        if matches!(
            region.kind,
            MemoryKind::Unusable
                | MemoryKind::Mmio
                | MemoryKind::MmioPortSpace
                | MemoryKind::Reserved
        ) {
            continue;
        }
        let start = (region.start + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let end = region.start.saturating_add(region.len) & !(PAGE_SIZE - 1);
        if end <= start {
            continue;
        }
        ranges.push(PhysRange::new(start, end - start));
    }
    ranges.sort_by_key(|range| range.start);
    let mut merged: Vec<PhysRange> = Vec::new();
    for range in ranges {
        if let Some(last) = merged.last_mut() {
            let last_end = last.start.saturating_add(last.len);
            if range.start <= last_end {
                let end = range.start.saturating_add(range.len).max(last_end);
                last.len = end.saturating_sub(last.start);
                continue;
            }
        }
        merged.push(range);
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restrict_device_dma_validates_bounds_and_is_noop_without_iommu() {
        assert_eq!(
            restrict_device_dma(0x0010, 0, 0x1000),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            restrict_device_dma(0x0010, 0x1000, 0),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(restrict_device_dma(0x0010, 0x1000, 0x1000), Ok(()));
    }
}
