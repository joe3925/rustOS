use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use kernel_api::kernel_types::dma::DmaDeviceHandle;
use kernel_api::kernel_types::pci::{Bar, BarKind, EcamSegment, MsixInfo, PciConfigAddress, PciCapabilities, PciConfigWidth, PciBusResources};
use kernel_api::memory::{KernelMapping, PhysAddr, VirtAddr, map_mmio_region};
use kernel_api::pci::PciConfig;
use kernel_api::error::KernelError;
use kernel_api::status::PageMapError;
use spin::{Mutex, Once};
use crate::interrupts::InterruptAllocation;
#[cfg(not(target_arch = "aarch64"))]
use core::ptr::{read_volatile, write_volatile};
#[cfg(target_arch = "aarch64")]
use core::arch::asm;

#[repr(C)]
pub struct DevExt {
    pub resources: Once<PciBusResources>,
}

#[repr(C)]
pub struct PciPdoExt {
    pub seg: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,

    pub vendor_id: u16,
    pub device_id: u16,
    pub command: u16,

    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,

    pub ss_vid: u16,
    pub ss_id: u16,

    pub irq_pin: u8,
    pub irq_line: u8,
    pub irq_gsi: Option<u16>,

    pub cfg_phys: Option<u64>,
    config: Once<PciConfig>,
    pub dma: Once<DmaDeviceHandle>,

    pub bars: [Bar; 6],

    pub msix: Option<MsixInfo>,
    pub msi: Option<u16>,
    pub interrupts: Mutex<Option<InterruptAllocation>>,
}

impl PciPdoExt {
    pub fn config(&self) -> Result<&PciConfig, KernelError> {
        self.config.try_call_once(|| PciConfig::new(
            PciConfigAddress::new(self.seg, self.bus, self.dev, self.func, 0), self.cfg_phys,
        ))
    }
}

trait ConfigAccess {
    fn read32(&self, offset: u16) -> Option<u32>;
    fn write32(&self, offset: u16, value: u32) -> Option<()>;
}

struct MappedConfig {
    base: VirtAddr,
}

impl ConfigAccess for MappedConfig {
    #[inline]
    fn read32(&self, offset: u16) -> Option<u32> {
        Some(unsafe { cfg_read32(self.base, offset) })
    }

    #[inline]
    fn write32(&self, offset: u16, value: u32) -> Option<()> {
        unsafe { cfg_write32(self.base, offset, value) };
        Some(())
    }
}

fn probe_interrupts(config: &impl ConfigAccess) -> Option<(Option<MsixInfo>, Option<u16>)> {
    let mut msix = None;
    let mut msi = None;
    for capability in PciCapabilities::new(|offset| config.read32(offset)).ok()? {
        let capability = capability.ok()?;
        let cap_ptr = capability.offset;
        let cap_header = capability.header;
        let cap_id = (cap_header & 0xff) as u8;

        if cap_id == 0x05 {
            let size = if cap_header & (1 << 23) != 0 { 14 } else { 10 };
            if cap_ptr + size <= 256 {
                msi = Some(cap_ptr);
            }
        } else if cap_id == 0x11 {
            if cap_ptr > 0xF4 {
                return None;
            }
            let msg_ctrl = (cap_header >> 16) as u16;
            let table_size = (msg_ctrl & 0x7FF) + 1;

            let table_reg = config.read32(cap_ptr + 4)?;
            let table_bar = (table_reg & 0x7) as u8;
            let table_offset = table_reg & !0x7;

            let pba_reg = config.read32(cap_ptr + 8)?;
            let pba_bar = (pba_reg & 0x7) as u8;
            let pba_offset = pba_reg & !0x7;

            msix = Some(MsixInfo {
                cap_offset: cap_ptr,
                table_bar,
                table_offset,
                table_size,
                pba_bar,
                pba_offset,
            });
        }
    }
    Some((msix, msi))
}

#[inline]
fn function_base(bus_base: VirtAddr, dev: u8, func: u8) -> VirtAddr {
    VirtAddr::new(bus_base.as_u64() + ((dev as u64) << 15) + ((func as u64) << 12))
}

#[inline(always)]
unsafe fn cfg_read32(base: VirtAddr, off: u16) -> u32 {
    let address = base.as_u64() + off as u64;

    #[cfg(target_arch = "aarch64")]
    {
        let value: u32;

        unsafe {
            asm!(
                "ldr {value:w}, [{address}]",
                value = lateout(reg) value,
                address = in(reg) address,
                options(nostack),
            );
        }

        value
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        unsafe { read_volatile(address as *const u32) }
    }
}

#[inline(always)]
unsafe fn cfg_write32(base: VirtAddr, off: u16, value: u32) {
    let address = base.as_u64() + off as u64;

    #[cfg(target_arch = "aarch64")]
    {
        unsafe {
            asm!(
                "str {value:w}, [{address}]",
                value = in(reg) value,
                address = in(reg) address,
                options(nostack),
            );
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        unsafe {
            write_volatile(address as *mut u32, value);
        }
    }
}

#[inline]
pub fn map_ecam_bus(seg: &EcamSegment, bus: u8) -> Result<KernelMapping, PageMapError> {
    let pa = PhysAddr::new(seg.base + ((bus as u64) << 20));
    let sz = 1u64 << 20;
    map_mmio_region(pa, sz)
}

pub fn map_ecam_segment_range(seg: &EcamSegment) -> Result<KernelMapping, PageMapError> {
    let start = seg.start_bus as u64;
    let end = seg.end_bus as u64;
    if end < start {
        return Err(PageMapError::TranslationFailed);
    }
    let bus_count = (end - start) + 1;
    let sz = bus_count << 20;

    let pa = PhysAddr::new(seg.base + (start << 20));
    map_mmio_region(pa, sz)
}

#[inline]
pub fn ecam_bus_base_from_segment(
    mapping: &KernelMapping,
    start_bus: u8,
    bus: u8,
) -> VirtAddr {
    let delta = (bus.wrapping_sub(start_bus)) as u64;
    VirtAddr::new(mapping.address().as_u64() + (delta << 20))
}

fn probe_function_with(
    config: &impl ConfigAccess,
    seg: u16,
    bus: u8,
    dev: u8,
    func: u8,
    cfg_phys: Option<u64>,
) -> Option<PciPdoExt> {
    let did_vid = config.read32(0x00)?;
    let vendor = did_vid & 0xFFFF;
    if vendor == 0xFFFF {
        return None;
    }

    let device_id = ((did_vid >> 16) & 0xFFFF) as u16;
    let vendor_id = (did_vid & 0xFFFF) as u16;
    let command = (config.read32(0x04)? & 0xFFFF) as u16;

    let class_rev = config.read32(0x08)?;
    let revision = (class_rev & 0xFF) as u8;
    let prog_if = ((class_rev >> 8) & 0xFF) as u8;
    let subclass = ((class_rev >> 16) & 0xFF) as u8;
    let class = ((class_rev >> 24) & 0xFF) as u8;

    let hdr_type = ((config.read32(0x0C)? >> 16) & 0xFF) as u8;
    let hdr_kind = hdr_type & 0x7F;

    let (ss_vid, ss_id) = if hdr_kind == 0x00 {
        let ss = config.read32(0x2C)?;
        ((ss & 0xFFFF) as u16, ((ss >> 16) & 0xFFFF) as u16)
    } else {
        (0, 0)
    };

    let intr = config.read32(0x3C)?;
    let irq_line = (intr & 0xFF) as u8;
    let irq_pin = ((intr >> 8) & 0xFF) as u8;

    let mut bars = [Bar::default(); 6];
    let max_bars = if hdr_kind == 0x00 {
        6
    } else if hdr_kind == 0x01 {
        2
    } else {
        0
    };

    let mut i = 0;
    while i < max_bars {
        let off = 0x10 + (i as u16) * 4;
        let orig = config.read32(off)?;
        if orig == 0 {
            i += 1;
            continue;
        }

        if (orig & 0x1) == 0x1 {
            let base = (orig & 0xFFFFFFFC) as u64;
            config.write32(off, 0xFFFF_FFFF)?;
            let sz_mask = config.read32(off)? & 0xFFFFFFFC;
            config.write32(off, orig)?;
            let size = ((!sz_mask).wrapping_add(1)) as u64;

            bars[i] = Bar {
                kind: BarKind::Io,
                base,
                size,
                prefetch: false,
            };
            i += 1;
        } else {
            let prefetch = (orig & (1 << 3)) != 0;
            let mem_type = (orig >> 1) & 0x3;

            match mem_type {
                0b00 => {
                    let base = (orig & 0xFFFF_FFF0) as u64;
                    config.write32(off, 0xFFFF_FFF0)?;
                    let mask = config.read32(off)? & 0xFFFF_FFF0;
                    config.write32(off, orig)?;
                    let size = ((!mask).wrapping_add(1)) as u64;

                    bars[i] = Bar {
                        kind: BarKind::Mem32,
                        base,
                        size,
                        prefetch,
                    };
                    i += 1;
                }
                0b10 => {
                    let orig_hi = config.read32(off + 4)?;
                    let base = ((orig_hi as u64) << 32) | ((orig as u64) & 0xFFFF_FFF0);

                    config.write32(off, 0xFFFF_FFF0)?;
                    config.write32(off + 4, 0xFFFF_FFFF)?;
                    let mask_lo = config.read32(off)? & 0xFFFF_FFF0;
                    let mask_hi = config.read32(off + 4)?;
                    config.write32(off, orig)?;
                    config.write32(off + 4, orig_hi)?;
                    let mask = ((mask_hi as u64) << 32) | (mask_lo as u64);
                    let size = ((!mask).wrapping_add(1)) as u64;

                    bars[i] = Bar {
                        kind: BarKind::Mem64,
                        base,
                        size,
                        prefetch,
                    };
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }
    }

    let (msix, msi) = probe_interrupts(config).unwrap_or_default();

    Some(PciPdoExt {
        seg,
        bus,
        dev,
        func,
        vendor_id,
        device_id,
        command,
        class,
        subclass,
        prog_if,
        revision,
        ss_vid,
        ss_id,
        irq_pin,
        irq_line,
        irq_gsi: None,
        cfg_phys,
        config: Once::new(),
        dma: Once::new(),
        bars,
        msix,
        msi,
        interrupts: Mutex::new(None),
    })
}

pub(crate) unsafe fn scan_ecam_bus_mapped(
    seg: &EcamSegment,
    bus: u8,
    bus_base: VirtAddr,
) -> Vec<PciPdoExt> {
    scan_bus(
        |dev, func| MappedConfig { base: function_base(bus_base, dev, func) },
        seg.seg,
        bus,
        |dev, func| Some(seg.config_space_phys_addr(bus, dev, func, 0)),
    )
}

fn scan_bus<C: ConfigAccess>(
    config_for: impl Fn(u8, u8) -> C,
    segment: u16,
    bus: u8,
    physical_for: impl Fn(u8, u8) -> Option<u64>,
) -> Vec<PciPdoExt> {
    let mut out = Vec::new();
    for dev in 0..32 {
        let first = config_for(dev, 0);
        let Some(vendor) = first.read32(0) else { continue; };
        if vendor & 0xffff == 0xffff { continue; }
        let Some(header) = first.read32(0x0c) else { continue; };
        let functions = if header & (0x80 << 16) != 0 { 8 } else { 1 };
        for func in 0..functions {
            if let Some(device) = probe_function_with(
                &config_for(dev, func), segment, bus, dev, func, physical_for(dev, func),
            ) {
                out.push(device);
            }
        }
    }
    out
}

#[inline]
pub fn hwids_for(
    p: &PciPdoExt,
) -> (
    Vec<String>,
    Vec<String>,
    String,
) {
    let ven = p.vendor_id as u32;
    let dev = p.device_id as u32;
    let rev = p.revision as u32;
    let ss = ((p.ss_id as u32) << 16) | (p.ss_vid as u32);
    let cc_full = format!("{:02X}{:02X}{:02X}", p.class, p.subclass, p.prog_if);
    let cc_nopi = format!("{:02X}{:02X}00", p.class, p.subclass);

    let hardware = vec![
        format!("PCI\\VEN_{ven:04X}&DEV_{dev:04X}&SUBSYS_{ss:08X}&REV_{rev:02X}"),
        format!("PCI\\VEN_{ven:04X}&DEV_{dev:04X}&SUBSYS_{ss:08X}"),
        format!("PCI\\VEN_{ven:04X}&DEV_{dev:04X}&REV_{rev:02X}"),
        format!("PCI\\VEN_{ven:04X}&DEV_{dev:04X}"),
    ];
    let compatible = vec![
        format!("PCI\\VEN_{ven:04X}&DEV_{dev:04X}&CC_{cc_full}"),
        format!("PCI\\VEN_{ven:04X}&DEV_{dev:04X}&CC_{cc_nopi}"),
        format!("PCI\\CC_{cc_full}"),
        format!("PCI\\CC_{cc_nopi}"),
    ];

    let class_tag = format!("CC_{}", &cc_nopi);

    (hardware, compatible, class_tag)
}

#[inline]
pub fn instance_path_for(p: &PciPdoExt) -> String {
    format!(
        "PCI\\SEG_{:04X}&BUS_{:02X}&DEV_{:02X}&FUNC_{:02X}",
        p.seg,
        p.bus,
        p.dev,
        p.func
    )
}

#[inline]
pub fn name_for(p: &PciPdoExt) -> String {
    format!("PCI_{}_{}_{}", p.bus, p.dev, p.func)
}

impl ConfigAccess for PciConfig {
    fn read32(&self, offset: u16) -> Option<u32> {
        self.read(offset, PciConfigWidth::Dword).ok()
    }

    fn write32(&self, offset: u16, value: u32) -> Option<()> {
        self.write(offset, PciConfigWidth::Dword, value).ok()
    }
}

pub fn scan_platform_bus(segment: u16, bus: u8) -> Vec<PciPdoExt> {
    scan_bus(
        |dev, func| PciConfig::new(PciConfigAddress::new(segment, bus, dev, func, 0), None)
            .expect("valid PCI function"),
        segment, bus, |_, _| None,
    )
}
