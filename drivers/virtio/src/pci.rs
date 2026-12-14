use core::ptr::{read_volatile, write_volatile};
use kernel_api::memory::VirtAddr;
use kernel_api::kernel_types::mmio::MmioRegion;
use kernel_api::kernel_types::pci::{PciCapabilities, PciConfigWidth};
use kernel_api::device::ProtocolHandle;
use kernel_api::kernel_types::protocol::pci::PciProtocol;

/// Volatile reads/writes that remain defined on unaligned PCI/virtio registers.
#[repr(C, packed)]
struct VolatileUnaligned<T>(T);

#[inline]
unsafe fn read_volatile_unaligned<T: Copy>(ptr: *const u8) -> T {
    unsafe { read_volatile(ptr as *const VolatileUnaligned<T>).0 }
}

#[inline]
unsafe fn write_volatile_unaligned<T: Copy>(ptr: *mut u8, val: T) {
    unsafe { write_volatile(ptr as *mut VolatileUnaligned<T>, VolatileUnaligned(val)) };
}

pub struct VirtioPciCaps {
    pub common_cfg: MmioRegion,
    pub notify: MmioRegion,
    pub notify_off_multiplier: u32,
    pub isr_cfg: MmioRegion,
    pub device_cfg: MmioRegion,
}

pub(crate) fn parse_virtio_caps(
    config: &ProtocolHandle<PciProtocol>,
    mapped_bars: &[(u32, MmioRegion)],
) -> Option<VirtioPciCaps> {
    let read32 = |offset| config.read_config(offset, PciConfigWidth::Dword).ok();
    let mut common_cfg = None;
    let mut notify = None;
    let mut isr_cfg = None;
    let mut device_cfg = None;
    for capability in PciCapabilities::new(read32).ok()? {
        let capability = capability.ok()?;
        let ptr = capability.offset;
        let vndr = capability.header as u8;
        if vndr == 0x09 {
            let cap_len = (capability.header >> 16) as u8 as u16;
            if cap_len < 16 || ptr.checked_add(cap_len)? > 0x100 {
                return None;
            }
            let cfg_type = (capability.header >> 24) as u8;
            let required = match cfg_type {
                1 => 56,
                2 => 2,
                3 => 1,
                4 => 8,
                _ => {
                    continue;
                }
            };
            if cfg_type == 2 && cap_len < 20 {
                return None;
            }
            let bar = config.read_config(ptr + 4, PciConfigWidth::Byte).ok()?;
            let offset = u64::from(read32(ptr + 8)?);
            let length = u64::from(read32(ptr + 12)?);
            let (_, bar_region) = mapped_bars.iter().find(|(index, _)| *index == bar)?;
            if length < required {
                return None;
            }
            let region = bar_region.subregion(offset, length)?;
            let alignment = match cfg_type { 1 | 4 => 8, 2 => 2, _ => 1 };
            if region.address().as_u64() % alignment != 0 {
                return None;
            }
            match cfg_type {
                1 => common_cfg = Some(region),
                2 => notify = Some((region, read32(ptr + 16)?)),
                3 => isr_cfg = Some(region),
                4 => device_cfg = Some(region),
                _ => unreachable!(),
            }
        }
    }
    let (notify, notify_off_multiplier) = notify?;
    Some(VirtioPciCaps {
        common_cfg: common_cfg?,
        notify,
        notify_off_multiplier,
        isr_cfg: isr_cfg?,
        device_cfg: device_cfg?,
    })
}

pub unsafe fn common_read_u8(common: VirtAddr, offset: usize) -> u8 {
    unsafe { read_volatile((common.as_u64() as *const u8).add(offset)) }
}

pub unsafe fn common_write_u8(common: VirtAddr, offset: usize, val: u8) {
    unsafe { write_volatile((common.as_u64() as *mut u8).add(offset), val) }
}

pub unsafe fn common_read_u16(common: VirtAddr, offset: usize) -> u16 {
    unsafe { read_volatile_unaligned::<u16>((common.as_u64() as *const u8).add(offset)) }
}

pub unsafe fn common_write_u16(common: VirtAddr, offset: usize, val: u16) {
    unsafe { write_volatile_unaligned::<u16>((common.as_u64() as *mut u8).add(offset), val) }
}

pub unsafe fn common_read_u32(common: VirtAddr, offset: usize) -> u32 {
    unsafe { read_volatile_unaligned::<u32>((common.as_u64() as *const u8).add(offset)) }
}

pub unsafe fn common_write_u32(common: VirtAddr, offset: usize, val: u32) {
    unsafe { write_volatile_unaligned::<u32>((common.as_u64() as *mut u8).add(offset), val) }
}

pub unsafe fn common_write_u64(common: VirtAddr, offset: usize, val: u64) {
    unsafe { write_volatile_unaligned::<u64>((common.as_u64() as *mut u8).add(offset), val) }
}

// Named offsets
pub const COMMON_DEVICE_FEATURE_SELECT: usize = 0x00;
pub const COMMON_DEVICE_FEATURE: usize = 0x04;
pub const COMMON_DRIVER_FEATURE_SELECT: usize = 0x08;
pub const COMMON_DRIVER_FEATURE: usize = 0x0C;
pub const COMMON_DEVICE_STATUS: usize = 0x14;
pub const COMMON_QUEUE_SELECT: usize = 0x16;
pub const COMMON_QUEUE_SIZE: usize = 0x18;
pub const COMMON_QUEUE_ENABLE: usize = 0x1C;
pub const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
pub const COMMON_QUEUE_DESC: usize = 0x20;
pub const COMMON_QUEUE_DRIVER: usize = 0x28;
pub const COMMON_QUEUE_DEVICE: usize = 0x30;
pub const COMMON_MSIX_CONFIG: usize = 0x10;
pub const COMMON_QUEUE_MSIX_VECTOR: usize = 0x1A;
