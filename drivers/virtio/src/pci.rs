use core::ptr::{read_volatile, write_volatile};
use kernel_api::memory::VirtAddr;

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

/// Parsed virtio PCI capability pointers (virtual addresses into mapped BARs).
pub struct VirtioPciCaps {
    pub common_cfg: VirtAddr,
    pub notify_base: VirtAddr,
    pub notify_off_multiplier: u32,
    pub notify_len: u64,
    pub isr_cfg: VirtAddr,
    pub device_cfg: VirtAddr,
    pub device_cfg_len: u64,
}

/// Walk the PCI capability list in config space (mapped via BAR 0 or ECAM)
/// to find virtio-specific capabilities.
///
/// `cfg_base` is the mapped virtual address of the PCI configuration space for this device.
/// `mapped_bars` provides (bar_index, virtual_addr, size) for each mapped BAR.
///
/// For virtio-pci modern devices, the capabilities are found in PCI config space
/// starting at the capability pointer (offset 0x34). Each capability is a linked list entry.
pub(crate) unsafe fn parse_virtio_caps(
    cfg_base: VirtAddr,
    mapped_bars: &[(u32, VirtAddr, u64)],
) -> Option<VirtioPciCaps> {
    let base = cfg_base.as_u64() as *const u8;

    // Read capability pointer from PCI config offset 0x34
    let cap_ptr = unsafe { read_volatile(base.add(0x34)) };
    if cap_ptr == 0 {
        return None;
    }

    let mut common_cfg = None;
    let mut notify = None;
    let mut isr_cfg = None;
    let mut device_cfg = None;
    let mut ptr = cap_ptr as usize;
    let mut visited = [false; 64];

    while ptr != 0 {
        if !(0x40..=0xFC).contains(&ptr) || ptr & 3 != 0 || visited[ptr / 4] {
            return None;
        }
        visited[ptr / 4] = true;
        let vndr = unsafe { read_volatile(base.add(ptr)) };
        if vndr == 0x09 {
            let cap_len = unsafe { read_volatile(base.add(ptr + 2)) } as usize;
            if cap_len < 16 || ptr.checked_add(cap_len)? > 0x100 {
                return None;
            }
            let cfg_type = unsafe { read_volatile(base.add(ptr + 3)) };
            let required = match cfg_type {
                1 => 56,
                2 => 2,
                3 => 1,
                4 => 8,
                _ => {
                    ptr = unsafe { read_volatile(base.add(ptr + 1)) } as usize;
                    continue;
                }
            };
            if cfg_type == 2 && cap_len < 20 {
                return None;
            }
            let bar = unsafe { read_volatile(base.add(ptr + 4)) };
            let offset = u64::from(unsafe { read_volatile_unaligned::<u32>(base.add(ptr + 8)) });
            let length = u64::from(unsafe { read_volatile_unaligned::<u32>(base.add(ptr + 12)) });
            let (_, bar_va, bar_size) = mapped_bars.iter().find(|(idx, _, _)| *idx == u32::from(bar))?;
            if length < required || offset.checked_add(length)? > *bar_size {
                return None;
            }
            let address = bar_va.as_u64().checked_add(offset)?;
            let alignment = match cfg_type { 1 | 4 => 8, 2 => 2, _ => 1 };
            if address % alignment != 0 {
                return None;
            }
            let region_va = VirtAddr::new(address);
            match cfg_type {
                1 => common_cfg = Some(region_va),
                2 => notify = Some((region_va, length, unsafe {
                    read_volatile_unaligned::<u32>(base.add(ptr + 16))
                })),
                3 => isr_cfg = Some(region_va),
                4 => device_cfg = Some((region_va, length)),
                _ => unreachable!(),
            }
        }
        ptr = unsafe { read_volatile(base.add(ptr + 1)) } as usize;
    }
    let (notify_base, notify_len, notify_off_multiplier) = notify?;
    let (device_cfg, device_cfg_len) = device_cfg?;
    Some(VirtioPciCaps {
        common_cfg: common_cfg?,
        notify_base,
        notify_len,
        notify_off_multiplier,
        isr_cfg: isr_cfg?,
        device_cfg,
        device_cfg_len,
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
