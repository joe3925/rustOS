use super::platform::Aarch64Platform;
use crate::memory::paging::layout::base_page_size;
use crate::memory::paging::mmio::map_physical_pages;
use crate::platform::BenchmarkPlatform;
use core::arch::asm;
use kernel_types::arch::PhysAddr;
use kernel_types::benchmark::BENCH_FRAME_KIND_PE_ARM64;
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};

impl BenchmarkPlatform for Aarch64Platform {
    type FwCfg = KernelMapping;
    const PE_FRAME_KIND: u32 = BENCH_FRAME_KIND_PE_ARM64;

    fn open_fw_cfg() -> Option<Self::FwCfg> {
        map_physical_pages(
            PhysAddr::new(0x0902_0000),
            base_page_size(),
            PhysicalMappingCache::Uncached,
        ).ok()
    }

    fn select_fw_cfg(config: &Self::FwCfg, key: u16) {
        unsafe {
            asm!(
                "strh {value:w}, [{address}]",
                value = in(reg) u32::from(key.to_be()),
                address = in(reg) config.address().as_u64() + 8,
                options(nostack, preserves_flags),
            );
        }
    }

    fn read_fw_cfg(config: &Self::FwCfg) -> u8 {
        let value: u32;
        unsafe {
            asm!(
                "ldrb {value:w}, [{address}]",
                value = out(reg) value,
                address = in(reg) config.address().as_u64(),
                options(nostack, preserves_flags),
            );
        }
        value as u8
    }
}
