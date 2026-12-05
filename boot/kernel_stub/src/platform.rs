use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use crate::record_allocated_frame_range;
use kernel_abi::{
    BootInfo, BootPackages, KernelSections, KernelSymbols, KernelTextSection, MemoryRegionKind,
    MemoryRegions, Optional, PeTlsDirectory64,
};
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::Aarch64Platform;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::X86Platform;

#[cfg(target_arch = "x86_64")]
pub type ActivePlatform = X86Platform;

#[cfg(target_arch = "aarch64")]
pub type ActivePlatform = Aarch64Platform;

#[derive(Clone, Copy)]
pub struct LoadedKernel {
    pub image_base: u64,
    pub image_size: u64,
    pub entry: u64,
}

#[derive(Clone, Copy)]
pub struct PhysRange {
    pub start: u64,
    pub end: u64,
}

impl PhysRange {
    pub const fn empty() -> Self {
        Self { start: 0, end: 0 }
    }
}

#[derive(Clone, Copy)]
pub struct BootloaderMemoryRegion {
    pub start: u64,
    pub end: u64,
    pub kind: MemoryRegionKind,
}

#[derive(Clone, Copy)]
pub struct KernelImagePermissions {
    pub writable: bool,
    pub executable: bool,
}

pub struct BootInfoParts {
    pub memory_regions: MemoryRegions,
    pub kernel_imports: KernelSymbols,
    pub kernel_exports: KernelSymbols,
    pub kernel_sections: KernelSections,
    pub kernel_text: Optional<KernelTextSection>,
    pub boot_packages: BootPackages,
    pub loaded_kernel: LoadedKernel,
    pub tls_directory: Optional<PeTlsDirectory64>,
}

impl BootInfoParts {
    pub fn into_boot_info<A: kernel_abi::BootArchInfo>(self, platform: BootInfo<A>) -> BootInfo<A> {
        BootInfo {
            magic: kernel_abi::RUSTOS_BOOT_INFO_MAGIC,
            flags: 0,
            memory_regions: self.memory_regions,
            kernel_imports: self.kernel_imports,
            kernel_exports: self.kernel_exports,
            kernel_addr: 0,
            kernel_len: self.loaded_kernel.image_size,
            kernel_image_offset: 0,
            kernel_image_base: self.loaded_kernel.image_base,
            kernel_image_size: self.loaded_kernel.image_size,
            kernel_entry: self.loaded_kernel.entry,
            kernel_text: self.kernel_text,
            kernel_sections: self.kernel_sections,
            boot_packages: self.boot_packages,
            ..platform
        }
    }
}

pub trait Platform {
    type BootArchInfo: kernel_abi::BootArchInfo;

    const NAME: &'static str;

    fn init_debug();
    fn write_debug_byte(byte: u8);
    fn halt() -> !;
}

pub trait KernelImagePlatform: Platform {
    type ImageMapper;
    type FrameAllocator;

    fn base_page_size() -> u64;
    fn kernel_image_base() -> u64;

    fn validate_kernel_machine(machine: u16) -> Result<(), &'static str>;

    fn map_kernel_image_range(
        mapper: &mut Self::ImageMapper,
        frame_allocator: &mut Self::FrameAllocator,
        base: u64,
        size: u64,
    ) -> Result<(), &'static str>;

    fn set_kernel_image_permissions(
        mapper: &mut Self::ImageMapper,
        base: u64,
        size: u64,
        permissions: KernelImagePermissions,
    ) -> Result<(), &'static str>;

    unsafe fn enter_kernel(entry: u64, boot_info: *const BootInfo<Self::BootArchInfo>) -> !;
}

pub trait BootloaderPlatform: KernelImagePlatform {
    type BootloaderInfo;

    fn init_mapper(
        bootloader_info: &Self::BootloaderInfo,
    ) -> Result<Self::ImageMapper, &'static str>;

    fn init_frame_allocator(bootloader_info: &Self::BootloaderInfo) -> Result<Self::FrameAllocator, &'static str>;

    fn for_each_memory_region(
        bootloader_info: &Self::BootloaderInfo,
        f: impl FnMut(BootloaderMemoryRegion) -> Result<(), &'static str>,
    ) -> Result<(), &'static str>;

    fn for_each_reserved_memory_range(
        _f: impl FnMut(PhysRange) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        Ok(())
    }

    fn finalize_boot_info(
        bootloader_info: &mut Self::BootloaderInfo,
        parts: BootInfoParts,
    ) -> Result<BootInfo<Self::BootArchInfo>, &'static str>;
}

pub struct BootFrameSource {
    regions: Box<[BootloaderMemoryRegion]>,
}

static NEXT_BOOT_FRAME: AtomicU64 = AtomicU64::new(0);

impl BootFrameSource {
    pub fn new<P: BootloaderPlatform>(
        bootloader_info: &P::BootloaderInfo,
        minimum_address: u64,
    ) -> Result<Self, &'static str> {
        let mut regions = Vec::new();
        P::for_each_memory_region(bootloader_info, |region| {
            regions.push(region);
            Ok(())
        })?;
        NEXT_BOOT_FRAME.fetch_max(minimum_address, Ordering::SeqCst);
        Ok(Self { regions: regions.into_boxed_slice() })
    }

    pub fn allocate(&mut self, frame_size: u64) -> Option<u64> {
        if !frame_size.is_power_of_two() {
            return None;
        }
        let mut best = None;
        for region in &self.regions {
            if region.kind != MemoryRegionKind::Usable || region.end <= region.start {
                continue;
            }
            let start = region.start.max(NEXT_BOOT_FRAME.load(Ordering::SeqCst))
                .checked_add(frame_size - 1)? & !(frame_size - 1);
            let end = region.end & !(frame_size - 1);
            if start < end {
                best = Some(best.map_or(start, |current: u64| current.min(start)));
            }
        }
        let frame = best?;
        NEXT_BOOT_FRAME.store(frame.checked_add(frame_size)?, Ordering::SeqCst);
        record_allocated_frame_range(frame, frame_size).ok()?;
        Some(frame)
    }
}
