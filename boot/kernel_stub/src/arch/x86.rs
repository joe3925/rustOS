use bootloader_api::{BootloaderConfig, entry_point, info};
use bootloader_api::config::Mapping;
use bootloader_api::info::MemoryRegionKind::{Bootloader, UnknownBios, UnknownUefi, Usable};
use bootloader_api::info::PixelFormat::{Bgr, Rgb, U8, Unknown};
use core::arch::asm;
use core::hint::spin_loop;
use core::ptr::null;
use crate::align_up;
use crate::platform::{
    BootFrameSource, BootInfoParts, BootloaderMemoryRegion, BootloaderPlatform,
    KernelImagePermissions, KernelImagePlatform, PhysRange, Platform,
};
use goblin::pe::header::COFF_MACHINE_X86_64;
use goblin::pe::tls::ImageTlsDirectory;
use kernel_abi::{
    BootInfo, FdtHeader, FrameBuffer, FrameBufferInfo, KernelSections, MemoryRegionKind, Optional,
    PixelFormat, RUSTOS_BOOT_INFO_MAGIC,
};
use kernel_abi::arch::{
    KERNEL_PE_BASE, PeTlsDirectory, STUB_DYNAMIC_RANGE_END, STUB_DYNAMIC_RANGE_START,
    STUB_IMAGE_BASE, X86BootArchInfo,
};
use super::validate_tls_fields;
use x86_64::{PhysAddr, VirtAddr};
use x86_64::instructions::hlt;
use x86_64::instructions::port::Port;
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::structures::paging::mapper::{OffsetPageTable, TranslateError};

pub struct X86Platform;

const PAGE_SIZE: u64 = 0x1000;
const LOW_RESERVED_END: u64 = 0x20_0000;

static BOOTLOADER_CONFIG: BootloaderConfig = {
    let mut config = BootloaderConfig::new_default();
    config.mappings.physical_memory = Some(Mapping::Dynamic);
    config.mappings.page_table_recursive = None;
    config.kernel_stack_size = 1 * 1024 * 1024;
    config.mappings.kernel_stack = Mapping::Dynamic;
    config.mappings.framebuffer = Mapping::Dynamic;
    config.mappings.dynamic_range_start = Some(STUB_DYNAMIC_RANGE_START);
    config.mappings.dynamic_range_end = Some(STUB_DYNAMIC_RANGE_END);
    config
};

entry_point!(stub_start, config = &BOOTLOADER_CONFIG);

fn stub_start(boot_info: &'static mut bootloader_api::BootInfo) -> ! {
    crate::start(boot_info)
}

impl Platform for X86Platform {
    type BootArchInfo = X86BootArchInfo;

    const NAME: &'static str = "x86_64";

    fn init_debug() {
        unsafe {
            let mut data = Port::<u8>::new(0x3F8);
            let mut interrupt_enable = Port::<u8>::new(0x3F9);
            let mut fifo_control = Port::<u8>::new(0x3FA);
            let mut line_control = Port::<u8>::new(0x3FB);
            let mut modem_control = Port::<u8>::new(0x3FC);

            interrupt_enable.write(0x00);
            line_control.write(0x80);
            data.write(0x03);
            interrupt_enable.write(0x00);
            line_control.write(0x03);
            fifo_control.write(0xC7);
            modem_control.write(0x0B);
        }
    }

    fn write_debug_byte(byte: u8) {
        unsafe {
            let mut line_status = Port::<u8>::new(0x3FD);
            while line_status.read() & 0x20 == 0 {
                spin_loop();
            }
            let mut data = Port::<u8>::new(0x3F8);
            data.write(byte);
        }
    }

    fn halt() -> ! {
        loop {
            hlt();
        }
    }
}

impl KernelImagePlatform for X86Platform {
    type ImageMapper = OffsetPageTable<'static>;
    type FrameAllocator = BootFrameAllocator;
    type TlsDirectory = PeTlsDirectory;

    fn base_page_size() -> u64 {
        PAGE_SIZE
    }

    fn kernel_image_base() -> u64 {
        KERNEL_PE_BASE
    }

    fn validate_kernel_machine(machine: u16) -> Result<(), &'static str> {
        if machine == COFF_MACHINE_X86_64 {
            Ok(())
        } else {
            Err("kernel_stub: kernel PE machine is not x86_64")
        }
    }

    fn map_kernel_image_range(
        mapper: &mut Self::ImageMapper,
        frame_allocator: &mut Self::FrameAllocator,
        base: u64,
        size: u64,
    ) -> Result<(), &'static str> {
        if size == 0 || base & (PAGE_SIZE - 1) != 0 {
            return Err("kernel_stub: invalid PE image range");
        }

        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        let start = Page::<Size4KiB>::containing_address(VirtAddr::new(base));
        let end = Page::<Size4KiB>::containing_address(VirtAddr::new(base + size - 1));

        for page in Page::range_inclusive(start, end) {
            match mapper.translate_page(page) {
                Ok(_) => return Err("kernel_stub: kernel PE preferred base is already mapped"),
                Err(TranslateError::PageNotMapped) => {}
                Err(_) => {
                    return Err("kernel_stub: kernel PE preferred base overlaps a huge mapping");
                }
            }

            let frame = frame_allocator
                .allocate_frame()
                .ok_or("kernel_stub: out of physical memory while mapping PE kernel")?;
            unsafe {
                mapper
                    .map_to(page, frame, flags, frame_allocator)
                    .map_err(|_| "kernel_stub: failed to map PE kernel page")?
                    .flush();
            }
        }

        Ok(())
    }

    fn set_kernel_image_permissions(
        mapper: &mut Self::ImageMapper,
        base: u64,
        size: u64,
        permissions: KernelImagePermissions,
    ) -> Result<(), &'static str> {
        let start = Page::<Size4KiB>::containing_address(VirtAddr::new(base));
        let end = Page::<Size4KiB>::containing_address(VirtAddr::new(base + size - 1));

        let mut flags = PageTableFlags::PRESENT;
        if permissions.writable {
            flags |= PageTableFlags::WRITABLE;
        }
        if !permissions.executable {
            flags |= PageTableFlags::NO_EXECUTE;
        }

        for page in Page::range_inclusive(start, end) {
            unsafe {
                mapper
                    .update_flags(page, flags)
                    .map_err(|_| "kernel_stub: failed to update PE page permissions")?
                    .flush();
            }
        }

        Ok(())
    }

    fn tls_directory_from_pe(directory: ImageTlsDirectory) -> Self::TlsDirectory {
        PeTlsDirectory {
            start_address_of_raw_data: directory.start_address_of_raw_data,
            end_address_of_raw_data: directory.end_address_of_raw_data,
            address_of_index: directory.address_of_index,
            address_of_callbacks: directory.address_of_callbacks,
            size_of_zero_fill: directory.size_of_zero_fill,
            characteristics: directory.characteristics,
        }
    }

    fn validate_tls_directory(
        image_base: u64,
        image_size: u64,
        directory: &Self::TlsDirectory,
    ) -> Result<(), &'static str> {
        validate_tls_fields(
            image_base,
            image_size,
            directory.start_address_of_raw_data,
            directory.end_address_of_raw_data,
            directory.address_of_index,
            directory.address_of_callbacks,
        )
    }

    fn prepare_tls_directory(directory: &Self::TlsDirectory) -> Result<(), &'static str> {
        if directory.address_of_index != 0 {
            unsafe {
                (directory.address_of_index as *mut u32).write(0);
            }
        }
        Ok(())
    }

    unsafe fn enter_kernel(entry: u64, boot_info: *const BootInfo<Self::BootArchInfo>) -> ! {
        unsafe {
            asm!(
                "cld",
                "and rsp, -16",
                "sub rsp, 40",
                "mov qword ptr [rsp], 0",
                "jmp rax",
                in("rax") entry,
                in("rcx") boot_info,
                options(noreturn)
            )
        }
    }
}

impl BootloaderPlatform for X86Platform {
    type BootloaderInfo = bootloader_api::BootInfo;

    fn init_mapper(
        bootloader_info: &Self::BootloaderInfo,
    ) -> Result<Self::ImageMapper, &'static str> {
        let physical_memory_offset = bootloader_info
            .physical_memory_offset
            .into_option()
            .ok_or("kernel_stub: bootloader did not map physical memory")?;
        Ok(unsafe { init_offset_mapper(physical_memory_offset) })
    }

    fn init_frame_allocator(bootloader_info: &Self::BootloaderInfo) -> Self::FrameAllocator {
        BootFrameAllocator::new(bootloader_info)
    }

    fn for_each_memory_region(
        bootloader_info: &Self::BootloaderInfo,
        mut f: impl FnMut(BootloaderMemoryRegion) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        for region in bootloader_info.memory_regions.iter() {
            f(BootloaderMemoryRegion {
                start: region.start,
                end: region.end,
                kind: translate_memory_kind(region.kind),
            })?;
        }
        Ok(())
    }

    fn for_each_reserved_memory_range(
        mut f: impl FnMut(PhysRange) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        f(PhysRange {
            start: 0,
            end: LOW_RESERVED_END,
        })
    }

    fn finalize_boot_info(
        bootloader_info: &mut Self::BootloaderInfo,
        parts: BootInfoParts<Self::TlsDirectory>,
    ) -> Result<BootInfo<Self::BootArchInfo>, &'static str> {
        let arch_info = X86BootArchInfo {
            physical_memory_offset: bootloader_info
                .physical_memory_offset
                .into_option()
                .ok_or("kernel_stub: bootloader did not map physical memory")?,
            physical_memory_len: bootloader_info
                .memory_regions
                .iter()
                .map(|region| region.end)
                .max()
                .ok_or("kernel_stub: bootloader memory map is empty")?,
            pe_tls_directory: parts.tls_directory,
        };
        let (ramdisk_addr, ramdisk_len) = ramdisk(bootloader_info);

        Ok(BootInfo {
            magic: RUSTOS_BOOT_INFO_MAGIC,
            flags: 0,
            rsdp_addr: translate_optional(bootloader_info.rsdp_addr),
            arch_info,
            memory_regions: parts.memory_regions,
            framebuffer: framebuffer(bootloader_info),
            fdt_header: fdt_header(bootloader_info),
            kernel_imports: parts.kernel_imports,
            kernel_exports: parts.kernel_exports,
            ramdisk_addr,
            ramdisk_len,
            kernel_addr: 0,
            kernel_len: parts.loaded_kernel.image_size,
            kernel_image_offset: 0,
            kernel_image_base: parts.loaded_kernel.image_base,
            kernel_image_size: parts.loaded_kernel.image_size,
            kernel_entry: parts.loaded_kernel.entry,
            kernel_text: parts.kernel_text,
            kernel_sections: parts.kernel_sections,
            boot_packages: parts.boot_packages,
            stub_base: stub_image_base(),
            stub_size: stub_image_size(bootloader_info),
            stub_sections: unsafe { KernelSections::from_raw_parts(null(), 0) },
        })
    }
}

fn framebuffer(bootloader_info: &mut bootloader_api::BootInfo) -> Optional<FrameBuffer> {
    match bootloader_info.framebuffer.as_mut() {
        Some(fb) => {
            let info = fb.info();
            let buffer = fb.buffer_mut();
            Optional::Some(unsafe {
                FrameBuffer::new(
                    buffer.as_mut_ptr() as u64,
                    FrameBufferInfo {
                        byte_len: info.byte_len,
                        width: info.width,
                        height: info.height,
                        pixel_format: translate_pixel_format(info.pixel_format),
                        bytes_per_pixel: info.bytes_per_pixel,
                        stride: info.stride,
                    },
                )
            })
        }
        None => Optional::None,
    }
}

fn fdt_header(_bootloader_info: &bootloader_api::BootInfo) -> Optional<*const FdtHeader> {
    Optional::None
}

fn ramdisk(bootloader_info: &bootloader_api::BootInfo) -> (Optional<u64>, u64) {
    (
        translate_optional(bootloader_info.ramdisk_addr),
        bootloader_info.ramdisk_len,
    )
}

fn stub_image_base() -> u64 {
    STUB_IMAGE_BASE
}

fn stub_image_size(bootloader_info: &bootloader_api::BootInfo) -> u64 {
    align_up(
        bootloader_info
            .kernel_len
            .max(X86Platform::base_page_size()),
        X86Platform::base_page_size(),
    )
}

pub struct BootFrameAllocator {
    source: BootFrameSource<X86Platform>,
}

impl BootFrameAllocator {
    fn new(boot_info: &bootloader_api::BootInfo) -> Self {
        Self {
            source: BootFrameSource::new(boot_info, LOW_RESERVED_END),
        }
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        let phys = self.source.allocate(PAGE_SIZE)?;
        Some(PhysFrame::containing_address(PhysAddr::new(phys)))
    }
}

fn translate_memory_kind(kind: info::MemoryRegionKind) -> MemoryRegionKind {
    match kind {
        Usable => MemoryRegionKind::Usable,
        Bootloader => MemoryRegionKind::Bootloader,
        UnknownUefi(value) | UnknownBios(value) => MemoryRegionKind::Unknown(value),
        _ => MemoryRegionKind::Reserved,
    }
}

fn translate_pixel_format(pixel_format: info::PixelFormat) -> PixelFormat {
    match pixel_format {
        Rgb => PixelFormat::Rgb,
        Bgr => PixelFormat::Bgr,
        U8 => PixelFormat::U8,
        Unknown {
            red_position,
            green_position,
            blue_position,
        } => PixelFormat::Unknown {
            red_position,
            green_position,
            blue_position,
        },
        _ => PixelFormat::Rgb,
    }
}

fn translate_optional<T>(value: info::Optional<T>) -> Optional<T> {
    match value.into_option() {
        Some(value) => Optional::Some(value),
        None => Optional::None,
    }
}

unsafe fn init_offset_mapper(physical_memory_offset: u64) -> OffsetPageTable<'static> {
    let level_4_table = unsafe { active_level_4_table(physical_memory_offset) };
    unsafe { OffsetPageTable::new(level_4_table, VirtAddr::new(physical_memory_offset)) }
}

unsafe fn active_level_4_table(physical_memory_offset: u64) -> &'static mut PageTable {
    let (frame, _) = Cr3::read();
    let address = physical_memory_offset + frame.start_address().as_u64();
    unsafe { &mut *(address as *mut PageTable) }
}
