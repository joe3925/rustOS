#![feature(alloc_error_handler)]
#![no_std]
#![no_main]

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::collections::BTreeMap;
use core::cmp::max;
use core::fmt::{Arguments, Write};
use core::panic::PanicInfo;
use core::ptr::{addr_of_mut, copy_nonoverlapping, null_mut, write_bytes};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::{fmt, slice};
use goblin::pe::PE;
use goblin::pe::data_directories::DataDirectory;
use goblin::pe::optional_header::MAGIC_64;
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, SectionTable};
use kernel_abi::{
    BootInfo, BootPackages, KernelSection, KernelSections, KernelSymbol, KernelSymbolString,
    KernelSymbols, KernelTextSection, MAX_BOOT_MEMORY_REGIONS, MAX_KERNEL_EXPORT_SYMBOLS,
    MAX_KERNEL_IMPORT_SYMBOLS, MAX_KERNEL_SECTIONS, MAX_KERNEL_SYMBOL_STRING_BYTES, MemoryRegion,
    MemoryRegionKind, MemoryRegions, Optional, PeTlsDirectory64,
};
use platform::{
    ActivePlatform, BootInfoParts, BootloaderMemoryRegion, BootloaderPlatform,
    KernelImagePermissions, KernelImagePlatform, LoadedKernel, PhysRange, Platform,
};

extern crate alloc;

mod arch;
mod platform;

type ActiveBootInfo = BootInfo<<ActivePlatform as Platform>::BootArchInfo>;

const KERNEL_PE: &[u8] = include_bytes!(env!("KERNEL_PE_PATH"));
include!(concat!(env!("OUT_DIR"), "/boot_packages.rs"));
const STUB_HEAP_SIZE: usize = 2 * 1024 * 1024;
const MAX_ALLOCATED_RANGES: usize = 128;

#[repr(align(16))]
struct Heap([u8; STUB_HEAP_SIZE]);

struct BumpAllocator;

#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

static mut HEAP: Heap = Heap([0; STUB_HEAP_SIZE]);
static NEXT_HEAP_OFFSET: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            let heap_start = addr_of_mut!(HEAP.0).cast::<u8>() as usize;
            let align_mask = layout.align().saturating_sub(1);
            let size = layout.size();

            let mut current = NEXT_HEAP_OFFSET.load(Ordering::Relaxed);
            loop {
                let aligned = (heap_start + current + align_mask) & !align_mask;
                let next = aligned
                    .checked_add(size)
                    .and_then(|end| end.checked_sub(heap_start));
                let Some(next) = next else {
                    return null_mut();
                };
                if next > STUB_HEAP_SIZE {
                    return null_mut();
                }
                match NEXT_HEAP_OFFSET.compare_exchange(
                    current,
                    next,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => return aligned as *mut u8,
                    Err(actual) => current = actual,
                }
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    fatal::<ActivePlatform>("kernel_stub: allocation failed")
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial_println_fmt(format_args!("kernel_stub panic: {info}"));
    ActivePlatform::halt()
}

static mut ABI_MEMORY_REGIONS: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS] =
    [MemoryRegion::empty(); MAX_BOOT_MEMORY_REGIONS];
static mut ABI_KERNEL_SECTIONS: [KernelSection; MAX_KERNEL_SECTIONS] =
    [KernelSection::empty(); MAX_KERNEL_SECTIONS];
static mut ABI_KERNEL_IMPORT_SYMBOLS: [KernelSymbol; MAX_KERNEL_IMPORT_SYMBOLS] =
    [KernelSymbol::empty(); MAX_KERNEL_IMPORT_SYMBOLS];
static mut ABI_KERNEL_EXPORT_SYMBOLS: [KernelSymbol; MAX_KERNEL_EXPORT_SYMBOLS] =
    [KernelSymbol::empty(); MAX_KERNEL_EXPORT_SYMBOLS];
static mut ABI_KERNEL_SYMBOL_STRING_BYTES: [u8; MAX_KERNEL_SYMBOL_STRING_BYTES] =
    [0; MAX_KERNEL_SYMBOL_STRING_BYTES];
static ABI_STORAGE_TAKEN: AtomicBool = AtomicBool::new(false);
static mut ABI_BOOT_INFO: ActiveBootInfo = ActiveBootInfo::empty();
static mut ALLOCATED_RANGES: [PhysRange; MAX_ALLOCATED_RANGES] =
    [PhysRange::empty(); MAX_ALLOCATED_RANGES];
static mut ALLOCATED_RANGE_COUNT: usize = 0;

pub fn start(boot_info: &'static mut <ActivePlatform as BootloaderPlatform>::BootloaderInfo) -> ! {
    ActivePlatform::init_debug();
    serial_println("kernel_stub: loading embedded PE kernel");

    let mut frame_allocator = ActivePlatform::init_frame_allocator(boot_info)
        .unwrap_or_else(|err| fatal::<ActivePlatform>(err));
    let mut mapper =
        ActivePlatform::init_mapper(boot_info).unwrap_or_else(|err| fatal::<ActivePlatform>(err));

    let pe = PE::parse(KERNEL_PE).unwrap_or_else(|_| {
        fatal::<ActivePlatform>("kernel_stub: embedded kernel is not a PE image")
    });
    let (loaded, tls_directory) =
        load_kernel_pe::<ActivePlatform>(&pe, &mut mapper, &mut frame_allocator)
            .unwrap_or_else(|err| fatal::<ActivePlatform>(err));
    let handoff = build_handoff(boot_info, loaded, &pe, tls_directory)
        .unwrap_or_else(|err| fatal::<ActivePlatform>(err));

    serial_println("kernel_stub: jumping to PE kernel");

    unsafe { ActivePlatform::enter_kernel(loaded.entry, handoff as *const ActiveBootInfo) }
}

fn load_kernel_pe<P>(
    pe: &PE<'_>,
    mapper: &mut P::ImageMapper,
    frame_allocator: &mut P::FrameAllocator,
) -> Result<(LoadedKernel, Optional<PeTlsDirectory64>), &'static str>
where
    P: KernelImagePlatform,
{
    validate_kernel_pe::<P>(pe)?;

    let opt = pe
        .header
        .optional_header
        .as_ref()
        .ok_or("kernel_stub: PE optional header missing")?;
    let image_size = align_up(opt.windows_fields.size_of_image as u64, P::base_page_size());
    let headers_size = opt.windows_fields.size_of_headers as usize;
    let image_base = opt.windows_fields.image_base;

    P::map_kernel_image_range(mapper, frame_allocator, image_base, image_size)?;

    unsafe {
        write_bytes(image_base as *mut u8, 0, image_size as usize);
        let header_copy_len = headers_size.min(KERNEL_PE.len()).min(image_size as usize);
        copy_nonoverlapping(KERNEL_PE.as_ptr(), image_base as *mut u8, header_copy_len);
    }

    for section in &pe.sections {
        copy_section(image_base, image_size, section)?;
    }

    let tls_directory = prepare_kernel_pe_tls(image_base, image_size, pe)?;
    apply_section_permissions::<P>(mapper, image_base, image_size, &pe.sections)?;

    let entry = image_base
        .checked_add(pe.entry as u64)
        .ok_or("kernel_stub: PE entry address overflow")?;

    Ok((
        LoadedKernel {
            image_base,
            image_size,
            entry,
        },
        tls_directory,
    ))
}

fn validate_kernel_pe<P>(pe: &PE<'_>) -> Result<(), &'static str>
where
    P: KernelImagePlatform,
{
    let opt = pe
        .header
        .optional_header
        .as_ref()
        .ok_or("kernel_stub: PE optional header missing")?;

    if !pe.is_64 || opt.standard_fields.magic != MAGIC_64 {
        return Err("kernel_stub: kernel PE must be PE32+");
    }
    P::validate_kernel_machine(pe.header.coff_header.machine)?;
    if pe.image_base != P::kernel_image_base()
        || opt.windows_fields.image_base != P::kernel_image_base()
    {
        return Err("kernel_stub: kernel PE preferred base does not match the kernel layout");
    }
    if pe.entry == 0 {
        return Err("kernel_stub: kernel PE has no entry point");
    }
    if directory_present(opt.data_directories.get_delay_import_descriptor()) {
        return Err("kernel_stub: kernel PE delay imports are not supported");
    }
    if pe.sections.len() > MAX_KERNEL_SECTIONS {
        return Err("kernel_stub: kernel PE has too many sections");
    }

    Ok(())
}

fn prepare_kernel_pe_tls(
    image_base: u64,
    image_size: u64,
    pe: &PE<'_>,
) -> Result<Optional<PeTlsDirectory64>, &'static str> {
    let Some(tls) = pe.tls_data.as_ref() else {
        return Ok(Optional::None);
    };
    let raw = tls.image_tls_directory;
    let directory = PeTlsDirectory64 {
        start_address_of_raw_data: raw.start_address_of_raw_data,
        end_address_of_raw_data: raw.end_address_of_raw_data,
        address_of_index: raw.address_of_index,
        address_of_callbacks: raw.address_of_callbacks,
        size_of_zero_fill: raw.size_of_zero_fill,
        characteristics: raw.characteristics,
    };
    arch::validate_tls_fields(
        image_base,
        image_size,
        directory.start_address_of_raw_data,
        directory.end_address_of_raw_data,
        directory.address_of_index,
        directory.address_of_callbacks,
    )?;
    if directory.address_of_index != 0 {
        unsafe { (directory.address_of_index as *mut u32).write(0) };
    }
    Ok(Optional::Some(directory))
}

fn directory_present(dir: Option<&DataDirectory>) -> bool {
    dir.is_some_and(|dir| dir.virtual_address != 0 && dir.size != 0)
}

fn copy_section(base: u64, image_size: u64, section: &SectionTable) -> Result<(), &'static str> {
    let virt_offset = section.virtual_address as u64;
    let virt_size = section.virtual_size as usize;
    let raw_offset = section.pointer_to_raw_data as usize;
    let raw_size = section.size_of_raw_data as usize;
    let section_end = virt_offset
        .checked_add(raw_size.max(virt_size) as u64)
        .ok_or("kernel_stub: PE section range overflow")?;

    if section_end > image_size {
        return Err("kernel_stub: PE section exceeds SizeOfImage");
    }
    if raw_size != 0
        && raw_offset
            .checked_add(raw_size)
            .is_none_or(|end| end > KERNEL_PE.len())
    {
        return Err("kernel_stub: PE section raw data is truncated");
    }

    let dst = (base + virt_offset) as *mut u8;
    unsafe {
        if raw_size != 0 {
            copy_nonoverlapping(KERNEL_PE.as_ptr().add(raw_offset), dst, raw_size);
        }
        if virt_size > raw_size {
            dst.add(raw_size).write_bytes(0, virt_size - raw_size);
        }
    }

    Ok(())
}

fn apply_section_permissions<P>(
    mapper: &mut P::ImageMapper,
    base: u64,
    image_size: u64,
    sections: &[SectionTable],
) -> Result<(), &'static str>
where
    P: KernelImagePlatform,
{
    P::set_kernel_image_permissions(
        mapper,
        base,
        image_size,
        KernelImagePermissions {
            writable: false,
            executable: false,
        },
    )?;

    for section in sections {
        let section_size = max(section.virtual_size, section.size_of_raw_data) as u64;
        if section_size == 0 {
            continue;
        }

        P::set_kernel_image_permissions(
            mapper,
            base + section.virtual_address as u64,
            section_size,
            KernelImagePermissions {
                writable: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
                executable: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            },
        )?;
    }

    Ok(())
}

fn build_handoff(
    boot_info: &'static mut <ActivePlatform as BootloaderPlatform>::BootloaderInfo,
    loaded: LoadedKernel,
    pe: &PE<'_>,
    tls_directory: Optional<PeTlsDirectory64>,
) -> Result<&'static mut ActiveBootInfo, &'static str> {
    if ABI_STORAGE_TAKEN.swap(true, Ordering::AcqRel) {
        return Err("kernel_stub: boot handoff storage was already taken");
    }
    let (memory, sections, imports, exports, strings, output) = unsafe {
        (
            &mut *addr_of_mut!(ABI_MEMORY_REGIONS),
            &mut *addr_of_mut!(ABI_KERNEL_SECTIONS),
            &mut *addr_of_mut!(ABI_KERNEL_IMPORT_SYMBOLS),
            &mut *addr_of_mut!(ABI_KERNEL_EXPORT_SYMBOLS),
            &mut *addr_of_mut!(ABI_KERNEL_SYMBOL_STRING_BYTES),
            &mut *addr_of_mut!(ABI_BOOT_INFO),
        )
    };
    let memory_region_count = translate_memory_regions::<ActivePlatform>(boot_info, memory)?;
    let section_count = translate_kernel_sections(loaded.image_base, &pe.sections, sections)?;
    let kernel_text = translate_kernel_text_section(loaded.image_base, &pe.sections);
    let (kernel_import_count, kernel_export_count) =
        translate_kernel_symbols(pe, imports, exports, strings)?;

    unsafe {
        let parts = BootInfoParts {
            memory_regions: MemoryRegions::from_raw_parts(memory.as_mut_ptr(), memory_region_count),
            kernel_imports: KernelSymbols::from_raw_parts(imports.as_ptr(), kernel_import_count),
            kernel_exports: KernelSymbols::from_raw_parts(exports.as_ptr(), kernel_export_count),
            kernel_text,
            kernel_sections: KernelSections::from_raw_parts(sections.as_ptr(), section_count),
            boot_packages: BootPackages::from_static(EMBEDDED_BOOT_PACKAGES),
            loaded_kernel: loaded,
            tls_directory,
        };

        let boot_info = ActivePlatform::finalize_boot_info(boot_info, parts)?;
        *output = boot_info;

        Ok(output)
    }
}

fn translate_memory_regions<P>(
    boot_info: &P::BootloaderInfo,
    memory: &mut [MemoryRegion],
) -> Result<usize, &'static str>
where
    P: BootloaderPlatform,
{
    let mut out_len = 0usize;

    P::for_each_memory_region(boot_info, |region| {
        if region.end <= region.start {
            return Ok(());
        }

        let mut cursor = region.start;
        let kind = region.kind;

        P::for_each_reserved_memory_range(|reserved| {
            cursor =
                translate_reserved_range(memory, &mut out_len, region, cursor, kind, reserved)?;
            Ok(())
        })?;

        for reserved in allocated_ranges() {
            cursor =
                translate_reserved_range(memory, &mut out_len, region, cursor, kind, *reserved)?;
        }

        if cursor < region.end {
            push_translated_region(memory, &mut out_len, cursor, region.end, kind)?;
        }

        Ok(())
    })?;
    Ok(out_len)
}

fn translate_reserved_range(
    memory: &mut [MemoryRegion],
    out_len: &mut usize,
    region: BootloaderMemoryRegion,
    cursor: u64,
    kind: MemoryRegionKind,
    reserved: PhysRange,
) -> Result<u64, &'static str> {
    let start = reserved.start.max(region.start).max(cursor);
    let end = reserved.end.min(region.end);
    if end <= start {
        return Ok(cursor);
    }

    if cursor < start {
        push_translated_region(memory, out_len, cursor, start, kind)?;
    }
    push_translated_region(memory, out_len, start, end, MemoryRegionKind::Bootloader)?;
    Ok(end)
}

fn push_translated_region(
    memory: &mut [MemoryRegion],
    out_len: &mut usize,
    start: u64,
    end: u64,
    kind: MemoryRegionKind,
) -> Result<(), &'static str> {
    if end <= start {
        return Ok(());
    }

    if *out_len > 0 {
        let prev = &mut memory[*out_len - 1];
        if prev.end == start && prev.kind == kind {
            prev.end = end;
            return Ok(());
        }
    }
    let slot = memory
        .get_mut(*out_len)
        .ok_or("kernel_stub: translated memory map is too large")?;
    *slot = MemoryRegion { start, end, kind };
    *out_len += 1;

    Ok(())
}

fn translate_kernel_sections(
    image_base: u64,
    sections: &[SectionTable],
    output: &mut [KernelSection],
) -> Result<usize, &'static str> {
    for (idx, section) in sections.iter().enumerate() {
        let slot = output
            .get_mut(idx)
            .ok_or("kernel_stub: too many PE sections for handoff")?;
        *slot = KernelSection {
            name: section.name,
            virtual_address: section.virtual_address,
            virtual_size: section.virtual_size,
            raw_offset: section.pointer_to_raw_data,
            raw_size: section.size_of_raw_data,
            characteristics: section.characteristics,
            loaded_address: image_base + section.virtual_address as u64,
        };
    }

    Ok(sections.len())
}

fn translate_kernel_text_section(
    image_base: u64,
    sections: &[SectionTable],
) -> Optional<KernelTextSection> {
    for section in sections {
        if section.name == *b".text\0\0\0" {
            return Optional::Some(KernelTextSection {
                base: image_base + section.virtual_address as u64,
                size: max(section.virtual_size, section.size_of_raw_data) as u64,
            });
        }
    }
    Optional::None
}

fn translate_kernel_symbols(
    pe: &PE<'_>,
    imports: &mut [KernelSymbol],
    exports: &mut [KernelSymbol],
    strings: &mut [u8],
) -> Result<(usize, usize), &'static str> {
    let mut string_len = 0;
    let mut modules = BTreeMap::new();
    for (index, import) in pe.imports.iter().enumerate() {
        let slot = imports
            .get_mut(index)
            .ok_or("kernel_stub: kernel PE has too many imported symbols")?;
        let module = if let Some(module) = modules.get(import.dll) {
            *module
        } else {
            let module = store_kernel_symbol_string(strings, &mut string_len, import.dll)?;
            modules.insert(import.dll, module);
            module
        };
        let name = store_kernel_symbol_string(strings, &mut string_len, import.name.as_ref())?;
        *slot = KernelSymbol { name, module };
    }
    let module = store_kernel_symbol_string(strings, &mut string_len, pe.name.unwrap_or("kernel"))?;
    for (index, export) in pe.exports.iter().enumerate() {
        let slot = exports
            .get_mut(index)
            .ok_or("kernel_stub: kernel PE has too many exported symbols")?;
        let name = store_kernel_symbol_string(strings, &mut string_len, export.name.unwrap_or(""))?;
        *slot = KernelSymbol { name, module };
    }
    Ok((pe.imports.len(), pe.exports.len()))
}

fn store_kernel_symbol_string(
    storage: &mut [u8],
    used: &mut usize,
    value: &str,
) -> Result<KernelSymbolString, &'static str> {
    if value.is_empty() {
        return Ok(KernelSymbolString::empty());
    }
    let end = used
        .checked_add(value.len())
        .ok_or("kernel_stub: kernel symbol string storage overflow")?;
    let destination = storage
        .get_mut(*used..end)
        .ok_or("kernel_stub: kernel symbol strings exceed handoff storage")?;
    destination.copy_from_slice(value.as_bytes());
    *used = end;
    Ok(unsafe { KernelSymbolString::from_raw_parts(destination.as_ptr(), destination.len()) })
}

pub(crate) fn record_allocated_frame_range(phys: u64, size: u64) -> Result<(), &'static str> {
    unsafe {
        let end = phys
            .checked_add(size)
            .ok_or("kernel_stub: physical allocation range overflow")?;
        if ALLOCATED_RANGE_COUNT > 0 {
            let last = &mut ALLOCATED_RANGES[ALLOCATED_RANGE_COUNT - 1];
            if last.end == phys {
                last.end = end;
                return Ok(());
            }
        }

        if ALLOCATED_RANGE_COUNT >= MAX_ALLOCATED_RANGES {
            return Err("kernel_stub: too many physical allocation ranges");
        }
        ALLOCATED_RANGES[ALLOCATED_RANGE_COUNT] = PhysRange { start: phys, end };
        ALLOCATED_RANGE_COUNT += 1;
    }
    Ok(())
}

fn allocated_ranges() -> &'static [PhysRange] {
    unsafe {
        slice::from_raw_parts(
            addr_of_mut!(ALLOCATED_RANGES).cast::<PhysRange>(),
            ALLOCATED_RANGE_COUNT,
        )
    }
}

pub(crate) fn align_up(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    (value + align - 1) & !(align - 1)
}

struct Serial;

impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            ActivePlatform::write_debug_byte(byte);
        }
        Ok(())
    }
}

fn serial_println(message: &str) {
    serial_println_fmt(format_args!("{message}"));
}

fn serial_println_fmt(args: Arguments) {
    let mut serial = Serial;
    let _ = serial.write_fmt(args);
    let _ = serial.write_str("\r\n");
}

fn fatal<P: Platform>(message: &'static str) -> ! {
    serial_println(message);
    P::halt()
}
