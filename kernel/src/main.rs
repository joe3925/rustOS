#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![feature(allocator_api)]
#![feature(core_intrinsics)]
#![test_runner(crate::test_runner)]
#![feature(const_trait_impl)]
#![feature(const_option_ops)]
#![feature(adt_const_params)]
#![allow(async_fn_in_trait)]
#![feature(thread_local)]
#![feature(specialization)]
#![allow(improper_ctypes, improper_ctypes_definitions)]

#[cfg(feature = "kernel-bench")]
use crate::benchmarking::boot::Phase;
use crate::platform::{ActivePlatform, Platform};
use crate::util::{KERNEL_INITIALIZED, panic_common};
use alloc::{format, vec};
use core::panic::PanicInfo;
use core::ptr::{addr_of_mut, copy_nonoverlapping};
use kernel_abi::{
    BOOT_ABI_VERSION, BootInfo, BootPayload, FrameBuffer, KernelSection, KernelSections, KernelSymbol, KernelSymbolString,
    KernelSymbols, MAX_BOOT_MEMORY_REGIONS, MAX_KERNEL_EXPORT_SYMBOLS, MAX_KERNEL_IMPORT_SYMBOLS,
    MAX_KERNEL_SECTIONS, MAX_KERNEL_SYMBOL_STRING_BYTES, MemoryRegion, MemoryRegions, Optional,
    LEEWARD_BOOT_INFO_MAGIC,
};
use lazy_static::lazy_static;
use spin::{Mutex, Once};
use util::init;

extern crate alloc;

mod arch;

mod benchmarking;
mod console;
mod crt;
mod debug_metadata;
mod drivers;
mod error;
mod executable;
mod exports;
mod file_system;
mod idt;
mod machine;
mod memory;
mod object_manager;
mod platform;
mod profiling;
mod registry;
mod scheduling;
mod security;
#[cfg(feature = "kernel-self-tests")]
mod self_checks;
mod static_handlers;
mod structs;
mod sync_platform;
mod syscalls;
mod util;

pub type ActiveBootInfo = BootInfo<<ActivePlatform as Platform>::BootArchInfo>;

struct SharedBootInfo(ActiveBootInfo);

unsafe impl Send for SharedBootInfo {}
unsafe impl Sync for SharedBootInfo {}

static BOOT_INFO: Once<SharedBootInfo> = Once::new();
static BOOT_FRAMEBUFFER: Mutex<Option<FrameBuffer>> = Mutex::new(None);
static mut BOOT_MEMORY_REGIONS: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS] =
    [MemoryRegion::empty(); MAX_BOOT_MEMORY_REGIONS];
static mut BOOT_KERNEL_SECTIONS: [KernelSection; MAX_KERNEL_SECTIONS] =
    [KernelSection::empty(); MAX_KERNEL_SECTIONS];
static mut BOOT_KERNEL_IMPORT_SYMBOLS: [KernelSymbol; MAX_KERNEL_IMPORT_SYMBOLS] =
    [KernelSymbol::empty(); MAX_KERNEL_IMPORT_SYMBOLS];
static mut BOOT_KERNEL_EXPORT_SYMBOLS: [KernelSymbol; MAX_KERNEL_EXPORT_SYMBOLS] =
    [KernelSymbol::empty(); MAX_KERNEL_EXPORT_SYMBOLS];
static mut BOOT_KERNEL_SYMBOL_STRING_BYTES: [u8; MAX_KERNEL_SYMBOL_STRING_BYTES] =
    [0; MAX_KERNEL_SYMBOL_STRING_BYTES];
static mut BOOT_KERNEL_SYMBOL_STRING_LEN: usize = 0;
static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());
struct PendingBootPayload(BootPayload);
unsafe impl Send for PendingBootPayload {}
static BOOT_PAYLOAD: Mutex<Option<PendingBootPayload>> = Mutex::new(None);
#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}
#[unsafe(export_name = env!("LEEWARD_KERNEL_ENTRY"))]
pub extern "C" fn kernel_pe_entry(boot_info: *const ActiveBootInfo) -> ! {
    #[cfg(feature = "kernel-bench")]
    Phase::Entry.mark();
    ActivePlatform::init_early_kernel();
    if boot_info.is_null() {
        panic!("kernel_pe_entry received a null boot info pointer");
    }

    let boot_info = unsafe { &*boot_info };
    if boot_info.magic != LEEWARD_BOOT_INFO_MAGIC || boot_info.version != BOOT_ABI_VERSION {
        panic!("kernel_pe_entry received an invalid boot info block");
    }
    unsafe {
        BOOT_INFO.call_once(|| SharedBootInfo(copy_boot_info(boot_info)));
        init();
    }

    loop {}
}
unsafe fn copy_boot_info(src: &ActiveBootInfo) -> ActiveBootInfo {
    unsafe {
        BOOT_KERNEL_SYMBOL_STRING_LEN = 0;

        let memory_regions = copy_memory_regions(&src.memory_regions);
        let kernel_imports = copy_kernel_symbols(
            &src.kernel_imports,
            addr_of_mut!(BOOT_KERNEL_IMPORT_SYMBOLS).cast::<KernelSymbol>(),
            MAX_KERNEL_IMPORT_SYMBOLS,
        );
        let kernel_exports = copy_kernel_symbols(
            &src.kernel_exports,
            addr_of_mut!(BOOT_KERNEL_EXPORT_SYMBOLS).cast::<KernelSymbol>(),
            MAX_KERNEL_EXPORT_SYMBOLS,
        );
        let kernel_sections = copy_kernel_sections_into(
            &src.kernel_sections,
            addr_of_mut!(BOOT_KERNEL_SECTIONS).cast::<KernelSection>(),
            MAX_KERNEL_SECTIONS,
        );

        *BOOT_PAYLOAD.lock() = Some(PendingBootPayload(src.payload));
        let framebuffer = copy_framebuffer(&src.framebuffer);
        if let Optional::Some(framebuffer) = framebuffer {
            *BOOT_FRAMEBUFFER.lock() = Some(framebuffer);
        }

        ActiveBootInfo {
            magic: src.magic,
            version: src.version,
            flags: src.flags,
            rsdp_addr: src.rsdp_addr,
            arch_info: src.arch_info,
            memory_regions,
            framebuffer: Optional::None,
            fdt_header: src.fdt_header,
            kernel_imports,
            kernel_exports,
            system_partition: src.system_partition,
            read_only: src.read_only,
            payload: BootPayload::empty(),
            kernel_addr: src.kernel_addr,
            kernel_len: src.kernel_len,
            kernel_image_offset: src.kernel_image_offset,
            kernel_image_base: src.kernel_image_base,
            kernel_image_size: src.kernel_image_size,
            kernel_entry: src.kernel_entry,
            kernel_text: src.kernel_text,
            kernel_sections,
            unix_seconds: src.unix_seconds,
            nanoseconds: src.nanoseconds,
            random_seed: src.random_seed,
        }
    }
}

unsafe fn copy_boot_array<T: Copy>(
    source: *const T,
    count: usize,
    destination: *mut T,
    capacity: usize,
) {
    assert!(
        count <= capacity,
        "kernel_pe_entry received too many boot array entries"
    );
    assert!(
        count == 0 || !source.is_null(),
        "kernel_pe_entry received a null boot array"
    );
    if count != 0 {
        unsafe { copy_nonoverlapping(source, destination, count) };
    }
}

unsafe fn copy_memory_regions(src: &MemoryRegions) -> MemoryRegions {
    let dst = addr_of_mut!(BOOT_MEMORY_REGIONS).cast::<MemoryRegion>();
    unsafe {
        copy_boot_array(src.as_ptr(), src.len(), dst, MAX_BOOT_MEMORY_REGIONS);
        MemoryRegions::from_raw_parts(dst, src.len())
    }
}

unsafe fn copy_kernel_symbols(
    src: &KernelSymbols,
    dst: *mut KernelSymbol,
    capacity: usize,
) -> KernelSymbols {
    unsafe {
        if src.len() > capacity {
            panic!("kernel_pe_entry received too many kernel symbols");
        }
        if !src.is_empty() && src.as_ptr().is_null() {
            panic!("kernel_pe_entry received a null kernel symbol array");
        }

        for i in 0..src.len() {
            let symbol = *src.as_ptr().add(i);
            dst.add(i).write(KernelSymbol {
                name: copy_kernel_symbol_string(symbol.name),
                module: copy_kernel_symbol_string(symbol.module),
            });
        }

        KernelSymbols::from_raw_parts(dst.cast_const(), src.len())
    }
}

unsafe fn copy_kernel_symbol_string(src: KernelSymbolString) -> KernelSymbolString {
    unsafe {
        if src.is_empty() {
            return KernelSymbolString::empty();
        }
        if src.as_ptr().is_null() {
            panic!("kernel_pe_entry received a null kernel symbol string");
        }

        let start = BOOT_KERNEL_SYMBOL_STRING_LEN;
        let end = start
            .checked_add(src.len())
            .expect("kernel symbol string storage overflow");
        if end > MAX_KERNEL_SYMBOL_STRING_BYTES {
            panic!("kernel_pe_entry received too much kernel symbol string data");
        }

        let dst = addr_of_mut!(BOOT_KERNEL_SYMBOL_STRING_BYTES)
            .cast::<u8>()
            .add(start);
        copy_nonoverlapping(src.as_ptr(), dst, src.len());
        BOOT_KERNEL_SYMBOL_STRING_LEN = end;

        KernelSymbolString::from_raw_parts(dst.cast_const(), src.len())
    }
}

unsafe fn copy_kernel_sections_into(
    src: &KernelSections,
    dst: *mut KernelSection,
    capacity: usize,
) -> KernelSections {
    unsafe {
        copy_boot_array(src.as_ptr(), src.len(), dst, capacity);
        KernelSections::from_raw_parts(dst.cast_const(), src.len())
    }
}

fn copy_framebuffer(src: &Optional<FrameBuffer>) -> Optional<FrameBuffer> {
    match src {
        Optional::Some(fb) => {
            Optional::Some(unsafe { FrameBuffer::new(fb.buffer_start(), fb.info()) })
        }
        Optional::None => Optional::None,
    }
}

#[cfg(test)]
pub fn test_runner(tests: &[&dyn Fn()]) {
    println!("Running {} tests", tests.len());
    for test in tests {
        test();
    }
}
const fn get_rva(addr: usize) -> usize {
    let base = <ActivePlatform as Platform>::KERNEL_IMAGE_BASE as usize;
    addr - base
}
#[macro_export]
macro_rules! export {
    ($($name:ident $(::<$($arg:ty),+>)?),* $(,)?) => {
        lazy_static::lazy_static! {
            pub static ref EXPORTS: Vec<kernel_types::memory::Export> = vec![
                $(
                    kernel_types::memory::Export {
                        name: stringify!($name).to_string(),
                        vaddr: $name $(::<$($arg),+>)? as *const () as usize,
                    },
                )*
            ];
        }
    };
}
