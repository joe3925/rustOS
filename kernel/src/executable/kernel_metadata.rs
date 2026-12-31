use alloc::string::ToString;
use alloc::vec::Vec;
use core::str::from_utf8;
use kernel_abi::arch::PE_MACHINE;
use kernel_types::arch::VirtAddr;
use kernel_types::memory::{PeInfo, PeSectionInfo};
use crate::util::boot_info;

pub(crate) fn kernel_pe_info() -> PeInfo {
    let boot = boot_info();
    let sections = boot
        .kernel_sections
        .as_slice()
        .iter()
        .map(|section| {
            let name_len = section
                .name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(section.name.len());
            let name = from_utf8(&section.name[..name_len])
                .unwrap_or("unknown")
                .to_string();

            PeSectionInfo {
                name,
                virtual_address: section.virtual_address,
                virtual_size: section.virtual_size,
                raw_offset: section.raw_offset,
                raw_size: section.raw_size,
                characteristics: section.characteristics,
            }
        })
        .collect();

    PeInfo {
        is_64: true,
        is_dll: false,
        machine: PE_MACHINE,
        characteristics: 0,
        time_date_stamp: 0,
        optional_magic: 0x20b,
        subsystem: 0,
        dll_characteristics: 0,
        preferred_image_base: boot.kernel_image_base,
        loaded_image_base: VirtAddr::new(boot.kernel_image_base),
        entry_rva: boot
            .kernel_entry
            .checked_sub(boot.kernel_image_base)
            .filter(|rva| *rva < boot.kernel_image_size)
            .and_then(|rva| u32::try_from(rva).ok())
            .unwrap_or_default(),
        size_of_image: boot.kernel_image_size.min(u32::MAX as u64) as u32,
        size_of_headers: 0,
        section_alignment: 0,
        file_alignment: 0,
        size_of_code: 0,
        size_of_initialized_data: 0,
        size_of_uninitialized_data: 0,
        stack_reserve: 0,
        stack_commit: 0,
        heap_reserve: 0,
        heap_commit: 0,
        aslr: false,
        relocated: false,
        sections,
        imports: Vec::new(),
        exports: Vec::new(),
        pdb: None,
        exception_rva: 0,
        exception_size: 0,
    }
}
