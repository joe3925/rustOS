use crate::{ActiveBootInfo, Segment, SegmentPerms, pages};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::max;
use core::ptr::addr_of_mut;
use goblin::pe::PE;
use goblin::pe::header::{COFF_MACHINE_ARM64, COFF_MACHINE_X86_64};
use goblin::pe::optional_header::MAGIC_64;
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, SectionTable};
use kernel_abi::arch::KERNEL_PE_BASE;
use kernel_abi::{
    KernelSection, KernelSections, KernelSymbol, KernelSymbolString, KernelSymbols,
    KernelTextSection, MAX_KERNEL_EXPORT_SYMBOLS, MAX_KERNEL_IMPORT_SYMBOLS, MAX_KERNEL_SECTIONS,
    MAX_KERNEL_SYMBOL_STRING_BYTES, Optional, PeTlsDirectory64,
};

static mut ABI_KERNEL_SECTIONS: [KernelSection; MAX_KERNEL_SECTIONS] =
    [KernelSection::empty(); MAX_KERNEL_SECTIONS];
static mut ABI_KERNEL_IMPORT_SYMBOLS: [KernelSymbol; MAX_KERNEL_IMPORT_SYMBOLS] =
    [KernelSymbol::empty(); MAX_KERNEL_IMPORT_SYMBOLS];
static mut ABI_KERNEL_EXPORT_SYMBOLS: [KernelSymbol; MAX_KERNEL_EXPORT_SYMBOLS] =
    [KernelSymbol::empty(); MAX_KERNEL_EXPORT_SYMBOLS];
static mut ABI_KERNEL_SYMBOL_STRING_BYTES: [u8; MAX_KERNEL_SYMBOL_STRING_BYTES] =
    [0; MAX_KERNEL_SYMBOL_STRING_BYTES];

pub fn load(bytes: &[u8], info: &mut ActiveBootInfo) -> Result<Vec<Segment>, &'static str> {
    let pe = PE::parse(bytes).map_err(|_| "invalid kernel PE")?;
    let opt = pe
        .header
        .optional_header
        .as_ref()
        .ok_or("missing PE header")?;
    let machine = if cfg!(target_arch = "aarch64") {
        COFF_MACHINE_ARM64
    } else {
        COFF_MACHINE_X86_64
    };
    let size = opt.windows_fields.size_of_image as usize;
    let base = opt.windows_fields.image_base;
    if !pe.is_64
        || pe.is_lib
        || opt.standard_fields.magic != MAGIC_64
        || pe.header.coff_header.machine != machine
        || base != KERNEL_PE_BASE
        || size == 0
        || size % 4096 != 0
        || pe.entry == 0
        || pe.entry as usize >= size
        || pe.sections.len() > MAX_KERNEL_SECTIONS
        || opt
            .data_directories
            .get_delay_import_descriptor()
            .is_some_and(|d| d.virtual_address != 0 && d.size != 0)
    {
        return Err("invalid kernel architecture, layout or entry");
    }
    let image = pages(size)?;
    let headers = opt.windows_fields.size_of_headers as usize;
    image
        .get_mut(..headers)
        .ok_or("oversized headers")?
        .copy_from_slice(bytes.get(..headers).ok_or("truncated headers")?);
    let mut permissions = alloc::vec![SegmentPerms { write:false, execute:false };size / 4096];
    let mut end = headers;
    for section in &pe.sections {
        let rva = section.virtual_address as usize;
        let src = section.pointer_to_raw_data as usize;
        let raw = section.size_of_raw_data as usize;
        let extent = raw.max(section.virtual_size as usize);
        if extent == 0 {
            continue;
        }
        if rva < end || rva % 4096 != 0 || rva + extent > size {
            return Err("overlapping or invalid PE section");
        }
        end = rva + extent;
        image[rva..rva + raw]
            .copy_from_slice(bytes.get(src..src + raw).ok_or("truncated section")?);
        let perms = SegmentPerms {
            write: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            execute: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
        };
        if perms.write && perms.execute {
            return Err("writable executable kernel section");
        }
        permissions[rva / 4096..end.div_ceil(4096)].fill(perms);
    }
    if !permissions[pe.entry as usize / 4096].execute {
        return Err("kernel entry is not executable");
    }
    if let Some(tls) = pe.tls_data.as_ref() {
        let raw = tls.image_tls_directory;
        let index = raw.address_of_index;
        let start = raw.start_address_of_raw_data;
        let finish = raw.end_address_of_raw_data;
        let callbacks = raw.address_of_callbacks;
        if ((start != 0 || finish != 0)
            && (start < base || finish < start || finish > base + size as u64))
            || (callbacks != 0 && !(base..base + size as u64).contains(&callbacks))
        {
            return Err("invalid kernel TLS directory");
        }
        if index != 0 {
            let offset = index.checked_sub(base).ok_or("invalid TLS index")? as usize;
            image
                .get_mut(offset..offset + 4)
                .ok_or("invalid TLS index")?
                .fill(0);
        }
        info.arch_info.pe_tls_directory = Optional::Some(PeTlsDirectory64 {
            start_address_of_raw_data: start,
            end_address_of_raw_data: finish,
            address_of_index: index,
            address_of_callbacks: callbacks,
            size_of_zero_fill: raw.size_of_zero_fill,
            characteristics: raw.characteristics,
        });
    }
    let (sections, imports, exports, strings) = unsafe {
        (
            &mut *addr_of_mut!(ABI_KERNEL_SECTIONS),
            &mut *addr_of_mut!(ABI_KERNEL_IMPORT_SYMBOLS),
            &mut *addr_of_mut!(ABI_KERNEL_EXPORT_SYMBOLS),
            &mut *addr_of_mut!(ABI_KERNEL_SYMBOL_STRING_BYTES),
        )
    };
    let count = translate_kernel_sections(base, &pe.sections, sections)?;
    let (ni, ne) = translate_kernel_symbols(&pe, imports, exports, strings)?;
    unsafe {
        info.kernel_sections = KernelSections::from_raw_parts(sections.as_ptr(), count);
        info.kernel_imports = KernelSymbols::from_raw_parts(imports.as_ptr(), ni);
        info.kernel_exports = KernelSymbols::from_raw_parts(exports.as_ptr(), ne);
    }
    info.kernel_text = translate_kernel_text_section(base, &pe.sections);
    info.kernel_image_base = base;
    info.kernel_addr = image.as_ptr() as u64;
    info.kernel_len = size as u64;
    info.kernel_image_size = size as u64;
    info.kernel_entry = base + pe.entry as u64;
    let mut segments = Vec::new();
    let mut first = 0;
    while first < permissions.len() {
        let perms = permissions[first];
        let mut next = first + 1;
        while next < permissions.len() && permissions[next] == perms {
            next += 1;
        }
        let offset = first as u64 * 4096;
        segments.push(Segment {
            virt: base + offset,
            phys: info.kernel_addr + offset,
            size: (next - first) as u64 * 4096,
            perms,
        });
        first = next;
    }
    Ok(segments)
}

fn translate_kernel_sections(
    image_base: u64,
    sections: &[SectionTable],
    output: &mut [KernelSection],
) -> Result<usize, &'static str> {
    for (idx, section) in sections.iter().enumerate() {
        let slot = output
            .get_mut(idx)
            .ok_or("too many PE sections for handoff")?;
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
            .ok_or("kernel PE has too many imported symbols")?;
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
            .ok_or("kernel PE has too many exported symbols")?;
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
        .ok_or("kernel symbol string storage overflow")?;
    let destination = storage
        .get_mut(*used..end)
        .ok_or("kernel symbol strings exceed handoff storage")?;
    destination.copy_from_slice(value.as_bytes());
    *used = end;
    Ok(unsafe { KernelSymbolString::from_raw_parts(destination.as_ptr(), destination.len()) })
}
