use crate::framebuffer::FRAMEBUFFER;
use crate::mapper::{
    BootConfig, BootMapperInvalidation, BootPlanner, IdentityTableAccess, MappingKind,
    MappingPrimitive, OffsetTableAccess, UefiTablePool, UnavailableTableProvider, Vmsa64,
};
use crate::{ActiveBootInfo, Segment, SegmentPerms, exit};
use aarch64_cpu::registers::{MAIR_EL1, TCR_EL1, TTBR1_EL1};
use aarch64_vmsa::config::granule::Granule4KiB;
use aarch64_vmsa::mapper::Offline;
use core::arch::asm;
use core::convert::Infallible;
pub use kernel_abi::arch::Aarch64BootArchInfo as ArchInfo;
use kernel_abi::{FrameBuffer, Optional};
use tock_registers::interfaces::Readable;
use uefi::boot;
use uefi::mem::memory_map::{MemoryMap, MemoryMapOwned, MemoryType};

pub const OFFSET: u64 = 0xFFFF_4000_0000_0000;

pub fn enter(
    info: &mut ActiveBootInfo,
    segments: &[Segment],
    stack: u64,
    image_start: u64,
    len: u64,
    memory_map: &MemoryMapOwned,
) -> Result<Infallible, &'static str> {
    let image_end = image_start + len;
    let physical_memory_len = info.arch_info.physical_memory_len;
    if physical_memory_len > 0x4000_0000_0000 {
        return Err("physical map exceeds kernel layout");
    }
    let data = SegmentPerms {
        write: true,
        execute: false,
    };
    let code = SegmentPerms {
        write: true,
        execute: true,
    };
    let output_addr_bits = match (TCR_EL1.get() >> 32) & 0x7 {
        0 => 32,
        1 => 36,
        2 => 40,
        3 => 42,
        4 => 44,
        5 => 48,
        6 => 52,
        _ => return Err("translation configuration"),
    };
    let mut mapper =
        BootPlanner::<Vmsa64, Granule4KiB>::new(BootConfig::default(), 48, output_addr_bits)
            .map_err(|_| "translation configuration")?;
    let (mapping, mapping_config) = mapper.mapping_parts_mut();

    for segment in segments {
        mapping
            .map_kernel_range(
                mapping_config,
                segment.virt,
                segment.phys,
                segment.size,
                segment.perms,
                MappingKind::Normal,
            )
            .map_err(|_| "kernel mapping")?;
    }
    for descriptor in memory_map.entries() {
        if !transition_memory_type(descriptor.ty) || descriptor.page_count == 0 {
            continue;
        }
        let start = descriptor.phys_start;
        let len = descriptor
            .page_count
            .checked_mul(boot::PAGE_SIZE as u64)
            .ok_or("transition mapping")?;
        let end = start.checked_add(len).ok_or("transition mapping")?;

        map_transition_part(
            mapping,
            mapping_config,
            start,
            core::cmp::min(end, image_start),
            data,
        )?;
        map_transition_part(
            mapping,
            mapping_config,
            core::cmp::max(start, image_start),
            core::cmp::min(end, image_end),
            code,
        )?;
        map_transition_part(
            mapping,
            mapping_config,
            core::cmp::max(start, image_end),
            end,
            data,
        )?;
    }

    mapping
        .map_kernel_range(
            mapping_config,
            OFFSET,
            0,
            physical_memory_len,
            data,
            MappingKind::Normal,
        )
        .map_err(|_| "physical memory mapping")?;
    if let Optional::Some(fb) = &info.framebuffer {
        let start = fb.buffer_start();
        let offset = start & 4095;
        let len = (fb.info().byte_len as u64 + offset)
            .checked_next_multiple_of(4096)
            .ok_or("framebuffer size")?;
        let ram = memory_map.entries().any(|d| {
            transition_memory_type(d.ty)
                && d.phys_start <= start
                && start + fb.info().byte_len as u64 <= d.phys_start + d.page_count * 4096
        });
        let kind = if ram {
            MappingKind::Normal
        } else if mapping_config.mair.to_le_bytes().contains(&0x44) {
            MappingKind::WriteCombining
        } else {
            MappingKind::Device
        };
        mapping
            .map_kernel_range(mapping_config, FRAMEBUFFER, start - offset, len, data, kind)
            .map_err(|_| "framebuffer mapping")?;
        info.framebuffer =
            Optional::Some(unsafe { FrameBuffer::new(FRAMEBUFFER + offset, fb.info()) });
    }
    mapping
        .map_kernel_range(
            mapping_config,
            0x0900_0000,
            0x0900_0000,
            4096,
            data,
            MappingKind::Device,
        )
        .map_err(|_| "UART mapping")?;
    let root = mapper.root();
    info.arch_info.root_table = root.addr().raw();
    info.arch_info.input_addr_bits = root.addr_bits();
    info.arch_info.output_addr_bits = root.output_addr_bits();
    info.arch_info.granule_shift = 12;
    unsafe {
        let ctr: u64;
        asm!("mrs {}, ctr_el0",out(reg) ctr);
        let step = 4 << ((ctr >> 16) & 15);
        for address in (info.kernel_addr..info.kernel_addr + info.kernel_len).step_by(step) {
            asm!("dc cvau, {}",in(reg) address);
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", "msr daifset, #0xf");
        exit(info);
        if mapper
            .install(
                OffsetTableAccess::new(OFFSET, physical_memory_len),
                UnavailableTableProvider,
                BootMapperInvalidation,
            )
            .is_err()
        {
            loop {
                asm!("wfe");
            }
        }
        info.arch_info.mair_el1 = MAIR_EL1.get();
        info.arch_info.tcr_el1 = TCR_EL1.get();
        info.arch_info.ttbr1_el1 = TTBR1_EL1.get();
        asm!("mov sp, {stack}", "br {entry}",
            in("x0") info as *const ActiveBootInfo, stack=in(reg) stack+OFFSET,
            entry=in(reg) info.kernel_entry, options(noreturn));
    }
}

fn map_transition_part(
    mapping: &mut MappingPrimitive<
        Vmsa64,
        Granule4KiB,
        IdentityTableAccess<Vmsa64, Granule4KiB>,
        UefiTablePool<Granule4KiB>,
        Offline,
    >,
    config: &BootConfig,
    start: u64,
    end: u64,
    permissions: SegmentPerms,
) -> Result<(), &'static str> {
    if start >= end {
        return Ok(());
    }
    mapping
        .map_kernel_range(
            config,
            start,
            start,
            end - start,
            permissions,
            MappingKind::Normal,
        )
        .map_err(|_| "transition mapping")
}

fn transition_memory_type(memory_type: MemoryType) -> bool {
    matches!(
        memory_type,
        MemoryType::LOADER_CODE
            | MemoryType::LOADER_DATA
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::RUNTIME_SERVICES_CODE
            | MemoryType::RUNTIME_SERVICES_DATA
            | MemoryType::ACPI_RECLAIM
            | MemoryType::ACPI_NON_VOLATILE
    )
}
