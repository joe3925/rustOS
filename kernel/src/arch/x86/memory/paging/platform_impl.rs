use crate::memory::paging::types::{
    KernelVirtualLayout, MappingSize, PagingCapabilities, ResolvedMapping, TableReclaims, UserVmLayout,
};
use crate::platform::{AddressSpacePlatform, InterruptPlatform, PageTableFrameAllocator, PagingPlatform};
use kernel_types::arch::{AddressSpaceRoot, PageFlags, PhysAddr, VirtAddr};
use kernel_types::memory::{PhysicalMappingCache, RangeGeometry};
use kernel_types::status::{PageMapError, PageMapFailure};
use super::flags::page_flags_to_x86;
use super::layout::{
    HEAP_RANGE_END, HEAP_RANGE_START, KERNEL_SPACE_BASE, LOW_PHYSICAL_RESERVE_BYTES,
    MANAGED_KERNEL_RANGE_END, MANAGED_KERNEL_RANGE_START, MMIO_BASE,
};
use super::mapper::{
    INPUT_ADDRESS_BITS, X86TableAccess, X86TableFrames, input_address, mapping_level,
    page_error, root_table,
};
use super::super::super::interrupts::apic::local::{IpiDest, IpiKind, LAPIC};
use super::super::super::interrupts::vectors::TLB_FLUSH_VECTOR;
use super::super::super::platform::X86Platform;
use super::super::user_copy::leeward_user_copy;
use super::tables::paging_properties;
use x86_64::instructions::tlb::{flush, flush_all};
use x86_64::registers::control::{Cr4, Cr4Flags};
use x86_64_paging::{Amd64, Granule4KiB, PageTableFlags};
use x86_64_paging::paging::table::TableGeometry;
use x86_64_paging::paging::mapper::{Mapper, MapperError};
use x86_64_paging::paging::translation::walk::{WalkEntry, WalkOutputAddr, Walker};

const X86_MAPPING_SIZES_WITH_1G: [MappingSize; 3] = [
    MappingSize { bytes: 0x4000_0000 },
    MappingSize { bytes: 0x20_0000 },
    MappingSize { bytes: 0x1000 },
];

const X86_MAPPING_SIZES_WITHOUT_1G: [MappingSize; 2] = [
    MappingSize { bytes: 0x20_0000 },
    MappingSize { bytes: 0x1000 },
];

impl PagingPlatform for X86Platform {
    const BASE_PAGE_SIZE: u64 = 0x1000;
    const KERNEL_RANGE_GEOMETRY: RangeGeometry = RangeGeometry::new::<
        MANAGED_KERNEL_RANGE_START,
        MANAGED_KERNEL_RANGE_END,
        { Self::BASE_PAGE_SIZE },
    >();
    fn paging_capabilities() -> PagingCapabilities {
        PagingCapabilities {
            base_page_size: Self::BASE_PAGE_SIZE,
            virtual_address_bits: INPUT_ADDRESS_BITS,
            leaf_mapping_sizes: if paging_properties().supports_1g_pages {
                &X86_MAPPING_SIZES_WITH_1G
            } else {
                &X86_MAPPING_SIZES_WITHOUT_1G
            },
            supports_global_mappings: true,
            supports_execute_disable: true,
            supports_cache_attributes: true,
        }
    }

    fn kernel_virtual_layout() -> KernelVirtualLayout {
        KernelVirtualLayout {
            kernel_space_base: VirtAddr::new(KERNEL_SPACE_BASE),
            managed_kernel_range_start: VirtAddr::new(MANAGED_KERNEL_RANGE_START),
            managed_kernel_range_end: VirtAddr::new(MANAGED_KERNEL_RANGE_END),
            heap_range_start: VirtAddr::new(HEAP_RANGE_START),
            heap_range_end: VirtAddr::new(HEAP_RANGE_END),
            mmio_base: VirtAddr::new(MMIO_BASE),
            low_physical_reserve_bytes: LOW_PHYSICAL_RESERVE_BYTES,
        }
    }

    fn user_virtual_layout() -> UserVmLayout {
        UserVmLayout {
            start: 0x1000,
            end: 0x0000_8000_0000_0000,
            base_page_size: 0x1000,
            stack_alignment: 16,
        }
    }

    #[inline]
    unsafe fn try_copy_user_bytes(
        root: AddressSpaceRoot,
        dst: *mut u8,
        src: *const u8,
        len: usize,
    ) -> Option<Result<(), ()>> {
        if root == Self::kernel_root() || root != Self::current_root()
            || Cr4::read().contains(Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION)
        {
            return None;
        }
        let remaining = unsafe { leeward_user_copy(dst, src, len) };
        Some(if remaining == 0 { Ok(()) } else { Err(()) })
    }

    unsafe fn map_leaf<A: PageTableFrameAllocator>(
        root: AddressSpaceRoot,
        allocator: &mut A,
        virt: VirtAddr,
        phys: PhysAddr,
        size: MappingSize,
        flags: PageFlags,
        cache: Option<PhysicalMappingCache>,
    ) -> Result<(), PageMapError> {
        if virt.as_u64() < Self::user_virtual_layout().end
            && (flags.contains(PageFlags::GLOBAL)
                || (root != Self::kernel_root() && !flags.contains(PageFlags::USER_ACCESSIBLE)))
        {
            return Err(PageMapError::TranslationFailed);
        }
        Self::with_interrupts_disabled(|| {
            let mut reclaims = TableReclaims::new();
            let input = input_address(virt)?;
            let level = mapping_level(size)?;
            let leaf_flags = page_flags_to_x86(flags, cache) | PageTableFlags::PRESENT;
            let table_flags = PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | (leaf_flags & PageTableFlags::USER_ACCESSIBLE);
            let result = {
                let access = X86TableAccess;
                let frames = X86TableFrames {
                    allocator,
                    reclaims: &mut reclaims,
                };
                let mut page_mapper = Mapper::new_offline(root_table(root)?, access, frames)
                    .map_err(|_| PageMapError::TranslationFailed)?;
                page_mapper
                    .map_leaf(
                        input,
                        WalkOutputAddr::new(phys.as_u64()),
                        level,
                        leaf_flags,
                        table_flags,
                    )
                    .map(|_| ())
                    .map_err(|error| match error {
                        MapperError::Frame(PageMapError::NoMemory) => {
                            page_error(size, PageMapFailure::FrameAllocationFailed)
                        }
                        MapperError::AlreadyMapped { level: actual, .. }
                            if actual.is_before(level) =>
                        {
                            page_error(size, PageMapFailure::ParentEntryHugePage)
                        }
                        MapperError::AlreadyMapped { .. } => {
                            page_error(size, PageMapFailure::PageAlreadyMapped)
                        }
                        MapperError::Access(error) | MapperError::Frame(error) => error,
                        _ => PageMapError::TranslationFailed,
                    })
            };
            for &physical_address in reclaims.as_slice() {
                allocator.free_page_table_frame(physical_address);
            }
            result
        })
    }

    unsafe fn unmap_leaf<A: PageTableFrameAllocator>(
        root: AddressSpaceRoot,
        allocator: &mut A,
        virt: VirtAddr,
        size: MappingSize,
        table_reclaims: &mut TableReclaims,
    ) -> Result<Option<PhysAddr>, PageMapError> {
        Self::with_interrupts_disabled(|| {
            let access = X86TableAccess;
            let frames = X86TableFrames {
                allocator,
                reclaims: table_reclaims,
            };
            let mut page_mapper = Mapper::new_offline(root_table(root)?, access, frames)
                .map_err(|_| PageMapError::TranslationFailed)?;
            let input = input_address(virt)?;
            let Some(mapping) = page_mapper
                .translate(input)
                .map_err(|_| PageMapError::TranslationFailed)?
            else {
                return Ok(None);
            };
            if mapping.covered_input_base() != input.raw() || mapping.covered_size() != size.bytes {
                return Err(PageMapError::TranslationFailed);
            }
            let physical = PhysAddr::new(mapping.output_base().raw());
            unsafe { page_mapper.unmap(input) }
                .map_err(|_| PageMapError::TranslationFailed)?;
            Ok(Some(physical))
        })
    }

    fn resolve_mapping(root: AddressSpaceRoot, virt: VirtAddr) -> Option<ResolvedMapping> {
        Self::with_interrupts_disabled(|| {
            let walker = Walker::new(root_table(root).ok()?, X86TableAccess).ok()?;
            let mut walk = walker.start_at(input_address(virt).ok()?).ok()?;
            let mut user = true;
            let mut writable = true;
            let mut executable = true;
            loop {
                let entry = walk.step().ok()?;
                let flags = PageTableFlags::from_bits_retain(entry.info().raw());
                user &= flags.contains(PageTableFlags::USER_ACCESSIBLE);
                writable &= flags.contains(PageTableFlags::WRITABLE);
                executable &= !flags.contains(PageTableFlags::NO_EXECUTE);
                match entry {
                    WalkEntry::Invalid(_) => return None,
                    WalkEntry::Table(table) => walk.step_in(table).ok()?,
                    WalkEntry::Leaf(leaf) => return Some(ResolvedMapping {
                        cache: match (flags.contains(PageTableFlags::CACHE_DISABLE), flags.contains(PageTableFlags::WRITE_THROUGH)) {
                            (false, false) => Some(PhysicalMappingCache::Cached),
                            (true, false) => Some(PhysicalMappingCache::Uncached),
                            (true, true) => Some(PhysicalMappingCache::WriteCombining),
                            (false, true) => None,
                        },
                        mapping_size: TableGeometry::<Amd64, Granule4KiB>::level_span(leaf.level())?,
                        phys_addr: PhysAddr::new(walk.output(&leaf).ok()?.raw()),
                        user_readable: user,
                        user_writable: user && writable,
                        user_executable: user && executable,
                        writable,
                        executable,
                    }),
                }
            }
        })
    }

    fn local_flush_tlb_all(include_global: bool) {
        let cr4 = {
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { Cr4::read() }
        };
        if include_global && cr4.contains(Cr4Flags::PAGE_GLOBAL) {
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { Cr4::write(cr4 - Cr4Flags::PAGE_GLOBAL) };
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { Cr4::write(cr4) };
        } else {
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { flush_all() };
        }
    }

    fn local_flush_tlb_range(start: VirtAddr, size: u64, stride: u64) {
        let stride = if stride == 0 { return } else { stride };
        let mut addr = start.as_u64() & !(stride - 1);
        let Some(end) = start
            .as_u64()
            .checked_add(size)
            .and_then(|value| value.checked_add(stride - 1))
            .map(|value| value & !(stride - 1))
        else {
            Self::local_flush_tlb_all(false);
            return;
        };

        while addr < end {
            let Ok(virt) = x86_64::VirtAddr::try_new(addr) else {
                Self::local_flush_tlb_all(false);
                return;
            };
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { flush(virt) };
            let Some(next) = addr.checked_add(stride) else {
                Self::local_flush_tlb_all(false);
                return;
            };
            addr = next;
        }
    }

    fn broadcast_tlb_shootdown() -> bool {
        unsafe {
            if let Some(lapic) = LAPIC.get() {
                lapic.send_ipi(
                    IpiDest::AllExcludingSelf,
                    IpiKind::Fixed {
                        vector: TLB_FLUSH_VECTOR,
                    },
                );
                return true;
            }
        }
        false
    }
}
