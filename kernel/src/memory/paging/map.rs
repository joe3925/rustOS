
use crate::util::boot_info;
use core::mem::size_of;
use crate::platform::{ActivePlatform, PageTableFrameAllocator, PagingPlatform};
use kernel_types::arch::{PageFlags, PhysAddr, VirtAddr};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache, RangeReservation};
use kernel_types::status::{PageMapError, PageMapFailure};
use super::address_space::{AddressSpaceRoot, kernel_address_space_root};
use super::frame_alloc::{KernelFrameAllocator, KernelPageTableFrameAllocator};
use super::layout::{
    align_up_to_base_page, base_page_size, heap_range_end, heap_range_start, is_aligned,
    largest_mapping_size_for, supported_mapping_sizes,
};
use super::tlb::trigger_tlb_shootdown_range;
use super::types::{MappingSize, TableReclaims, UnmapFrameDisposition};
use super::virt_tracker::{reserve_auto_kernel_range, reserve_auto_kernel_range_aligned};

pub(crate) fn allocate_auto_kernel_mapping(
    size: u64,
    flags: PageFlags,
) -> Result<KernelMapping, PageMapError> {
    let aligned_size = align_up_to_base_page(size).ok_or(PageMapError::NoMemory)?;
    let reservation =
        reserve_auto_kernel_range(aligned_size).map_err(|_| PageMapError::NoMemory)?;
    allocate_kernel_mapping(reservation, 0, aligned_size, flags).map_err(|(_, error)| error)
}

pub(crate) fn allocate_auto_contiguous_kernel_mapping(
    size: u64,
    flags: PageFlags,
) -> Result<KernelMapping, PageMapError> {
    let aligned_size = align_up_to_base_page(size).ok_or(PageMapError::NoMemory)?;
    if aligned_size == 0 {
        return Err(PageMapError::NoMemory);
    }

    let frame_count = frame_count_for_bytes(aligned_size).ok_or(PageMapError::NoMemory)?;
    let mapping_size = largest_mapping_size_for(aligned_size, None);
    let phys_align_frames = frame_count_for_bytes(mapping_size).ok_or(PageMapError::NoMemory)?;

    let reservation = reserve_auto_kernel_range_aligned(aligned_size, mapping_size)
        .map_err(|_| PageMapError::NoMemory)?;
    let addr = reservation.start();

    let phys_base =
        KernelFrameAllocator::allocate_contiguous_frames_aligned(frame_count, phys_align_frames)
            .ok_or(PageMapError::NoMemory)?;

    if let Err(err) = unsafe {
        map_contiguous_physical_range(
            kernel_address_space_root(),
            addr,
            phys_base,
            aligned_size,
            flags,
            None,
        )
    } {
        unsafe {
            KernelFrameAllocator::free_mapping_frame(
                phys_base,
                MappingSize {
                    bytes: aligned_size,
                },
            );
        }
        return Err(err);
    }

    match unsafe { reservation.into_allocated_mapping(0, aligned_size) } {
        Ok(mapping) => Ok(mapping),
        Err(reservation) => {
            unsafe { unmap_kernel_range_unchecked(addr, aligned_size) };
            Err({
                drop(reservation);
                PageMapError::TranslationFailed
            })
        }
    }
}

pub(crate) unsafe fn commit_heap_range(
    addr: VirtAddr,
    size: u64,
    flags: PageFlags,
    ignore_already_mapped: bool,
) -> Result<(), PageMapError> {
    let end = addr
        .as_u64()
        .checked_add(size)
        .ok_or(PageMapError::NoMemory)?;
    if addr.as_u64() < heap_range_start().as_u64() || end > heap_range_end().as_u64() {
        return Err(PageMapError::NoMemory);
    }
    unsafe {
        map_range_inner(
            kernel_address_space_root(),
            addr,
            size,
            flags,
            ignore_already_mapped,
        )
    }
}

pub(crate) unsafe fn decommit_heap_range(
    addr: VirtAddr,
    size: u64,
) -> Result<(), PageMapError> {
    let end = addr
        .as_u64()
        .checked_add(size)
        .ok_or(PageMapError::NoMemory)?;
    if addr.as_u64() < heap_range_start().as_u64() || end > heap_range_end().as_u64() {
        return Err(PageMapError::NoMemory);
    }
    unsafe {
        unmap_range_with_disposition(
            kernel_address_space_root(),
            addr,
            size,
            UnmapFrameDisposition::FreeMappedFrame,
        )
    }
}

pub(in crate::memory) unsafe fn map_user_range_locked(
    root: AddressSpaceRoot,
    addr: VirtAddr,
    size: u64,
    flags: PageFlags,
    ignore_already_mapped: bool,
) -> Result<(), PageMapError> {
    unsafe { map_range_inner(root, addr, size, flags, ignore_already_mapped) }
}

pub(crate) unsafe fn map_kernel_range(
    addr: VirtAddr,
    size: u64,
    flags: PageFlags,
    ignore_already_mapped: bool,
) -> Result<(), PageMapError> {
    unsafe {
        map_range_inner(
            kernel_address_space_root(),
            addr,
            size,
            flags,
            ignore_already_mapped,
        )
    }
}

struct MappingRuns {
    previous: Option<PhysAddr>,
    count: usize,
    runs: [(u64, u64); 240],
}

unsafe fn map_range_inner(
    root: AddressSpaceRoot,
    addr: VirtAddr,
    size: u64,
    flags: PageFlags,
    ignore_already_mapped: bool,
) -> Result<(), PageMapError> {
    let mut virt = addr.as_u64();
    let mut remaining = align_up_to_base_page(size).ok_or(PageMapError::NoMemory)?;
    virt.checked_add(remaining).ok_or(PageMapError::NoMemory)?;
    let mut run_start = virt;
    let mut head: Option<PhysAddr> = None;
    let mut allocator = KernelPageTableFrameAllocator;
    let journal = |frame: PhysAddr| {
        (boot_info().arch_info.physical_memory_offset + frame.as_u64()) as *mut MappingRuns
    };
    let result = (|| {
        while remaining != 0 {
            if ignore_already_mapped {
                if let Some(mapping) = ActivePlatform::resolve_mapping(root, VirtAddr::new(virt)) {
                    if run_start != virt {
                        let full = head.is_none_or(|frame| unsafe {
                            let block = &*journal(frame);
                            block.count == block.runs.len()
                        });
                        if full {
                            assert!(size_of::<MappingRuns>() as u64 <= base_page_size());
                            let frame = KernelFrameAllocator::allocate_zeroed_base_frame()
                                .ok_or(PageMapError::NoMemory)?;
                            unsafe {
                                (&raw mut (*journal(frame)).previous).write(head);
                            }
                            head = Some(frame);
                        }
                        let block = unsafe { &mut *journal(head.unwrap()) };
                        block.runs[block.count] = (run_start, virt - run_start);
                        block.count += 1;
                    }
                    let skip = remaining.min(mapping.mapping_size - virt % mapping.mapping_size);
                    remaining -= skip;
                    virt += skip;
                    run_start = virt;
                    continue;
                }
            }
            let mut mapped_this_leaf = false;
            for &mapping_size in supported_mapping_sizes() {
                if !legal_mapping_size_for_virtual(mapping_size, virt, remaining) {
                    continue;
                }
                let Some(phys) = KernelFrameAllocator::allocate_mapping_frame(
                    mapping_size,
                    flags.contains(PageFlags::USER_ACCESSIBLE),
                ) else {
                    continue;
                };
                match unsafe {
                    ActivePlatform::map_leaf(
                        root, &mut allocator, VirtAddr::new(virt), phys, mapping_size, flags, None,
                    )
                } {
                    Ok(()) => {
                        virt += mapping_size.bytes;
                        remaining -= mapping_size.bytes;
                        mapped_this_leaf = true;
                        break;
                    }
                    Err(err) => {
                        unsafe { KernelFrameAllocator::free_mapping_frame(phys, mapping_size) };
                        if !should_try_smaller_mapping(&err) {
                            return Err(err);
                        }
                    }
                }
            }
            if !mapped_this_leaf {
                return Err(PageMapError::NoMemory);
            }
        }
        Ok(())
    })();

    let rollback = |start, len| unsafe {
        rollback_mapped_range(root, VirtAddr::new(start), len, UnmapFrameDisposition::FreeMappedFrame);
    };
    if result.is_err() {
        rollback(run_start, virt - run_start);
    }
    while let Some(frame) = head {
        let block = unsafe { &*journal(frame) };
        if result.is_err() {
            for &(start, len) in block.runs[..block.count].iter().rev() {
                rollback(start, len);
            }
        }
        head = block.previous;
        unsafe { KernelFrameAllocator::free_mapping_frame(frame, MappingSize { bytes: base_page_size() }) };
    }
    result
}

pub(crate) unsafe fn map_contiguous_physical_range(
    root: AddressSpaceRoot,
    virt_base: VirtAddr,
    phys_base: PhysAddr,
    size: u64,
    flags: PageFlags,
    cache: Option<PhysicalMappingCache>,
) -> Result<(), PageMapError> {
    let mut cur_virt = virt_base.as_u64();
    let mut cur_phys = phys_base.as_u64();
    let mut remaining = align_up_to_base_page(size).ok_or(PageMapError::NoMemory)?;
    let mut mapped_bytes = 0u64;
    let mut allocator = KernelPageTableFrameAllocator;

    while remaining > 0 {
        let mut mapped_this_leaf = false;

        for mapping_size in supported_mapping_sizes() {
            if !legal_mapping_size_for_existing(*mapping_size, cur_virt, cur_phys, remaining) {
                continue;
            }

            match unsafe {
                <ActivePlatform as PagingPlatform>::map_leaf(
                    root,
                    &mut allocator,
                    VirtAddr::new(cur_virt),
                    PhysAddr::new(cur_phys),
                    *mapping_size,
                    flags,
                    cache,
                )
            } {
                Ok(()) => {
                    cur_virt += mapping_size.bytes;
                    cur_phys += mapping_size.bytes;
                    remaining -= mapping_size.bytes;
                    mapped_bytes += mapping_size.bytes;
                    mapped_this_leaf = true;
                    break;
                }
                Err(err) if should_try_smaller_mapping(&err) => continue,
                Err(err) => {
                    unsafe {
                        rollback_mapped_range(
                            root,
                            virt_base,
                            mapped_bytes,
                            UnmapFrameDisposition::KeepFrame,
                        );
                    }
                    return Err(err);
                }
            }
        }

        if !mapped_this_leaf {
            unsafe {
                rollback_mapped_range(
                    root,
                    virt_base,
                    mapped_bytes,
                    UnmapFrameDisposition::KeepFrame,
                );
            }
            return Err(PageMapError::NoMemory);
        }
    }

    Ok(())
}

pub(crate) fn map_physical_into_reservation(
    reservation: RangeReservation,
    offset: u64,
    physical: PhysAddr,
    size: u64,
    flags: PageFlags,
    cache: Option<PhysicalMappingCache>,
) -> Result<KernelMapping, (RangeReservation, PageMapError)> {
    if !reservation.contains(offset, size) {
        return Err((reservation, PageMapError::TranslationFailed));
    }
    let virtual_address = VirtAddr::new(reservation.start().as_u64() + offset);
    if let Err(error) = unsafe {
        map_contiguous_physical_range(
            kernel_address_space_root(),
            virtual_address,
            physical,
            size,
            flags,
            cache,
        )
    } {
        return Err((reservation, error));
    }
    match unsafe { reservation.into_borrowed_mapping(offset, size) } {
        Ok(mapping) => Ok(mapping),
        Err(reservation) => {
            unsafe { unmap_kernel_range_keep_frames_unchecked(virtual_address, size) };
            Err((reservation, PageMapError::TranslationFailed))
        }
    }
}

pub(crate) fn allocate_kernel_mapping(
    reservation: RangeReservation,
    offset: u64,
    size: u64,
    flags: PageFlags,
) -> Result<KernelMapping, (RangeReservation, PageMapError)> {
    if !reservation.contains(offset, size) {
        return Err((reservation, PageMapError::TranslationFailed));
    }
    let virtual_address = VirtAddr::new(reservation.start().as_u64() + offset);
    if let Err(error) = unsafe { map_kernel_range(virtual_address, size, flags, false) } {
        return Err((reservation, error));
    }
    match unsafe { reservation.into_allocated_mapping(offset, size) } {
        Ok(mapping) => Ok(mapping),
        Err(reservation) => {
            unsafe { unmap_kernel_range_unchecked(virtual_address, size) };
            Err((reservation, PageMapError::TranslationFailed))
        }
    }
}

/// # Safety
/// `addr..addr + size` must be a live kernel mapping owned by the caller and
/// no references into it may survive this call.
pub(in crate::memory) unsafe fn unmap_user_range_locked(
    root: AddressSpaceRoot,
    addr: VirtAddr,
    size: u64,
) -> Result<(), PageMapError> {
    unsafe {
        unmap_range_with_disposition(root, addr, size, UnmapFrameDisposition::FreeUserReservation)
    }
}

pub(in crate::memory) unsafe fn unmap_borrowed(root: AddressSpaceRoot, base: VirtAddr, length: u64) {
    if length != 0 {
        unsafe { unmap_range_with_disposition(root, base, length, UnmapFrameDisposition::KeepFrame) }
            .expect("inconsistent borrowed mapping");
    }
}

pub(crate) unsafe fn unmap_kernel_range_unchecked(addr: VirtAddr, size: u64) {
    unsafe {
        unmap_range_with_disposition(
            kernel_address_space_root(),
            addr,
            size,
            UnmapFrameDisposition::FreeMappedFrame,
        )
        .expect("failed to unmap unchecked kernel virtual range");
    }
}

pub(crate) unsafe fn unmap_kernel_range_keep_frames_unchecked(addr: VirtAddr, size: u64) {
    unsafe {
        unmap_range_with_disposition(
            kernel_address_space_root(),
            addr,
            size,
            UnmapFrameDisposition::KeepFrame,
        )
        .expect("failed to unmap kernel virtual range while preserving mapped frames");
    }
}

pub(crate) unsafe fn unmap_kernel_reserved_range_unchecked(addr: VirtAddr, size: u64) {
    unsafe {
        unmap_range_with_disposition(
            kernel_address_space_root(),
            addr,
            size,
            UnmapFrameDisposition::ReleaseReservedFrame,
        )
        .expect("failed to unmap reserved kernel virtual range");
    }
}

unsafe fn unmap_range_with_disposition(
    root: AddressSpaceRoot,
    addr: VirtAddr,
    size: u64,
    disposition: UnmapFrameDisposition,
) -> Result<(), PageMapError> {
    let mut virt = addr.as_u64();
    let mut remaining = align_up_to_base_page(size).ok_or(PageMapError::NoMemory)?;

    let mut allocator = KernelPageTableFrameAllocator;
    let mut leaf_reclaims = [(PhysAddr::new(0), MappingSize { bytes: 0 }); 64];
    let mut leaf_count = 0;
    let mut table_reclaims = TableReclaims::new();
    let mut batch_start = addr;

    let result = (|| {
        while remaining > 0 {
            if leaf_count == leaf_reclaims.len() || table_reclaims.len > 28 {
                finish_unmap(
                    root, batch_start, virt - batch_start.as_u64(), disposition,
                    &mut allocator, &leaf_reclaims[..leaf_count], table_reclaims.as_slice(),
                );
                batch_start = VirtAddr::new(virt);
                leaf_count = 0;
                table_reclaims.len = 0;
            }
            let mut unmapped = false;
            let mut last_error = None;

            for mapping_size in supported_mapping_sizes() {
                if !legal_mapping_size_for_virtual(*mapping_size, virt, remaining) {
                    continue;
                }

                match unsafe {
                    <ActivePlatform as PagingPlatform>::unmap_leaf(
                        root,
                        &mut allocator,
                        VirtAddr::new(virt),
                        *mapping_size,
                        &mut table_reclaims,
                    )
                } {
                    Ok(Some(physical_address)) => {
                        leaf_reclaims[leaf_count] = (physical_address, *mapping_size);
                        leaf_count += 1;
                        virt += mapping_size.bytes;
                        remaining -= mapping_size.bytes;
                        unmapped = true;
                        break;
                    }

                    Ok(None) => {
                        if disposition != UnmapFrameDisposition::FreeUserReservation {
                            return Err(PageMapError::TranslationFailed);
                        }
                        virt += base_page_size();
                        remaining -= base_page_size();
                        unmapped = true;
                        break;
                    }

                    Err(error) => {
                        last_error = Some(error);
                    }
                }
            }

            if !unmapped {
                return Err(last_error.unwrap_or(PageMapError::TranslationFailed));
            }
        }
        Ok(())
    })();

    finish_unmap(
        root,
        batch_start,
        virt.saturating_sub(batch_start.as_u64()),
        disposition,
        &mut allocator,
        &leaf_reclaims[..leaf_count],
        table_reclaims.as_slice(),
    );

    result
}

pub(crate) fn identity_map_kernel_page(
    phys: PhysAddr,
    range: usize,
    flags: PageFlags,
) -> Result<(), PageMapError> {
    unsafe {
        map_contiguous_physical_range(
            kernel_address_space_root(),
            VirtAddr::new(phys.as_u64()),
            phys,
            range as u64,
            flags,
            None,
        )
    }
}

pub(crate) fn virt_to_phys(root: AddressSpaceRoot, addr: VirtAddr) -> Option<(u64, PhysAddr)> {
    let resolved = <ActivePlatform as PagingPlatform>::resolve_mapping(root, addr)?;
    Some((resolved.mapping_size, resolved.phys_addr))
}

pub(crate) fn kernel_virt_to_phys(addr: VirtAddr) -> Option<(u64, PhysAddr)> {
    virt_to_phys(kernel_address_space_root(), addr)
}

fn finish_unmap(
    root: AddressSpaceRoot,
    addr: VirtAddr,
    size: u64,
    disposition: UnmapFrameDisposition,
    allocator: &mut KernelPageTableFrameAllocator,
    leaf_reclaims: &[(PhysAddr, MappingSize)],
    table_reclaims: &[PhysAddr],
) {
    if size != 0 {
        trigger_tlb_shootdown_range(root, addr, size);
    }

    for (physical_address, mapping_size) in leaf_reclaims {
        match disposition {
            UnmapFrameDisposition::FreeMappedFrame | UnmapFrameDisposition::FreeUserReservation => unsafe {
                KernelFrameAllocator::free_mapping_frame(*physical_address, *mapping_size)
            },
            UnmapFrameDisposition::ReleaseReservedFrame => unsafe {
                KernelFrameAllocator::release_reserved_mapping_frame(
                    *physical_address,
                    *mapping_size,
                )
            },
            UnmapFrameDisposition::KeepFrame => {}
        }
    }

    for physical_address in table_reclaims {
        allocator.free_page_table_frame(*physical_address);
    }
}

fn legal_mapping_size_for_virtual(mapping_size: MappingSize, virt: u64, remaining: u64) -> bool {
    remaining >= mapping_size.bytes && is_aligned(virt, mapping_size.bytes)
}

fn legal_mapping_size_for_existing(
    mapping_size: MappingSize,
    virt: u64,
    phys: u64,
    remaining: u64,
) -> bool {
    legal_mapping_size_for_virtual(mapping_size, virt, remaining)
        && is_aligned(phys, mapping_size.bytes)
}

fn frame_count_for_bytes(bytes: u64) -> Option<usize> {
    let base = base_page_size();
    if bytes == 0 || bytes % base != 0 {
        return None;
    }
    usize::try_from(bytes / base).ok()
}

unsafe fn rollback_mapped_range(
    root: AddressSpaceRoot,
    addr: VirtAddr,
    size: u64,
    disposition: UnmapFrameDisposition,
) {
    if size != 0 {
        unsafe { unmap_range_with_disposition(root, addr, size, disposition) }
            .expect("failed to roll back mapped virtual range");
    }
}

fn should_try_smaller_mapping(err: &PageMapError) -> bool {
    matches!(
        err,
        PageMapError::Page4KiB(PageMapFailure::FrameAllocationFailed)
            | PageMapError::Page2MiB(PageMapFailure::FrameAllocationFailed)
            | PageMapError::Page1GiB(PageMapFailure::FrameAllocationFailed)
            | PageMapError::Page2MiB(PageMapFailure::PageAlreadyMapped)
            | PageMapError::Page1GiB(PageMapFailure::PageAlreadyMapped)
            | PageMapError::NoMemory
    )
}
