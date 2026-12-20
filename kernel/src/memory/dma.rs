#[path = "dma_faults.rs"]
pub(crate) mod faults;
use kernel_types::pnp::IommuFaultRecord;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::mem::replace;
use alloc::vec::Vec;
use crate::drivers::pnp::device::DevNodeExt;
use crate::machine::machine_info;
use crate::memory::device_mmu::{
    DeviceMmuAttachment, DeviceMmuBackendInfo, DeviceMmuDeviceIdentity, DeviceMmuDomain,
    DeviceMmuError, DeviceMmuMapPermissions, DeviceMmuSystem, MappingRecord,
};
use crate::platform::discover_required_device_mmu;
use kernel_types::device::DeviceObject;
use kernel_types::dma::{
    DMA_IOMMU_VENDOR_ARM_SMMU, DMA_PCI_IDENTITY_FLAG_BUS_MASTER_CAPABLE, DeviceMmuPlatformDeviceIdentity, DmaBufferView,
    DmaCleanupRetained, DmaConstraints, DmaDirection, DmaDeviceHandle, DmaDeviceState, DmaMapError, DmaMappedBuffer, DmaMappingStrategy,
    DmaPciDeviceIdentity, IoBufferBacking, IoBufferDmaMappingLayout, IoBufferStorage, PhysicalFrameExtent,
};
use kernel_types::error::DriverErrorKind;
use kernel_types::pnp::DeviceFaultClass;
use spin::{Mutex, Once};

static DMA_MANAGER: Once<DmaManager> = Once::new();

pub fn init_dma_manager() {
    faults::init();
    let _ = DMA_MANAGER.call_once(DmaManager::new);
}
pub fn get_info() -> DeviceMmuBackendInfo {
    manager().get_info()
}
pub fn register_pci_pdo(
    pdo: &Arc<DeviceObject>,
    identity: DmaPciDeviceIdentity,
) -> Result<(), DriverErrorKind> {
    manager().register_pci_pdo(pdo, identity)
}
pub fn register_platform_pdo(
    pdo: &Arc<DeviceObject>,
    identity: DeviceMmuPlatformDeviceIdentity,
) -> Result<(), DriverErrorKind> {
    manager().register_platform_pdo(pdo, identity)
}
pub fn open_device_handle(device: &Arc<DeviceObject>) -> Result<DmaDeviceHandle, DriverErrorKind> {
    manager().open_device_handle(device)
}

pub(crate) fn map_persistent_mmio(
    device: DmaDeviceHandle,
    physical_address: u64,
) -> Result<u64, DeviceMmuError> {
    manager().map_persistent_mmio(device, physical_address)
}

pub fn query_device_state(device: &Arc<DeviceObject>) -> Option<DmaDeviceState> {
    manager().query_device_state(device)
}

pub(crate) struct DmaQuiesced {
    device: Arc<DeviceObject>,
    generation: u64,
}

impl DmaQuiesced {
    pub(crate) fn covers(&self, device: &Arc<DeviceObject>) -> bool {
        Arc::ptr_eq(&self.device, device) && self.generation == device.generation()
    }
}

pub(crate) fn quiesce_device(device: &Arc<DeviceObject>) -> Result<Option<DmaQuiesced>, DriverErrorKind> {
    let Some(manager) = DMA_MANAGER.get() else { return Ok(None); };
    let pdo = resolve_hardware_pdo(device)?;
    let entry = manager.state.lock().devices.get(&device_key(&pdo)).cloned();
    let Some(entry) = entry else { return Ok(None); };
    let mut runtime = entry.runtime.lock();
    if matches!(runtime.activation, DomainActivation::Inactive) {
        manager.ensure_domain(&entry, &mut runtime).map_err(|_| DriverErrorKind::DeviceError)?;
    }
    runtime.unregistering = true;
    runtime.isolate(&manager.device_mmu).map_err(|_| DriverErrorKind::DeviceError)?;
    Ok(Some(DmaQuiesced { generation: pdo.generation(), device: pdo }))
}

pub fn unregister_device(device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
    manager().unregister_device(device)
}

pub fn set_dma_address_mask(device: &Arc<DeviceObject>, mask: u64) -> Result<(), DriverErrorKind> {
    if mask == 0 || mask & mask.wrapping_add(1) != 0 {
        return Err(DriverErrorKind::InvalidParameter);
    }
    let key = device_key(&resolve_hardware_pdo(device)?);
    let state = manager().state.lock();
    let registration = state.devices.get(&key).ok_or(DriverErrorKind::NoSuchDevice)?;
    let mut runtime = registration.runtime.lock();
    if runtime.unregistering || runtime.in_flight_operations != 0
        || runtime.persistent_mmio.iter().any(Option::is_some)
        || state.pending_unmaps.iter().any(|slot| {
            matches!(slot, MappingSlot::Live(mapping) | MappingSlot::Retained(mapping) if mapping.device_key == key)
        })
    {
        return Err(DriverErrorKind::DeviceNotReady);
    }
    runtime.address_mask = mask;
    Ok(())
}

pub fn map_persistent_contiguous_backing<'backing, 'data>(
    device: &Arc<DeviceObject>,
    backing: &'backing IoBufferBacking<'data>,
) -> Result<(), DmaMapError>
where
    'data: 'backing,
{
    if backing.is_empty() {
        return Err(DmaMapError::InvalidSize);
    }

    let buffer = backing
        .create_phys_bidirectional(0, backing.len())
        .map_err(|_| DmaMapError::InvalidSize)?;

    let view = buffer
        .dma_buffer_view()
        .map_err(|_| DmaMapError::InvalidSize)?;

    let mapped = map_buffer(device, &view, DmaMappingStrategy::SingleContiguous, true)?;
    let Err((_, mapped)) = backing.attach_persistent_dma_mapping(mapped) else {
        return Ok(());
    };
    mapped.unmap().map_err(|_| DmaMapError::CleanupRetained)?;
    Err(DmaMapError::InvalidSize)
}

pub fn map_buffer(
    device: &Arc<DeviceObject>,
    buffer: &DmaBufferView<'_>,
    strategy: DmaMappingStrategy,
    persistent: bool,
) -> Result<DmaMappedBuffer, DmaMapError> {
    let m = manager();

    let key = match resolve_hardware_pdo(device) {
        Ok(pdo) => device_key(&pdo),
        Err(_) => return Err(DmaMapError::NoIommu),
    };

    let active = m.begin_mapping(key)?;
    let (slot, address_mask) = {
        let mut state = m.state.lock();
        let mut runtime = active.guard.registration.runtime.lock();
        if persistent && runtime.persistent_slot.is_some() {
            return Err(DmaMapError::PersistentBackingInUse);
        }
        let index = match state.free_slot {
            Some(index) => {
                let MappingSlot::Free(next) = state.pending_unmaps[index] else { unreachable!() };
                state.free_slot = next;
                state.pending_unmaps[index] = MappingSlot::Busy;
                index
            }
            None => {
                state.pending_unmaps.try_reserve(1).map_err(|_| DmaMapError::RemappingUnavailable)?;
                state.pending_unmaps.push(MappingSlot::Busy);
                state.pending_unmaps.len() - 1
            }
        };
        if persistent {
            runtime.persistent_slot = Some(index);
        }
        (index, runtime.address_mask)
    };
    let mut pending = PendingUnmap {
        device_key: key,
        domain: active.domain.clone(),
        records: PendingMappingRecords::new(),
        storage: buffer.storage(),
    };
    let prepared = prepare_dma_mapping(
        &m.device_mmu, &active.domain, buffer, strategy, address_mask, &mut pending.records,
    );
    let layout = match prepared {
        Ok(layout) => layout,
        Err(err) => {
            rollback_mappings(slot, pending, &active.guard.registration)
                .map_err(|_| DmaMapError::CleanupRetained)?;
            return Err(err);
        }
    };
    let mut state = m.state.lock();
    if active.guard.registration.runtime.lock().unregistering
        || pending.storage.as_ref().is_some_and(|storage| storage.is_quarantined())
    {
        drop(state);
        rollback_mappings(slot, pending, &active.guard.registration)
            .map_err(|_| DmaMapError::CleanupRetained)?;
        return Err(DmaMapError::NoIommu);
    }
    state.pending_unmaps[slot] = MappingSlot::Live(pending);
    Ok(unsafe { DmaMappedBuffer::new(layout, active.pdo, unmap_trampoline, slot) })
}

fn prepare_dma_mapping(
    device_mmu: &DeviceMmuSystem,
    domain: &Arc<DeviceMmuDomain>,
    buffer: &DmaBufferView<'_>,
    strategy: DmaMappingStrategy,
    address_mask: u64,
    records: &mut PendingMappingRecords,
) -> Result<IoBufferDmaMappingLayout, DmaMapError> {
    let device_page_size_u64 = domain.device_page_size();
    let device_page_size =
        usize::try_from(device_page_size_u64).map_err(|_| DmaMapError::InvalidSize)?;

    if device_page_size > u32::MAX as usize {
        return Err(DmaMapError::InvalidSize);
    }

    let iommu_page_count = validate_dma_buffer(buffer, device_page_size)?;
    let buffer_len = buffer.len();

    let Some(map_size) = (iommu_page_count as u64).checked_mul(device_page_size_u64) else {
        return Err(DmaMapError::InvalidSize);
    };

    let mut constraints = match strategy {
        DmaMappingStrategy::Constrained(constraints) => constraints,
        _ => DmaConstraints::default(),
    };
    constraints.max_address = constraints.max_address.min(address_mask);
    if !constraints.alignment.is_power_of_two()
        || constraints.boundary != 0 && !constraints.boundary.is_power_of_two()
    {
        return Err(DmaMapError::InvalidSize);
    }
    if let DmaMappingStrategy::Constrained(_) = strategy {
        let offset = first_dma_page_offset(buffer, device_page_size).ok_or(DmaMapError::InvalidSize)? as u64;
        if offset % constraints.alignment != 0 {
            return Err(DmaMapError::InvalidSize);
        }
        if constraints.boundary != 0 {
            if buffer_len as u64 > constraints.boundary - offset % constraints.boundary {
                return Err(DmaMapError::InvalidSize);
            }
            if constraints.boundary < device_page_size_u64 {
                constraints.boundary = 0;
            }
        }
    }
    let map_iova = |records: &mut PendingMappingRecords| {
        let iova_base = domain.alloc_iova(map_size, None, constraints).ok_or(DmaMapError::RemappingUnavailable)?;
        if let Err(error) = records.push_range(iova_base, iommu_page_count, device_page_size, false) {
            records.len = 0;
            domain.free_iova(iova_base, map_size);
            return Err(error);
        }
        map_buffer_frames_to_iova(device_mmu, domain, iova_base, buffer, device_page_size)?;
        Ok(iova_base)
    };

    let layout = match strategy {
        DmaMappingStrategy::SingleContiguous | DmaMappingStrategy::Constrained(_) => {
            if buffer_len > u32::MAX as usize {
                return Err(DmaMapError::InvalidSize);
            }

            if !buffer_supports_contiguous_iova(buffer, device_page_size) {
                return Err(DmaMapError::RemappingUnavailable);
            }

            let iova_base = map_iova(records)?;

            let Some(page_offset) = first_dma_page_offset(buffer, device_page_size) else {
                return Err(DmaMapError::InvalidSize);
            };

            IoBufferDmaMappingLayout::Contiguous {
                dma_addr: iova_base + page_offset as u64,
                byte_len: buffer_len,
            }
        }
        DmaMappingStrategy::ScatterGather => {
            let iova_base = map_iova(records)?;

            IoBufferDmaMappingLayout::ScatterGather {
                iova_base,
                page_size: device_page_size,
            }
        }
        DmaMappingStrategy::ContiguousChunks { chunk_size } => {
            if chunk_size == 0 {
                return Err(DmaMapError::InvalidSize);
            }

            if (chunk_size % device_page_size) != 0 {
                return Err(DmaMapError::ChunkSizeNotPageAligned { chunk_size });
            }

            if (buffer_len % chunk_size) != 0 {
                return Err(DmaMapError::UnalignedChunkSize {
                    buffer_len,
                    chunk_size,
                });
            }

            if chunk_size > u32::MAX as usize {
                return Err(DmaMapError::InvalidSize);
            }

            if !buffer_supports_contiguous_iova(buffer, device_page_size) {
                return Err(DmaMapError::RemappingUnavailable);
            }

            let chunk_count = buffer_len / chunk_size;

            let iova_base = map_iova(records)?;

            let Some(page_offset) = first_dma_page_offset(buffer, device_page_size) else {
                return Err(DmaMapError::InvalidSize);
            };

            IoBufferDmaMappingLayout::FixedChunks {
                dma_addr: iova_base + page_offset as u64,
                chunk_len: chunk_size as u32,
                count: chunk_count,
            }
        }
        DmaMappingStrategy::FullIdentity => {
            map_identity_frames(device_mmu, domain, buffer, device_page_size, records, constraints)?;
            IoBufferDmaMappingLayout::IdentityExtents
        }
    };

    if records.is_empty() {
        return Err(DmaMapError::RemappingUnavailable);
    }
    device_mmu.invalidate_domain(domain).map_err(map_device_mmu_error)?;
    Ok(layout)
}

extern "C" fn unmap_trampoline(
    device: &Arc<DeviceObject>,
    slot: usize,
) -> Result<(), DmaCleanupRetained> {
    let m = manager();
    let (pending, guard) = {
        let mut state = m.state.lock();
        let MappingSlot::Live(pending) = replace(&mut state.pending_unmaps[slot], MappingSlot::Busy) else {
            panic!("DMA mapping owner lost its cleanup slot");
        };
        assert_eq!(pending.device_key, device_key(device));
        let registration = state.devices.get(&pending.device_key)
            .cloned()
            .expect("DMA cleanup lost device registration");
        {
            let mut runtime = registration.runtime.lock();
            runtime.in_flight_operations = runtime.in_flight_operations.checked_add(1)
                .expect("DMA operation count overflow");
        }
        (pending, InFlightDmaGuard { registration })
    };
    rollback_mappings(slot, pending, &guard.registration)
}

fn map_device_mmu_error(err: DeviceMmuError) -> DmaMapError {
    match err {
        DeviceMmuError::NoBackingFrame | DeviceMmuError::IovaSpaceExhausted => {
            DmaMapError::RemappingUnavailable
        }
        DeviceMmuError::InvalidRange => DmaMapError::InvalidSize,
        DeviceMmuError::NotMapped
        | DeviceMmuError::HardwareError
        | DeviceMmuError::Unsupported
        | DeviceMmuError::InvalidDevice
        | DeviceMmuError::InvalidDomain => DmaMapError::NoIommu,
    }
}

fn validate_dma_buffer(
    buffer: &DmaBufferView<'_>,
    device_page_size: usize,
) -> Result<usize, DmaMapError> {
    if buffer.is_empty() {
        return Err(DmaMapError::InvalidSize);
    }

    let mut described_len = 0usize;
    let mut region_count = 0usize;

    for region in buffer.regions() {
        if region.is_empty() {
            continue;
        }

        let frames = region.page_frames();
        if frames.is_empty() {
            return Err(DmaMapError::InvalidSize);
        }

        described_len = described_len
            .checked_add(region.len())
            .ok_or(DmaMapError::InvalidSize)?;

        region_count += 1;
    }

    if region_count == 0 || described_len != buffer.len() {
        return Err(DmaMapError::InvalidSize);
    }

    if !buffer_frames_cover_extents(buffer) {
        return Err(DmaMapError::InvalidSize);
    }

    covered_iommu_page_count_for_buffer(buffer, device_page_size).ok_or(DmaMapError::InvalidSize)
}
fn for_each_buffer_extent<F>(buffer: &DmaBufferView<'_>, mut f: F) -> Result<(), DmaMapError>
where
    F: FnMut(&[PhysicalFrameExtent], usize, usize) -> Result<(), DmaMapError>,
{
    for region in buffer.regions() {
        if region.is_empty() {
            continue;
        }

        let frames = region.page_frames();
        let frame_offset = region.frame_offset();
        let byte_len = region.len();

        f(frames, frame_offset, byte_len)?;
    }

    Ok(())
}

fn buffer_frames_cover_extents(buffer: &DmaBufferView<'_>) -> bool {
    for_each_buffer_extent(buffer, |frames, frame_offset, byte_len| {
        if frames_cover_buffer(frames, frame_offset, byte_len) {
            Ok(())
        } else {
            Err(DmaMapError::InvalidSize)
        }
    })
    .is_ok()
}

fn first_dma_page_offset(buffer: &DmaBufferView<'_>, device_page_size: usize) -> Option<usize> {
    if device_page_size == 0 {
        return None;
    }

    for region in buffer.regions() {
        if !region.is_empty() {
            return Some(region.frame_offset() % device_page_size);
        }
    }

    None
}

fn buffer_supports_contiguous_iova(buffer: &DmaBufferView<'_>, device_page_size: usize) -> bool {
    if device_page_size == 0 {
        return false;
    }

    let mut logical_len = 0usize;
    let mut first_offset = None;

    for region in buffer.regions() {
        if region.is_empty() {
            continue;
        }

        let byte_len = region.len();
        let start_offset = region.frame_offset() % device_page_size;

        match first_offset {
            Some(_) if start_offset != 0 => return false,
            None => first_offset = Some(start_offset),
            _ => {}
        }

        let Some(next_logical_len) = logical_len.checked_add(byte_len) else {
            return false;
        };

        logical_len = next_logical_len;

        if logical_len < buffer.len() {
            let Some(total_offset) = first_offset.unwrap_or(0).checked_add(logical_len) else {
                return false;
            };

            if (total_offset % device_page_size) != 0 {
                return false;
            }
        }
    }

    first_offset.is_some() && logical_len == buffer.len()
}

fn frames_cover_buffer(
    frames: &[PhysicalFrameExtent],
    frame_offset: usize,
    buffer_len: usize,
) -> bool {
    if buffer_len == 0 {
        return true;
    }

    let Some(first) = frames.first() else {
        return false;
    };

    if frame_offset >= first.len() as usize {
        return false;
    }

    let mut available = (first.len() as usize).saturating_sub(frame_offset);

    for frame in &frames[1..] {
        if available >= buffer_len {
            return true;
        }

        available = available.saturating_add(frame.len() as usize);
    }

    available >= buffer_len
}

fn covered_iommu_page_count_for_buffer(
    buffer: &DmaBufferView<'_>,
    device_page_size: usize,
) -> Option<usize> {
    let mut total = 0usize;

    for_each_buffer_extent(buffer, |frames, frame_offset, byte_len| {
        let Some(count) =
            covered_iommu_page_count(frames, frame_offset, byte_len, device_page_size)
        else {
            return Err(DmaMapError::InvalidSize);
        };

        total = total.checked_add(count).ok_or(DmaMapError::InvalidSize)?;

        Ok(())
    })
    .ok()?;

    Some(total)
}

fn covered_iommu_page_count(
    frames: &[PhysicalFrameExtent],
    frame_offset: usize,
    buffer_len: usize,
    device_page_size: usize,
) -> Option<usize> {
    let mut total = 0usize;

    for_each_covered_page_run(
        frames,
        frame_offset,
        buffer_len,
        device_page_size,
        |_, page_count| {
            total = total
                .checked_add(page_count)
                .ok_or(DmaMapError::InvalidSize)?;

            Ok(())
        },
    )
    .ok()?;

    Some(total)
}

fn for_each_covered_page_run<F>(
    frames: &[PhysicalFrameExtent],
    frame_offset: usize,
    buffer_len: usize,
    device_page_size: usize,
    mut f: F,
) -> Result<(), DmaMapError>
where
    F: FnMut(u64, usize) -> Result<(), DmaMapError>,
{
    let mut remaining = buffer_len;
    let mut offset = frame_offset as u64;

    for frame in frames {
        if remaining == 0 {
            return Ok(());
        }

        if offset >= frame.len() {
            return Err(DmaMapError::InvalidSize);
        }

        let start = frame.physical_address() + offset;
        let bytes = remaining.min((frame.len() - offset) as usize);
        let device_page_size_u64 = device_page_size as u64;
        let page_base = align_down_u64(start, device_page_size_u64);
        let page_end = align_up_u64(start + bytes as u64, device_page_size_u64)?;
        let page_count = ((page_end - page_base) / device_page_size_u64) as usize;

        f(page_base, page_count)?;

        remaining -= bytes;
        offset = 0;
    }

    if remaining == 0 {
        Ok(())
    } else {
        Err(DmaMapError::InvalidSize)
    }
}

fn map_phys_run_to_iova(
    device_mmu: &DeviceMmuSystem,
    domain: &Arc<DeviceMmuDomain>,
    iova_base: u64,
    phys_base: u64,
    page_count: usize,
    device_page_size: usize,
    direction: DmaDirection,
) -> Result<(), DmaMapError> {
    let len = (page_count as u64)
        .checked_mul(device_page_size as u64)
        .ok_or(DmaMapError::InvalidSize)?;

    device_mmu
        .map_range(
            domain,
            iova_base,
            phys_base,
            len,
            match direction {
                DmaDirection::ToDevice => DeviceMmuMapPermissions::Read,
                DmaDirection::FromDevice => DeviceMmuMapPermissions::Write,
                DmaDirection::Bidirectional => DeviceMmuMapPermissions::ReadWrite,
            },
        )
        .map_err(map_device_mmu_error)
}

fn map_buffer_frames_to_iova(
    device_mmu: &DeviceMmuSystem,
    domain: &Arc<DeviceMmuDomain>,
    iova_base: u64,
    buffer: &DmaBufferView<'_>,
    device_page_size: usize,
) -> Result<(), DmaMapError> {
    let mut iova_cursor = iova_base;

    for_each_buffer_extent(buffer, |frames, frame_offset, byte_len| {
        for_each_covered_page_run(
            frames,
            frame_offset,
            byte_len,
            device_page_size,
            |phys_base, page_count| {
                map_phys_run_to_iova(
                    device_mmu,
                    domain,
                    iova_cursor,
                    phys_base,
                    page_count,
                    device_page_size,
                    buffer.direction,
                )?;

                let advance = page_count
                    .checked_mul(device_page_size)
                    .ok_or(DmaMapError::InvalidSize)?;
                iova_cursor = iova_cursor
                    .checked_add(advance as u64)
                    .ok_or(DmaMapError::InvalidSize)?;

                Ok(())
            },
        )
    })
}

fn map_identity_frames(
    device_mmu: &DeviceMmuSystem,
    domain: &Arc<DeviceMmuDomain>,
    buffer: &DmaBufferView<'_>,
    device_page_size: usize,
    records: &mut PendingMappingRecords,
    constraints: DmaConstraints,
) -> Result<(), DmaMapError> {
    let described = for_each_buffer_extent(buffer, |frames, frame_offset, byte_len| {
        for_each_covered_page_run(
            frames,
            frame_offset,
            byte_len,
            device_page_size,
            |phys_base, page_count| {
                records.push_or_extend_identity(phys_base, page_count, device_page_size)
            },
        )
    });
    let count = replace(&mut records.len, 0);
    described?;
    for index in 0..count {
        let record = records.records[index];
        let bytes = record.page_count as u64 * domain.device_page_size();
        domain.alloc_iova(bytes, Some(record.iova_base), constraints).ok_or(DmaMapError::RemappingUnavailable)?;
        records.len += 1;
        map_phys_run_to_iova(
            device_mmu, domain, record.iova_base, record.iova_base,
            record.page_count as usize, device_page_size, buffer.direction,
        )?;
    }
    Ok(())
}

fn rollback_mappings(
    slot: usize,
    pending: PendingUnmap,
    registration: &RegisteredDmaDevice,
) -> Result<(), DmaCleanupRetained> {
    let m = manager();
    let domain = &pending.domain;
    for rec in pending.records.as_slice() {
        if m.device_mmu.unmap_range(domain, rec.iova_base, rec.page_count).is_err() {
            let failure = DmaCleanupRetained {
                domain_id: domain.domain_id(),
                translation_unit: domain.translation_unit_index(),
            };
            let borrowed = pending.storage.is_none();
            let isolated = {
                let mut state = m.state.lock();
                let mut runtime = registration.runtime.lock();
                runtime.unregistering = true;
                let isolated = runtime.isolate(&m.device_mmu);
                if isolated.is_err() {
                    if let Some(storage) = &pending.storage {
                        storage.quarantine();
                    }
                }
                state.pending_unmaps[slot] = MappingSlot::Retained(pending);
                isolated
            };
            faults::report(failure.translation_unit, None, DeviceFaultClass::TranslationUnit,
                IommuFaultRecord::Software { domain: failure.domain_id });
            if borrowed {
                isolated.expect("DMA isolation failed while a borrowed buffer is still accessible");
            }
            return Err(failure);
        }
    }
    let records = pending.records.as_slice();
    if let Some(first) = records.first() {
        if first.is_identity {
            for rec in records {
                domain.free_iova(rec.iova_base, rec.page_count as u64 * domain.device_page_size());
            }
        } else {
            let pages: u64 = records.iter().map(|rec| rec.page_count as u64).sum();
            domain.free_iova(first.iova_base, pages * domain.device_page_size());
        }
    }
    let mut state = m.state.lock();
    let mut runtime = registration.runtime.lock();
    if runtime.persistent_slot == Some(slot) {
        runtime.persistent_slot = None;
    }
    state.release_slot(slot);
    Ok(())
}

fn align_down_u64(value: u64, align: u64) -> u64 {
    debug_assert!(align != 0);
    value - (value % align)
}

fn align_up_u64(value: u64, align: u64) -> Result<u64, DmaMapError> {
    debug_assert!(align != 0);

    value
        .checked_add(align - 1)
        .map(|v| v - (v % align))
        .ok_or(DmaMapError::InvalidSize)
}

fn manager() -> &'static DmaManager {
    DMA_MANAGER
        .get()
        .expect("DMA manager used before device-MMU initialization")
}

struct DmaManager {
    device_mmu: DeviceMmuSystem,
    state: Mutex<DmaManagerState>,
}

impl DmaManager {
    fn new() -> Self {
        Self {
            device_mmu: discover_required_device_mmu(
                machine_info(),
            ),
            state: Mutex::new(DmaManagerState::new()),
        }
    }
    fn get_info(&self) -> DeviceMmuBackendInfo {
        self.device_mmu.info()
    }
    fn register_pci_pdo(
        &self,
        pdo: &Arc<DeviceObject>,
        identity: DmaPciDeviceIdentity,
    ) -> Result<(), DriverErrorKind> {
        if compute_pci_requester_id(identity.bus, identity.device, identity.function)
            != identity.requester_id
        {
            return Err(DriverErrorKind::InvalidParameter);
        }

        if (identity.flags & DMA_PCI_IDENTITY_FLAG_BUS_MASTER_CAPABLE) == 0 {
            return Err(DriverErrorKind::InvalidParameter);
        }

        let key = device_key(pdo);
        let mut state = self.state.lock();

        if let Some(existing) = state.devices.get(&key) {
            if let DeviceMmuDeviceIdentity::Pci(previous) = existing.identity {
                if previous.segment == identity.segment && previous.requester_id == identity.requester_id
                    && previous.config_space_phys == identity.config_space_phys { return Ok(()); }
            }
            return Err(DriverErrorKind::InvalidParameter);
        }
        state.devices.insert(
            key,
            Arc::new(RegisteredDmaDevice {
                pdo: pdo.clone(),
                identity: DeviceMmuDeviceIdentity::Pci(identity),
                fault_epoch: faults::next_epoch(),
                runtime: Mutex::new(RegisteredDmaRuntime::new()),
            }),
        );

        Ok(())
    }
    fn register_platform_pdo(
        &self,
        pdo: &Arc<DeviceObject>,
        identity: DeviceMmuPlatformDeviceIdentity,
    ) -> Result<(), DriverErrorKind> {
        if identity.iommu_id_count == 0 {
            return Err(DriverErrorKind::InvalidParameter);
        }

        let key = device_key(pdo);
        let mut state = self.state.lock();

        if let Some(existing) = state.devices.get(&key) {
            return if existing.identity == DeviceMmuDeviceIdentity::Platform(identity) { Ok(()) }
                else { Err(DriverErrorKind::InvalidParameter) };
        }
        state.devices.insert(
            key,
            Arc::new(RegisteredDmaDevice {
                pdo: pdo.clone(),
                identity: DeviceMmuDeviceIdentity::Platform(identity),
                fault_epoch: faults::next_epoch(),
                runtime: Mutex::new(RegisteredDmaRuntime::new()),
            }),
        );

        Ok(())
    }
    fn open_device_handle(
        &self,
        device: &Arc<DeviceObject>,
    ) -> Result<DmaDeviceHandle, DriverErrorKind> {
        let pdo = resolve_hardware_pdo(device)?;
        let key = device_key(&pdo);
        let state = self.state.lock();

        let Some(entry) = state.devices.get(&key) else {
            return Err(DriverErrorKind::NoSuchDevice);
        };

        if !entry.pdo.is_removed() {
            Ok(DmaDeviceHandle(key as u64))
        } else {
            Err(DriverErrorKind::NoSuchDevice)
        }
    }

    fn query_device_state(&self, device: &Arc<DeviceObject>) -> Option<DmaDeviceState> {
        let pdo = resolve_hardware_pdo(device).ok()?;
        let key = device_key(&pdo);
        let state = self.state.lock();
        let entry = state.devices.get(&key)?.clone();

        if entry.pdo.is_removed() {
            return None;
        }

        let runtime = entry.runtime.lock();
        let domain = runtime.activation.domain();

        Some(DmaDeviceState {
            registered: 1,
            activated: matches!(runtime.activation, DomainActivation::Attached { .. }) as u8,
            iommu_vendor: self.device_mmu.public_vendor_code(),
            quiesced: matches!(runtime.activation, DomainActivation::Isolated(_)) as u8,
            remapper_index: domain
                .map(|domain| domain.translation_unit_index())
                .unwrap_or(u32::MAX),
            active_mappings: state
                .pending_unmaps
                .iter()
                .filter(|slot| matches!(slot, MappingSlot::Live(pending) | MappingSlot::Retained(pending) if pending.device_key == key))
                .count() as u32,
            reserved1: 0,
            domain_id: domain.map(|domain| domain.domain_id()).unwrap_or(0),
        })
    }

    fn unregister_device(&self, device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
        let pdo = resolve_hardware_pdo(device)?;
        let key = device_key(&pdo);
        let mut state = self.state.lock();
        let entry = state.devices.get(&key).cloned().ok_or(DriverErrorKind::NoSuchDevice)?;
        let mut runtime = entry.runtime.lock();
        runtime.unregistering = true;
        if runtime.in_flight_operations != 0 || state.pending_unmaps.iter().any(|slot| {
            matches!(slot, MappingSlot::Live(pending) if pending.device_key == key)
        }) {
            return Err(DriverErrorKind::DeviceNotReady);
        }
        runtime.isolate(&self.device_mmu).map_err(|_| DriverErrorKind::DeviceError)?;
        let retired = runtime.activation.domain().cloned();
        if let Some(domain) = &retired {
            self.device_mmu.destroy_domain(domain).map_err(|_| DriverErrorKind::DeviceError)?;
            runtime.activation = DomainActivation::Isolated(None);
        }
        drop(runtime);
        state.devices.remove(&key);
        if let Some(domain) = retired {
            while let Some(slot) = state.pending_unmaps.iter().position(|slot| {
                matches!(slot, MappingSlot::Retained(pending) if Arc::ptr_eq(&pending.domain, &domain))
            }) {
                let pending = state.release_slot(slot);
                drop(state);
                drop(pending);
                state = self.state.lock();
            }
        }
        Ok(())
    }

    fn ensure_domain(
        &self,
        registration: &RegisteredDmaDevice,
        runtime: &mut RegisteredDmaRuntime,
    ) -> Result<Arc<DeviceMmuDomain>, DeviceMmuError> {
        if runtime.unregistering {
            return Err(DeviceMmuError::InvalidDevice);
        }

        match &runtime.activation {
            DomainActivation::Attached { domain, .. } => return Ok(domain.clone()),
            DomainActivation::Inactive => {}
            _ => return Err(DeviceMmuError::InvalidDevice),
        }

        let identity = registration.identity;
        let domain = self.device_mmu.create_domain(identity)?;

        self.device_mmu.service_faults();
        let attachment = match self.device_mmu.attach_device(&domain, identity) {
            Ok(attachment) => attachment,
            Err(err) => {
                if self.device_mmu.destroy_domain(&domain).is_err() {
                    runtime.activation = DomainActivation::FailedAttach(domain);
                    runtime.unregistering = true;
                }
                return Err(err);
            }
        };

        runtime.activation = DomainActivation::Attached { domain: domain.clone(), attachment };
        let (first, count) = match identity {
            DeviceMmuDeviceIdentity::Platform(identity) if self.device_mmu.public_vendor_code() != DMA_IOMMU_VENDOR_ARM_SMMU => (identity.iommu_id_base, identity.iommu_id_count),
            _ => (attachment.attachment_id as u32, 1),
        };
        if faults::publish_owner(registration, attachment.translation_unit_index, first, count).is_err() {
            runtime.unregistering = true;
            return Err(DeviceMmuError::NoBackingFrame);
        }

        Ok(domain)
    }

    fn map_persistent_mmio(
        &self,
        device: DmaDeviceHandle,
        physical_address: u64,
    ) -> Result<u64, DeviceMmuError> {
        if device.0 == 0 {
            return Err(DeviceMmuError::InvalidDevice);
        }

        let key = usize::try_from(device.0).map_err(|_| DeviceMmuError::InvalidDevice)?;
        let registration = {
            let state = self.state.lock();
            state
                .devices
                .get(&key)
                .cloned()
                .ok_or(DeviceMmuError::InvalidDevice)?
        };

        if registration.pdo.is_removed() {
            return Err(DeviceMmuError::InvalidDevice);
        }

        let mut runtime = registration.runtime.lock();
        let domain = self.ensure_domain(&registration, &mut runtime)?;
        if !faults::unit_available(domain.translation_unit_index()) { return Err(DeviceMmuError::HardwareError); }
        let page_size = domain.device_page_size();

        let phys_page = physical_address & !(page_size - 1);
        let page_offset = physical_address - phys_page;

        if let Some(mapping) = runtime
            .persistent_mmio
            .iter()
            .flatten()
            .find(|mapping| mapping.phys_page == phys_page)
        {
            return mapping
                .iova_page
                .checked_add(page_offset)
                .ok_or(DeviceMmuError::InvalidRange);
        }

        let slot = runtime
            .persistent_mmio
            .iter()
            .position(Option::is_none)
            .ok_or(DeviceMmuError::NoBackingFrame)?;

        let iova_page = domain
            .alloc_iova(page_size, None, DmaConstraints {
                max_address: runtime.address_mask,
                ..DmaConstraints::default()
            })
            .ok_or(DeviceMmuError::IovaSpaceExhausted)?;

        if let Err(err) = self.device_mmu.map_mmio_range(
            &domain,
            iova_page,
            phys_page,
            page_size,
            DeviceMmuMapPermissions::Write,
        ) {
            if self.device_mmu.unmap_range(&domain, iova_page, 1).is_ok() {
                domain.free_iova(iova_page, page_size);
            } else {
                runtime.persistent_mmio[slot] = Some(PersistentMmioMapping { phys_page, iova_page });
                runtime.unregistering = true;
                faults::report(domain.translation_unit_index(), None,
                    DeviceFaultClass::TranslationUnit, IommuFaultRecord::Mapping { domain: domain.domain_id(), iova: iova_page, physical: phys_page });
            }
            return Err(err);
        }

        runtime.persistent_mmio[slot] = Some(PersistentMmioMapping {
            phys_page,
            iova_page,
        });

        iova_page
            .checked_add(page_offset)
            .ok_or(DeviceMmuError::InvalidRange)
    }

    fn begin_mapping(&self, key: usize) -> Result<ActiveDmaMapping, DmaMapError> {
        let registration = {
            let state = self.state.lock();
            state
                .devices
                .get(&key)
                .cloned()
                .ok_or(DmaMapError::NoIommu)?
        };

        let pdo = registration.pdo.clone();
        if pdo.is_removed() { return Err(DmaMapError::NoIommu); }
        let domain = {
            let mut runtime = registration.runtime.lock();
            let domain = self
                .ensure_domain(&registration, &mut runtime)
                .map_err(map_device_mmu_error)?;
            if !faults::unit_available(domain.translation_unit_index()) { return Err(DmaMapError::NoIommu); }

            runtime.in_flight_operations = runtime
                .in_flight_operations
                .checked_add(1)
                .ok_or(DmaMapError::InvalidSize)?;

            domain
        };

        Ok(ActiveDmaMapping {
            pdo,
            domain,
            guard: InFlightDmaGuard { registration },
        })
    }


}

struct DmaManagerState {
    devices: BTreeMap<usize, Arc<RegisteredDmaDevice>>,
    pending_unmaps: Vec<MappingSlot>,
    free_slot: Option<usize>,
}

impl DmaManagerState {
    fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            pending_unmaps: Vec::new(),
            free_slot: None,
        }
    }

    fn release_slot(&mut self, index: usize) -> MappingSlot {
        let next = self.free_slot.replace(index);
        replace(&mut self.pending_unmaps[index], MappingSlot::Free(next))
    }
}

enum MappingSlot {
    Free(Option<usize>),
    Busy,
    Live(PendingUnmap),
    Retained(PendingUnmap),
}

struct RegisteredDmaDevice {
    pdo: Arc<DeviceObject>,
    identity: DeviceMmuDeviceIdentity,
    fault_epoch: u64,
    runtime: Mutex<RegisteredDmaRuntime>,
}

const MAX_PERSISTENT_MMIO_MAPPINGS: usize = 4;

#[derive(Clone, Copy)]
struct PersistentMmioMapping {
    phys_page: u64,
    iova_page: u64,
}

enum DomainActivation {
    Inactive,
    Attached { domain: Arc<DeviceMmuDomain>, attachment: DeviceMmuAttachment },
    FailedAttach(Arc<DeviceMmuDomain>),
    Isolated(Option<Arc<DeviceMmuDomain>>),
}

impl DomainActivation {
    fn domain(&self) -> Option<&Arc<DeviceMmuDomain>> {
        match self {
            Self::Attached { domain, .. } | Self::FailedAttach(domain) => Some(domain),
            Self::Isolated(domain) => domain.as_ref(),
            Self::Inactive => None,
        }
    }
}

struct RegisteredDmaRuntime {
    activation: DomainActivation,
    persistent_slot: Option<usize>,
    address_mask: u64,
    persistent_mmio: [Option<PersistentMmioMapping>; MAX_PERSISTENT_MMIO_MAPPINGS],
    unregistering: bool,
    in_flight_operations: usize,
}

impl RegisteredDmaRuntime {
    fn new() -> Self {
        Self {
            activation: DomainActivation::Inactive,
            persistent_slot: None,
            address_mask: u64::MAX,
            persistent_mmio: [None; MAX_PERSISTENT_MMIO_MAPPINGS],
            unregistering: false,
            in_flight_operations: 0,
        }
    }

    fn isolate(&mut self, system: &DeviceMmuSystem) -> Result<(), DeviceMmuError> {
        self.activation = match &self.activation {
            DomainActivation::Attached { domain, attachment } => {
                system.detach_device(domain, *attachment)?;
                DomainActivation::Isolated(Some(domain.clone()))
            }
            DomainActivation::FailedAttach(domain) => {
                system.destroy_domain(domain)?;
                DomainActivation::Isolated(None)
            }
            DomainActivation::Inactive | DomainActivation::Isolated(_) => return Ok(()),
        };
        Ok(())
    }
}

struct ActiveDmaMapping {
    pdo: Arc<DeviceObject>,
    domain: Arc<DeviceMmuDomain>,
    guard: InFlightDmaGuard,
}

struct InFlightDmaGuard {
    registration: Arc<RegisteredDmaDevice>,
}

impl Drop for InFlightDmaGuard {
    fn drop(&mut self) {
        let mut runtime = self.registration.runtime.lock();
        runtime.in_flight_operations = runtime.in_flight_operations.saturating_sub(1);
    }
}

const MAX_MAPPING_RECORDS: usize = 64;

const EMPTY_MAPPING_RECORD: MappingRecord = MappingRecord {
    iova_base: 0,
    page_count: 0,
    is_identity: false,
};

struct PendingMappingRecords {
    records: [MappingRecord; MAX_MAPPING_RECORDS],
    len: usize,
}

impl PendingMappingRecords {
    fn new() -> Self {
        Self {
            records: [EMPTY_MAPPING_RECORD; MAX_MAPPING_RECORDS],
            len: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn as_slice(&self) -> &[MappingRecord] {
        &self.records[..self.len]
    }

    fn push(&mut self, rec: MappingRecord) -> Result<(), DmaMapError> {
        if self.len < MAX_MAPPING_RECORDS {
            self.records[self.len] = rec;
            self.len += 1;
            return Ok(());
        }
        Err(DmaMapError::InvalidSize)
    }

    fn last_mut(&mut self) -> Option<&mut MappingRecord> {
        self.records[..self.len].last_mut()
    }

    fn push_range(
        &mut self,
        mut iova_base: u64,
        mut page_count: usize,
        device_page_size: usize,
        is_identity: bool,
    ) -> Result<(), DmaMapError> {
        while page_count != 0 {
            let count = page_count.min(u32::MAX as usize);

            self.push(MappingRecord {
                iova_base,
                page_count: count as u32,
                is_identity,
            })?;

            let advance = (count as u64)
                .checked_mul(device_page_size as u64)
                .ok_or(DmaMapError::InvalidSize)?;

            iova_base = iova_base
                .checked_add(advance)
                .ok_or(DmaMapError::InvalidSize)?;

            page_count -= count;
        }

        Ok(())
    }

    fn push_or_extend_identity(
        &mut self,
        mut iova_base: u64,
        mut page_count: usize,
        device_page_size: usize,
    ) -> Result<(), DmaMapError> {
        while page_count != 0 {
            let count = page_count.min(u32::MAX as usize);

            if let Some(prev) = self.last_mut() {
                let prev_len = (prev.page_count as u64)
                    .checked_mul(device_page_size as u64)
                    .ok_or(DmaMapError::InvalidSize)?;

                let prev_end = prev
                    .iova_base
                    .checked_add(prev_len)
                    .ok_or(DmaMapError::InvalidSize)?;

                let combined = prev.page_count as u64 + count as u64;

                if prev.is_identity && prev_end == iova_base && combined <= u32::MAX as u64 {
                    prev.page_count = combined as u32;

                    let advance = (count as u64)
                        .checked_mul(device_page_size as u64)
                        .ok_or(DmaMapError::InvalidSize)?;

                    iova_base = iova_base
                        .checked_add(advance)
                        .ok_or(DmaMapError::InvalidSize)?;

                    page_count -= count;
                    continue;
                }
            }

            self.push(MappingRecord {
                iova_base,
                page_count: count as u32,
                is_identity: true,
            })?;

            let advance = (count as u64)
                .checked_mul(device_page_size as u64)
                .ok_or(DmaMapError::InvalidSize)?;

            iova_base = iova_base
                .checked_add(advance)
                .ok_or(DmaMapError::InvalidSize)?;

            page_count -= count;
        }

        Ok(())
    }
}

struct PendingUnmap {
    storage: Option<Arc<IoBufferStorage<dyn Send + Sync>>>,
    device_key: usize,
    domain: Arc<DeviceMmuDomain>,
    records: PendingMappingRecords,
}

fn resolve_hardware_pdo(device: &Arc<DeviceObject>) -> Result<Arc<DeviceObject>, DriverErrorKind> {
    let Some(devnode) = device.devnode() else {
        return Err(DriverErrorKind::NoSuchDevice);
    };

    devnode.get_pdo().ok_or(DriverErrorKind::NoSuchDevice)
}

fn device_key(device: &Arc<DeviceObject>) -> usize {
    Arc::as_ptr(device) as usize
}

fn compute_pci_requester_id(bus: u8, device: u8, function: u8) -> u16 {
    ((bus as u16) << 8) | ((device as u16) << 3) | function as u16
}
