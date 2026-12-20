use alloc::sync::Arc;
use core::ptr::write_bytes;
use crate::error::{KernelError, error, error_with_message};
use crate::memory::{PageFlags, VirtAddr, allocate_auto_contiguous_kernel_mapping};
pub use kernel_types::dma::{DmaConstraints, dma_read_barrier, dma_write_barrier, sync_for_cpu, sync_for_device};
use kernel_sys::{
    kernel_dma_base_page_size, kernel_dma_map_buffer, kernel_dma_map_persistent_contiguous_backing,
    kernel_dma_open_device_handle, kernel_dma_query_device_state, kernel_dma_register_pci_pdo,
    kernel_dma_register_platform_pdo, kernel_dma_set_address_mask,
};
use kernel_types::device::DeviceObject;
use kernel_types::dma::{
    Bidirectional, DeviceMmuPlatformDeviceIdentity, DmaBufferView, DmaDeviceHandle, DmaDeviceState, DmaMapError,
    DmaMappingStrategy, DmaPciDeviceIdentity, IoBuffer, IoBufferAccess,
    IoBufferBacking, IoBufferBackingConfig, IoBufferError,
};
use kernel_types::error::DriverErrorKind;

pub fn dma_base_page_size() -> usize {
    unsafe { kernel_dma_base_page_size() as usize }
}

pub fn register_pci_pdo(
    pdo: &Arc<DeviceObject>,
    identity: DmaPciDeviceIdentity,
) -> Result<(), DriverErrorKind> {
    unsafe { kernel_dma_register_pci_pdo(pdo, identity) }
}

pub fn register_platform_pdo(
    pdo: &Arc<DeviceObject>,
    identity: DeviceMmuPlatformDeviceIdentity,
) -> Result<(), DriverErrorKind> {
    unsafe { kernel_dma_register_platform_pdo(pdo, identity) }
}

pub fn open_device_handle(
    device: &Arc<DeviceObject>,
) -> Result<DmaDeviceHandle, DriverErrorKind> {
    unsafe { kernel_dma_open_device_handle(device) }
}

pub fn set_address_mask(device: &Arc<DeviceObject>, mask: u64) -> Result<(), DriverErrorKind> {
    unsafe { kernel_dma_set_address_mask(device, mask) }
}

pub fn query_device_state(device: &Arc<DeviceObject>) -> Option<DmaDeviceState> {
    unsafe { kernel_dma_query_device_state(device) }
}

pub fn map_buffer<'backing, 'data, A>(
    device: &Arc<DeviceObject>,
    mut buffer: IoBuffer<'backing, 'data, A>,
    strategy: DmaMappingStrategy,
) -> Result<IoBuffer<'backing, 'data, A>, (IoBuffer<'backing, 'data, A>, DmaMapError)>
where
    A: IoBufferAccess,
{
    if let Err(err) = buffer.ensure_phys_described() {
        return Err((buffer, map_io_buffer_error(err)));
    }

    let view = match describe_dma_buffer(&buffer) {
        Ok(view) => view,
        Err(err) => return Err((buffer, err)),
    };

    let mapped = match unsafe { kernel_dma_map_buffer(device, &view, strategy) } {
        Ok(mapped) => mapped,
        Err(err) => {
            drop(view);
            return Err((buffer, err));
        }
    };

    drop(view);

    match buffer.apply_dma_mapping(mapped) {
        Ok(buffer) => Ok(buffer),
        Err((buffer, err, mapped)) => {
            let error = match mapped.unmap() {
                Ok(()) => map_io_buffer_error(err),
                Err(_) => DmaMapError::CleanupRetained,
            };
            Err((buffer, error))
        }
    }
}

fn describe_dma_buffer<'map, 'backing, 'data, A>(
    buffer: &'map IoBuffer<'backing, 'data, A>,
) -> Result<DmaBufferView<'map>, DmaMapError>
where
    A: IoBufferAccess,
{
    let buffer_len = buffer.len();
    if buffer_len == 0 {
        return Err(DmaMapError::InvalidSize);
    }

    let view = buffer
        .dma_buffer_view()
        .map_err(map_io_buffer_error)?;

    let mut described_len = 0usize;
    let mut region_count = 0usize;

    for region in view.regions() {
        if region.is_empty() {
            continue;
        }
        if region.page_frames().is_empty() {
            return Err(DmaMapError::InvalidSize);
        }

        described_len = described_len
            .checked_add(region.len())
            .ok_or(DmaMapError::InvalidSize)?;
        region_count += 1;
    }

    if region_count == 0 || described_len != buffer_len {
        return Err(DmaMapError::InvalidSize);
    }

    Ok(view)
}

fn map_io_buffer_error(err: IoBufferError) -> DmaMapError {
    match err {
        IoBufferError::DmaCleanupRetained => DmaMapError::CleanupRetained,
        IoBufferError::PageCapacityExceeded { required, .. } => {
            DmaMapError::PageCapacityExceeded { required }
        }
        IoBufferError::SegmentCapacityExceeded { required, .. } => {
            DmaMapError::SegmentCapacityExceeded { required }
        }
        _ => DmaMapError::InvalidSize,
    }
}

pub fn map_persistent_contiguous_backing(
    device: &Arc<DeviceObject>,
    backing: &IoBufferBacking<'_>,
) -> Result<(), DmaMapError> {
    unsafe { kernel_dma_map_persistent_contiguous_backing(device, backing) }
}

pub struct CoherentDmaRegion {
    buffer: IoBuffer<'static, 'static, Bidirectional>,
    base: VirtAddr,
    address: u64,
}

impl CoherentDmaRegion {
    pub fn new(
        device: &Arc<DeviceObject>,
        bytes: usize,
        constraints: DmaConstraints,
    ) -> Result<Self, KernelError> {
        let invalid = || error(DriverErrorKind::InvalidParameter);
        let page_size = dma_base_page_size();
        if bytes == 0 || bytes > u32::MAX as usize || !page_size.is_power_of_two()
            || !constraints.alignment.is_power_of_two()
            || constraints.boundary != 0 && (!constraints.boundary.is_power_of_two() || bytes as u64 > constraints.boundary)
        {
            return Err(invalid());
        }
        let size = bytes.checked_next_multiple_of(page_size).ok_or_else(invalid)?;
        let flags = PageFlags::PRESENT | PageFlags::WRITABLE;
        let mapping = allocate_auto_contiguous_kernel_mapping(size as u64, flags)
            .map_err(|cause| error_with_message(DriverErrorKind::InsufficientResources,
                format_args!("allocating {size} bytes for DMA failed with {cause:?}")))?;
        let base = mapping.address();
        unsafe { write_bytes(base.as_u64() as *mut u8, 0, size) };
        let mut config = IoBufferBackingConfig::worst_case_for_len(bytes);
        config.lease_capacity = 1;
        config.dma_record_capacity = 1;
        let backing = unsafe { IoBufferBacking::from_mapping(Arc::new(mapping), 0, bytes, config) }
            .map_err(|cause| error_with_message(DriverErrorKind::InsufficientResources,
                format_args!("creating DMA backing failed with {cause:?}")))?;
        let lease = backing.lease_bidirectional(0, bytes).map_err(|_| invalid())?;
        let buffer = map_buffer(device, lease, DmaMappingStrategy::Constrained(constraints))
            .map_err(|(_, cause)| error_with_message(DriverErrorKind::InsufficientResources,
                format_args!("mapping {bytes} bytes for DMA failed with {cause:?}")))?;
        let segment = buffer.dma_segments().next()
            .filter(|segment| segment.byte_len as usize == bytes).ok_or_else(invalid)?;
        Ok(Self { buffer, base, address: segment.dma_addr })
    }

    pub fn base_va(&self) -> VirtAddr {
        self.base
    }

    pub fn as_ptr<T>(&self) -> *mut T {
        self.base.as_u64() as *mut T
    }

    pub fn dma_addr_at(&self, offset: usize) -> Option<u64> {
        (offset < self.buffer.len()).then(|| self.address + offset as u64)
    }
}
