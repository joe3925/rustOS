use alloc::sync::Arc;
use core::ptr::{read_volatile, write_volatile};
use crate::{DriverErrorKind, KernelError};
use crate::dev_ext::PciPdoExt;
use kernel_api::device::DeviceObject;
use kernel_api::dma::open_device_handle;
use kernel_api::error::error_with_message;
use kernel_api::irq::{MsiRequest, bind_msi_interrupt_raw};
use kernel_api::kernel_types::irq::{
    IrqHandle, IrqHandlerDescriptor, MSI_KIND_MSIX, MSI_TARGET_ANY, MSI_TARGET_PLATFORM_CPU,
    MsiBindingRequest, MsiRequester,
};
use kernel_api::kernel_types::pci::BarKind;
use kernel_api::memory::{PageMapError, PhysAddr, base_page_size, map_mmio_region};
use kernel_api::kernel_types::mmio::MmioRegion;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
use core::arch::asm;

fn map_mmio_window(physical: u64, length: u64) -> Result<MmioRegion, PageMapError> {
    let page_size = base_page_size();
    if length == 0 || !page_size.is_power_of_two() || physical.checked_add(length).is_none() {
        return Err(PageMapError::TranslationFailed);
    }
    let offset = physical & (page_size - 1);
    let mapped_length = offset.checked_add(length)
        .and_then(|length| length.checked_add(page_size - 1))
        .map(|length| length & !(page_size - 1))
        .ok_or(PageMapError::TranslationFailed)?;
    let mapped_base = physical - offset;
    mapped_base.checked_add(mapped_length).ok_or(PageMapError::TranslationFailed)?;
    let mapping = map_mmio_region(PhysAddr::new(mapped_base), mapped_length)?;
    MmioRegion::new(mapping, offset, length).ok_or(PageMapError::TranslationFailed)
}

#[inline]
unsafe fn write_mmio_u32(address: u64, value: u32) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "mov dword ptr [{address}], {value:e}",
            address = in(reg) address,
            value = in(reg) value,
            options(nostack, preserves_flags),
        );
    }

    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "str {value:w}, [{address}]",
            address = in(reg) address,
            value = in(reg) value,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe {
        write_volatile(address as *mut u32, value)
    };
}

/// Program MSI-X table and enable MSI-X capability.
pub extern "C" fn pci_setup_msix(
    dev: &Arc<DeviceObject>,
    request: MsiRequest,
    handler: &IrqHandlerDescriptor,
    context: usize,
) -> Result<IrqHandle, KernelError> {
    let ext = dev.try_devext::<PciPdoExt>().map_err(|err| {
        error_with_message(
            DriverErrorKind::NoSuchDevice,
            format_args!("failed to access PCI device extension while configuring MSI-X: {err:?}"),
        )
    })?;

    let msix = ext.msix.as_ref().ok_or_else(|| {
        error_with_message(
            DriverErrorKind::NotImplemented,
            format_args!(
                "PCI device {:04x}:{:02x}:{:02x}.{} does not expose an MSI-X capability",
                ext.seg, ext.bus, ext.dev, ext.func,
            ),
        )
    })?;

    if request.kind != MSI_KIND_MSIX {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!(
                "invalid MSI request kind {} for PCI MSI-X setup on {:04x}:{:02x}:{:02x}.{}",
                request.kind, ext.seg, ext.bus, ext.dev, ext.func,
            ),
        ));
    }

    if request.table_index >= msix.table_size {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!(
                "MSI-X table index {} is out of range for PCI device \
                 {:04x}:{:02x}:{:02x}.{}; table contains {} entries",
                request.table_index, ext.seg, ext.bus, ext.dev, ext.func, msix.table_size,
            ),
        ));
    }

    if !matches!(
        request.target.mode,
        MSI_TARGET_ANY | MSI_TARGET_PLATFORM_CPU
    ) {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!(
                "unsupported MSI target mode {} for PCI device \
                 {:04x}:{:02x}:{:02x}.{}",
                request.target.mode, ext.seg, ext.bus, ext.dev, ext.func,
            ),
        ));
    }

    let dma_device = open_device_handle(dev).ok();

    let request = MsiBindingRequest::new(
        request,
        MsiRequester::pci(ext.seg, ext.bus, ext.dev, ext.func),
        dma_device,
    );

    let table_bar = ext.bars.get(msix.table_bar as usize).ok_or_else(|| {
        error_with_message(
            DriverErrorKind::DeviceError,
            format_args!(
                "MSI-X capability for PCI device {:04x}:{:02x}:{:02x}.{} \
                     references invalid BAR {}",
                ext.seg, ext.bus, ext.dev, ext.func, msix.table_bar,
            ),
        )
    })?;

    if !matches!(table_bar.kind, BarKind::Mem32 | BarKind::Mem64) {
        return Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!(
                "MSI-X capability for PCI device {:04x}:{:02x}:{:02x}.{} \
                 references BAR {}, but that BAR is not present",
                ext.seg, ext.bus, ext.dev, ext.func, msix.table_bar,
            ),
        ));
    }

    let table_bytes = u64::from(msix.table_size) * 16;
    if u64::from(msix.table_offset).checked_add(table_bytes)
        .is_none_or(|end| end > table_bar.size)
        || ext.cfg_phys == 0
    {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("MSI-X table exceeds its memory BAR or ECAM is unavailable"),
        ));
    }

    let table_phys = table_bar
        .base
        .checked_add(msix.table_offset as u64)
        .ok_or_else(|| {
            error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!(
                    "MSI-X table physical address overflow for PCI device \
                     {:04x}:{:02x}:{:02x}.{}: BAR base {:#x}, table offset {:#x}",
                    ext.seg, ext.bus, ext.dev, ext.func, table_bar.base, msix.table_offset,
                ),
            )
        })?;

    let table =
        map_mmio_window(table_phys, table_bytes).map_err(|err| {
            error_with_message(
                DriverErrorKind::InsufficientResources,
                format_args!(
                    "failed to map MSI-X table for PCI device \
                 {:04x}:{:02x}:{:02x}.{} at physical address {:#x}, \
                 table bytes {:#x}: {err:?}",
                    ext.seg, ext.bus, ext.dev, ext.func, table_phys, table_bytes,
                ),
            )
        })?;
    let entry_offset = (request.table_index as u64)
        .checked_mul(16)
        .ok_or_else(|| {
            error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!(
                    "MSI-X table entry offset overflow for table index {}",
                    request.table_index,
                ),
            )
        })?;

    let entry = table.subregion(entry_offset, 16).ok_or_else(|| {
        error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("MSI-X table entry exceeds its mapped region"),
        )
    })?;
    let address_low = entry.register::<u32>(0);
    let address_high = entry.register::<u32>(4);
    let message_data = entry.register::<u32>(8);
    let vector_control = entry.register::<u32>(12);
    let (Some(address_low), Some(address_high), Some(message_data), Some(vector_control)) =
        (address_low, address_high, message_data, vector_control)
    else {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("MSI-X table entry is not aligned"),
        ));
    };

    let config = map_mmio_window(ext.cfg_phys, 4096).map_err(|err| {
        error_with_message(
            DriverErrorKind::InsufficientResources,
            format_args!("failed to map PCI configuration space for MSI-X: {err:?}"),
        )
    })?;
    let command = config.register::<u16>(0x04);
    let message_control = config.register::<u16>(u64::from(msix.cap_offset) + 2);
    let (Some(command), Some(message_control)) = (command, message_control) else {
        return Err(error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("MSI-X configuration registers exceed their mapped region"),
        ));
    };
    let binding = match bind_msi_interrupt_raw(&request, handler, context) {
        Some(binding) => binding,

        None => {
            return Err(error_with_message(
                DriverErrorKind::InsufficientResources,
                format_args!(
                    "failed to bind MSI-X interrupt for PCI device \
                     {:04x}:{:02x}:{:02x}.{}, table index {}, target mode {}, target CPU {}",
                    ext.seg,
                    ext.bus,
                    ext.dev,
                    ext.func,
                    request.table_index,
                    request.target.mode,
                    request.target.platform_cpu_id,
                ),
            ));
        }
    };

    const VECTOR_CTRL_MASKED: u32 = 1;
    const VECTOR_CTRL_UNMASKED: u32 = 0;

    unsafe {
        write_mmio_u32(vector_control.as_ptr() as u64, VECTOR_CTRL_MASKED);

        write_mmio_u32(address_low.as_ptr() as u64, binding.message.address_lo());

        write_mmio_u32(address_high.as_ptr() as u64, binding.message.address_hi());

        write_mmio_u32(message_data.as_ptr() as u64, binding.message.data);

        write_mmio_u32(vector_control.as_ptr() as u64, VECTOR_CTRL_UNMASKED);
    }



    let cmd = unsafe { read_volatile(command.as_ptr()) };

    unsafe {
        write_volatile(command.as_ptr(), cmd | 0x06);
    }

    let msg_ctrl = unsafe { read_volatile(message_control.as_ptr()) };
    let new_msg_ctrl = (msg_ctrl | (1 << 15)) & !(1 << 14);

    unsafe {
        write_volatile(message_control.as_ptr(), new_msg_ctrl);
    }

    Ok(binding.handle)
}
