use alloc::vec::Vec;
use crate::dev_ext::PciPdoExt;
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::irq::{
    HardwareInterruptId, InterruptTrigger, IrqHandle, IrqHandleExt, IrqHandler, MsiBindingRequest, MsiRequest,
    MsiRequester, bind_msi_interrupt_raw, bind_wired_interrupt,
};
use kernel_api::kernel_types::irq::{MSI_KIND_MSI, MSI_KIND_MSIX};
use kernel_api::kernel_types::mmio::MmioRegion;
use kernel_api::kernel_types::pci::{BarKind, PciConfigWidth};
use kernel_api::memory::{PageMapError, PhysAddr, base_page_size, map_mmio_region};
use kernel_api::pci::{PciInterruptMode, PciVector};

const MEMORY_ENABLE: u32 = 1 << 1;
const INTX_DISABLE: u32 = 1 << 10;
const MSIX_ENABLE: u32 = 1 << 15;
const MSIX_MASK: u32 = 1 << 14;
const MSI_ENABLE: u32 = 1;
const MSI_COUNT: u32 = 0x70;
const MSI_64_BIT: u32 = 1 << 7;
const MSI_MASK_CAPABLE: u32 = 1 << 8;

pub struct InterruptAllocation {
    pub mode: PciInterruptMode,
    pub handles: Vec<IrqHandle>,
    command: u32,
}

impl Drop for InterruptAllocation {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.unregister();
        }
    }
}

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

impl PciPdoExt {
    pub fn allocate_vectors(
        &self,
        minimum: u16,
        vectors: &[PciVector],
        wired: Option<PciVector>,
    ) -> Result<InterruptAllocation, KernelError> {
        let invalid = || error(DriverErrorKind::InvalidParameter);
        let unavailable = || error(DriverErrorKind::InsufficientResources);
        if minimum == 0 || usize::from(minimum) > vectors.len() || vectors.len() > 2048
            || vectors.iter().any(|vector| vector.handler.handler().is_none())
        {
            return Err(invalid());
        }
        let config = self.config()?;
        let command = config.read(4, PciConfigWidth::Word)?;
        let mut allocation = InterruptAllocation {
            mode: PciInterruptMode::Msix,
            handles: Vec::new(),
            command,
        };
        allocation.handles.try_reserve_exact(vectors.len()).map_err(|_| unavailable())?;
        let bind = |kind, index: usize| {
            let vector = &vectors[index];
            let device = *self.dma.get().ok_or_else(|| error(DriverErrorKind::DeviceNotReady))?;
            let request = MsiBindingRequest::from_pci(
                MsiRequest::new(vector.target, kind, index as u16),
                MsiRequester::pci(self.seg, self.bus, self.dev, self.func),
                device,
            );
            bind_msi_interrupt_raw(&request, &vector.handler, vector.context)
                .map_err(|cause| error(DriverErrorKind::MsiBind(cause)))
        };
        let mut failure = None;
        let unsupported = || error(DriverErrorKind::NotImplemented);
        let msix_control = self.msix.map(|info| config.read(info.cap_offset + 2, PciConfigWidth::Word))
            .transpose()?.unwrap_or(0);
        let msi_control = self.msi.map(|cap| config.read(cap + 2, PciConfigWidth::Word))
            .transpose()?.unwrap_or(0);
        if msix_control & MSIX_ENABLE != 0 || msi_control & MSI_ENABLE != 0 {
            return Err(error(DriverErrorKind::DeviceNotReady));
        }

        if let Some(info) = self.msix.filter(|info| info.table_size >= minimum) {
            let setup = (|| {
                let bar = self.bars.get(info.table_bar as usize).ok_or_else(invalid)?;
                let offset = u64::from(info.table_offset);
                let bytes = u64::from(info.table_size) * 16;
                if !matches!(bar.kind, BarKind::Mem32 | BarKind::Mem64) || offset + bytes > bar.size {
                    return Err(invalid());
                }
                let table = map_mmio_window(bar.base.checked_add(offset).ok_or_else(invalid)?, bytes)
                    .map_err(|_| unavailable())?;
                config.write(4, PciConfigWidth::Word, command | INTX_DISABLE | MEMORY_ENABLE)?;
                config.write(info.cap_offset + 2, PciConfigWidth::Word, msix_control | MSIX_MASK)?;
                let count = vectors.len().min(usize::from(info.table_size));
                for index in 0..info.table_size {
                    let control = table.register::<u32>(u64::from(index) * 16 + 12).ok_or_else(invalid)?;
                    unsafe { control.write(1) };
                }
                for index in 0..count {
                    let binding = match bind(MSI_KIND_MSIX, index) {
                        Ok(binding) => binding,
                        Err(_) if index >= usize::from(minimum) => break,
                        Err(err) => return Err(err),
                    };
                    allocation.handles.push(binding.handle);
                    let base = index as u64 * 16;
                    let message = binding.message;
                    unsafe {
                        table.register::<u32>(base).ok_or_else(invalid)?.write(message.address_lo());
                        table.register::<u32>(base + 4).ok_or_else(invalid)?.write(message.address_hi());
                        table.register::<u32>(base + 8).ok_or_else(invalid)?.write(message.data);
                        table.register::<u32>(base + 12).ok_or_else(invalid)?.write(0);
                    }
                }
                let _ = unsafe { table.register::<u32>(12).ok_or_else(invalid)?.read() };
                config.write(info.cap_offset + 2, PciConfigWidth::Word, (msix_control | MSIX_ENABLE) & !MSIX_MASK)
            })();
            match setup {
                Ok(()) => return Ok(allocation),
                Err(err) => {
                    config.write(info.cap_offset + 2, PciConfigWidth::Word, msix_control)?;
                    config.write(4, PciConfigWidth::Word, command)?;
                    for handle in allocation.handles.drain(..) { handle.unregister(); }
                    failure = Some(err);
                }
            }
        }
        if minimum != 1 { return Err(failure.unwrap_or_else(unsupported)); }

        if let Some(cap) = self.msi {
            let setup = (|| {
                let binding = bind(MSI_KIND_MSI, 0)?;
                allocation.handles.push(binding.handle);
                let msg = binding.message;
                let wide = msi_control & MSI_64_BIT != 0;
                if (!wide && msg.address_hi() != 0) || msg.data > u32::from(u16::MAX) {
                    return Err(invalid());
                }
                let data = cap + if wide { 12 } else { 8 };
                config.write(4, PciConfigWidth::Word, command | INTX_DISABLE)?;
                config.write(cap + 4, PciConfigWidth::Dword, msg.address_lo())?;
                if wide {
                    config.write(cap + 8, PciConfigWidth::Dword, msg.address_hi())?;
                }
                config.write(data, PciConfigWidth::Word, msg.data)?;
                if msi_control & MSI_MASK_CAPABLE != 0 {
                    let mask = config.read(data + 4, PciConfigWidth::Dword)?;
                    config.write(data + 4, PciConfigWidth::Dword, mask & !1)?;
                }
                config.write(cap + 2, PciConfigWidth::Word, (msi_control & !MSI_COUNT) | MSI_ENABLE)
            })();
            match setup {
                Ok(()) => {
                    allocation.mode = PciInterruptMode::Msi;
                    return Ok(allocation);
                }
                Err(err) => {
                    config.write(cap + 2, PciConfigWidth::Word, msi_control)?;
                    config.write(4, PciConfigWidth::Word, command)?;
                    for handle in allocation.handles.drain(..) { handle.unregister(); }
                    failure = Some(err);
                }
            }
        }

        if let (Some(gsi), Some(vector)) = (self.irq_gsi, wired) {
            let handler = vector.handler.handler().ok_or_else(invalid)?;
            if matches!(handler, IrqHandler::Soft(_)) { return Err(invalid()); }
            let handle = bind_wired_interrupt(
                HardwareInterruptId(u32::from(gsi)), InterruptTrigger::Level, handler, vector.context,
            ).ok_or_else(unavailable)?;
            allocation.handles.push(handle);
            allocation.mode = PciInterruptMode::Wired;
            config.write(4, PciConfigWidth::Word, command & !INTX_DISABLE)?;
            return Ok(allocation);
        }
        Err(failure.unwrap_or_else(unsupported))
    }

    pub fn release_vectors(&self, first: Option<IrqHandle>, connected: bool) -> Result<(), KernelError> {
        let mut active = self.interrupts.lock();
        let Some(allocation) = active.as_ref() else { return Ok(()); };
        if first.is_some() && first.as_ref() != allocation.handles.first() {
            return Err(error(DriverErrorKind::InvalidParameter));
        }
        if connected {
            let config = self.config()?;
            let command = config.read(4, PciConfigWidth::Word)?;
            config.write(4, PciConfigWidth::Word, command | INTX_DISABLE)?;
            match allocation.mode {
                PciInterruptMode::Msix => {
                    let control = self.msix.unwrap().cap_offset + 2;
                    let value = config.read(control, PciConfigWidth::Word)?;
                    config.write(control, PciConfigWidth::Word, (value | MSIX_MASK) & !MSIX_ENABLE)?;
                }
                PciInterruptMode::Msi => {
                    let control = self.msi.unwrap() + 2;
                    let value = config.read(control, PciConfigWidth::Word)?;
                    config.write(control, PciConfigWidth::Word, value & !MSI_ENABLE)?;
                }
                PciInterruptMode::Wired => {}
            }
            if allocation.mode == PciInterruptMode::Msix && allocation.command & MEMORY_ENABLE == 0 {
                config.write(4, PciConfigWidth::Word, (command | INTX_DISABLE) & !MEMORY_ENABLE)?;
            }
        }
        let allocation = active.take();
        drop(active);
        drop(allocation);
        Ok(())
    }
}
