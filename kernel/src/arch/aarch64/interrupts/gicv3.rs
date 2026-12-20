use super::controller::{
    PANIC_STOP_SGI, SCHEDULER_SGI, SPI_END, SPI_START, TASK_YIELD_SGI, TLB_SHOOTDOWN_SGI,
    VIRTUAL_TIMER_PPI,
};
use super::discovery::GicDescription;
use super::entry::InterruptToken;
use super::msi::{MsiInterruptController, MsiRoute};
use crate::arch::aarch64::cpu::current_hardware_id;
use crate::machine::machine_info;
use crate::memory::paging::mmio::map_physical_pages;
use crate::platform::{ActivePlatform, CpuPlatform};
use aarch64_cpu::asm::barrier::{SY, dsb, isb};
use core::arch::asm;
use core::hint::spin_loop;
use kernel_types::arch::PhysAddr;
use kernel_types::irq::{InterruptTrigger, MsiBindError, MsiBindingRequest, MsiMessage, PlatformCpuId};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use spin::Mutex;

pub(crate) struct GicV3 {
    distributor_mapping: KernelMapping,
    redistributor_mapping: KernelMapping,
    distributor: usize,
    redistributor: usize,
    redistributor_phys: u64,
    redistributor_size: usize,
    msi: Result<MsiInterruptController, MsiBindError>,
    distributor_lock: Mutex<()>,
}

unsafe impl Send for GicV3 {}
unsafe impl Sync for GicV3 {}

impl GicV3 {
    pub(crate) fn new(description: GicDescription) -> Self {
        let distributor = map_physical_pages(
            PhysAddr::new(description.distributor),
            0x1_0000,
            PhysicalMappingCache::Uncached,
        )
        .expect("failed to map GICv3 distributor");
        let redistributor = map_physical_pages(
            PhysAddr::new(description.redistributor),
            description.redistributor_size,
            PhysicalMappingCache::Uncached,
        )
        .expect("failed to map GICv3 redistributor range");
        let msi = description.msi.ok_or(MsiBindError::ControllerUnavailable)
            .and_then(MsiInterruptController::new);
        Self {
            distributor: distributor.address().as_u64() as usize,
            redistributor: redistributor.address().as_u64() as usize,
            distributor_mapping: distributor,
            redistributor_mapping: redistributor,
            redistributor_phys: description.redistributor,
            redistributor_size: description.redistributor_size as usize,
            msi,
            distributor_lock: Mutex::new(()),
        }
    }

    pub(crate) fn init_distributor(&self) {
        let _lock = self.distributor_lock.lock();
        unsafe {
            self.write32(0, 0);
            self.wait_rwp();
            let lines = (((self.read32(4) & 0x1f) + 1) * 32).min(256);
            for intid in (SPI_START as u32..lines).step_by(32) {
                self.write32(0x80 + intid / 8, u32::MAX);
                self.write32(0x180 + intid / 8, u32::MAX);
            }
            for intid in (SPI_START as u32..lines).step_by(4) {
                self.write32(0x400 + intid, 0xa0a0_a0a0);
            }
            for intid in SPI_START as u32..lines {
                self.write64(0x6100 + (intid - 32) * 8, current_route_affinity());
            }
            self.write32(0, (1 << 4) | (1 << 1));
            self.wait_rwp();
        }
        dsb(SY);
        isb(SY);
    }

    pub(crate) fn init_current_cpu(&self) {
        let frame = self.current_redistributor();
        unsafe {
            let waker = (frame + 0x14) as *mut u32;
            waker.write_volatile(waker.read_volatile() & !(1 << 1));

            while waker.read_volatile() & (1 << 2) != 0 {
                spin_loop();
            }

            let sgi = frame + 0x1_0000;

            mmio_write32(sgi + 0x80, u32::MAX);
            mmio_write32(sgi + 0x180, u32::MAX);

            for intid in (0..32).step_by(4) {
                mmio_write32(sgi + 0x400 + intid, 0xa0a0_a0a0);
            }

            mmio_write32(
                sgi + 0x100,
                (1 << SCHEDULER_SGI)
                    | (1 << TLB_SHOOTDOWN_SGI)
                    | (1 << PANIC_STOP_SGI)
                    | (1 << TASK_YIELD_SGI)
                    | (1 << VIRTUAL_TIMER_PPI),
            );

            write_icc_sre_el1(read_icc_sre_el1() | 1);
            isb(SY);
            write_icc_pmr_el1(0xff);
            write_icc_bpr1_el1(0);
            write_icc_igrpen1_el1(1);
        }
        dsb(SY);
        isb(SY);
        if let Ok(msi) = &self.msi {
            let frame_phys = self.redistributor_phys + (frame - self.redistributor) as u64;
            let _ = msi.init_cpu(frame, frame_phys, ActivePlatform::current_platform_cpu_id());
        }
    }
    pub(crate) fn acknowledge(&self) -> Option<InterruptToken> {
        let raw = unsafe { read_icc_iar1_el1() };
        let intid = raw & 0x00ff_ffff;

        if (1020..=1023).contains(&intid) {
            return None;
        }

        let interrupt_id = match self.msi.as_ref().map(|msi| msi.vector_for_interrupt(intid)) {
            Err(_) | Ok(MsiRoute::OutsideRange) => Some(intid),
            Ok(MsiRoute::Unbound) => None,
            Ok(MsiRoute::Vector(vector)) => Some(u32::from(vector)),
        };

        Some(InterruptToken { raw, interrupt_id })
    }

    pub(crate) fn end_interrupt(&self, token: InterruptToken) {
        unsafe { write_icc_eoir1_el1(token.raw) };
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            isb(SY)
        };
    }

    pub(crate) fn send_ipi(&self, target: PlatformCpuId, vector: u8) -> bool {
        if vector >= 16 {
            return false;
        }
        let Some(processor) = machine_info()
            .cpu_topology()
            .processors
            .iter()
            .find(|processor| processor.platform_cpu_id == target)
        else {
            return false;
        };
        let mpidr = processor.hardware_id;
        let aff0 = mpidr & 0xff;
        if aff0 >= 16 {
            return false;
        }
        let value = ((mpidr >> 32) & 0xff) << 48
            | ((mpidr >> 16) & 0xff) << 32
            | ((mpidr >> 8) & 0xff) << 16
            | (vector as u64) << 24
            | 1 << aff0;
        unsafe { write_icc_sgi1r_el1(value) };
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            isb(SY)
        };
        true
    }

    pub(crate) fn broadcast_ipi(&self, vector: u8) {
        if vector < 16 {
            unsafe { write_icc_sgi1r_el1((vector as u64) << 24 | 1 << 40) };
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe {
                isb(SY)
            };
        }
    }

    pub(crate) fn unmask_spi(&self, intid: u32, target: PlatformCpuId, trigger: InterruptTrigger) -> bool {
        assert!((SPI_START..=SPI_END).contains(&intid));
        let Some(route) = route_affinity(target) else {
            return false;
        };
        self.configure_spi(intid, route, trigger);
        true
    }

    pub(crate) fn mask_spi(&self, intid: u32) {
        assert!((SPI_START..=SPI_END).contains(&intid));
        let _lock = self.distributor_lock.lock();
        unsafe {
            self.write32(0x180 + (intid as u32 / 32) * 4, 1 << (intid % 32));
            self.wait_rwp();
        }
        dsb(SY);
    }

    pub(crate) fn bind_msi(&self, request: &MsiBindingRequest, vector: u8) -> Result<MsiMessage, MsiBindError> {
        let msi = self.msi.as_ref().map_err(|error| *error)?;
        let binding = msi.bind(request, vector)?;
        if let Some((intid, target)) = binding.spi {
            let Some(route) = route_affinity(target) else {
                msi.unbind(vector);
                return Err(MsiBindError::UnknownCpu);
            };
            self.configure_spi(intid, route, InterruptTrigger::Edge);
        }
        Ok(binding.message)
    }

    pub(crate) fn unbind_msi(&self, vector: u8) {
        if let Ok(msi) = &self.msi {
            if let Some(intid) = msi.spi_for_vector(vector) {
                self.mask_spi(intid);
            }
            msi.unbind(vector);
        }
    }

    fn configure_spi(&self, intid: u32, route: u64, trigger: InterruptTrigger) {
        assert!((SPI_START..=SPI_END).contains(&intid));
        let _lock = self.distributor_lock.lock();
        unsafe {
            self.write32(0x180 + (intid / 32) * 4, 1 << (intid % 32));
            self.wait_rwp();
            self.write64(0x6100 + (intid - 32) * 8, route);
            if trigger != InterruptTrigger::Platform {
                let offset = 0xc00 + (intid / 16) * 4;
                let bit = 0b10 << ((intid % 16) * 2);
                let config = self.read32(offset);
                self.write32(offset, if trigger == InterruptTrigger::Edge { config | bit } else { config & !bit });
                self.write32(0x280 + (intid / 32) * 4, 1 << (intid % 32));
            }
            self.write32(0x100 + (intid / 32) * 4, 1 << (intid % 32));
            self.wait_rwp();
        }
        dsb(SY);
    }

    fn current_redistributor(&self) -> usize {
        let affinity = current_affinity();
        let mut offset = 0usize;
        while offset + 0x2_0000 <= self.redistributor_size {
            let frame = self.redistributor + offset;
            let typer = unsafe { ((frame + 8) as *const u64).read_volatile() };
            if typer >> 32 == affinity {
                return frame;
            }
            let stride = if typer & (1 << 1) != 0 {
                0x4_0000
            } else {
                0x2_0000
            };
            if typer & (1 << 4) != 0 {
                break;
            }
            offset += stride;
        }
        panic!("current CPU has no GICv3 redistributor")
    }

    unsafe fn read32(&self, offset: u32) -> u32 {
        unsafe { ((self.distributor + offset as usize) as *const u32).read_volatile() }
    }
    unsafe fn write32(&self, offset: u32, value: u32) {
        unsafe { mmio_write32(self.distributor + offset as usize, value) }
    }
    unsafe fn write64(&self, offset: u32, value: u64) {
        unsafe {
            self.write32(offset, value as u32);
            self.write32(offset + 4, (value >> 32) as u32);
        }
    }
    unsafe fn wait_rwp(&self) {
        while unsafe { self.read32(0) } & (1 << 31) != 0 {
            spin_loop();
        }
    }
}
#[inline(always)]
unsafe fn mmio_write32(address: usize, value: u32) {
    unsafe {
        asm!(
            "str {value:w}, [{address}]",
            address = in(reg) address,
            value = in(reg) value,
            options(nostack),
        );
    }
}
fn current_affinity() -> u64 {
    let mpidr = current_hardware_id();
    ((mpidr >> 32) & 0xff) << 24
        | ((mpidr >> 16) & 0xff) << 16
        | ((mpidr >> 8) & 0xff) << 8
        | mpidr & 0xff
}

fn current_route_affinity() -> u64 {
    let mpidr = current_hardware_id();
    ((mpidr >> 32) & 0xff) << 32
        | ((mpidr >> 16) & 0xff) << 16
        | ((mpidr >> 8) & 0xff) << 8
        | mpidr & 0xff
}

fn route_affinity(target: PlatformCpuId) -> Option<u64> {
    let mpidr = machine_info()
        .cpu_topology()
        .processors
        .iter()
        .find(|processor| processor.platform_cpu_id == target)?
        .hardware_id;
    Some(
        ((mpidr >> 32) & 0xff) << 32
            | ((mpidr >> 16) & 0xff) << 16
            | ((mpidr >> 8) & 0xff) << 8
            | mpidr & 0xff,
    )
}

unsafe fn read_icc_iar1_el1() -> u32 {
    let value: u64;
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!("mrs {value}, ICC_IAR1_EL1", value = out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value as u32
}
unsafe fn write_icc_eoir1_el1(value: u32) {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!("msr ICC_EOIR1_EL1, {value}", value = in(reg) value as u64, options(nomem, nostack, preserves_flags))
    }
}
unsafe fn read_icc_sre_el1() -> u64 {
    let value;
    unsafe {
        asm!("mrs {value}, ICC_SRE_EL1", value = out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}
unsafe fn write_icc_sre_el1(value: u64) {
    unsafe {
        asm!("msr ICC_SRE_EL1, {value}", value = in(reg) value, options(nomem, nostack, preserves_flags))
    }
}
unsafe fn write_icc_pmr_el1(value: u64) {
    unsafe {
        asm!("msr ICC_PMR_EL1, {value}", value = in(reg) value, options(nomem, nostack, preserves_flags))
    }
}
unsafe fn write_icc_bpr1_el1(value: u64) {
    unsafe {
        asm!("msr ICC_BPR1_EL1, {value}", value = in(reg) value, options(nomem, nostack, preserves_flags))
    }
}
unsafe fn write_icc_igrpen1_el1(value: u64) {
    unsafe {
        asm!("msr ICC_IGRPEN1_EL1, {value}", value = in(reg) value, options(nomem, nostack, preserves_flags))
    }
}
unsafe fn write_icc_sgi1r_el1(value: u64) {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!("msr ICC_SGI1R_EL1, {value}", value = in(reg) value, options(nomem, nostack, preserves_flags))
    }
}
