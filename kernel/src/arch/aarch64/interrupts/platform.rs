use aarch64_cpu::asm::wfi;
use aarch64_cpu::asm::barrier::{SY, isb};
use aarch64_cpu::registers::{DAIF, Readable};
use core::arch::asm;
use core::sync::atomic::Ordering;
use crate::arch::aarch64::memory::device_mmu::prepare_msi_message;
use crate::arch::aarch64::platform::Aarch64Platform;
use crate::platform::{CpuPlatform, InterruptPlatform};
use kernel_types::irq::{HardwareInterruptId, InterruptTrigger, MsiBindError, MsiBindingRequest, MsiMessage, PlatformCpuId};
use super::controller::{
    PANIC_STOP_SGI, SCHEDULER_SGI, SPI_END, SPI_START, TLB_SHOOTDOWN_SGI, VIRTUAL_TIMER_PPI,
};
use super::entry::InterruptFrame;
use super::init::controller;

impl InterruptPlatform for Aarch64Platform {
    type LocalInterruptState = ();
    type DispatchHook = ();
    type InterruptFrame = InterruptFrame;
    type InterruptEntryOptions = ();

    fn soft_irq_ready(_cpu: &Self::PerCpuState) -> bool {
        true
    }

    fn configure_local_interrupt_entry(_interrupt_id: u32, _options: &()) {}

    const DYNAMIC_VECTOR_START: u8 = SPI_START as u8;
    const DYNAMIC_VECTOR_END: u8 = u8::MAX;
    fn scheduler_ipi_vector() -> u8 {
        SCHEDULER_SGI
    }
    fn timer_interrupt_vector() -> u8 {
        VIRTUAL_TIMER_PPI
    }
    fn tlb_shootdown_vector() -> u8 {
        TLB_SHOOTDOWN_SGI
    }
    fn interrupts_enabled() -> bool {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { DAIF.get() & (1 << 7) == 0 }
    }
    fn current_is_in_interrupt() -> bool {
        Self::current_percpu()
            .is_in_interrupt
            .load(Ordering::Relaxed)
    }
    fn disable_interrupts() {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!("msr daifset, #2", options(nostack, preserves_flags));
        }
    }
    fn enable_interrupts() {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!("msr daifclr, #2", options(nostack, preserves_flags));
        }
    }
    fn with_interrupts_disabled<T>(f: impl FnOnce() -> T) -> T {
        let enabled = Self::interrupts_enabled();
        Self::disable_interrupts();
        let result = f();
        if enabled {
            Self::enable_interrupts();
        }
        result
    }
    fn enable_interrupts_and_halt() {
        Self::enable_interrupts();
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            isb(SY);
            wfi();
        }
    }
    fn send_ipi(target: PlatformCpuId, vector: u8) -> bool {
        controller().send_ipi(target, vector)
    }
    fn broadcast_panic_stop() {
        controller().broadcast_ipi(PANIC_STOP_SGI);
    }
    fn bind_msi(request: &MsiBindingRequest, vector: u8) -> Result<MsiMessage, MsiBindError> {
        let message = controller().bind_msi(request, vector)?;

        prepare_msi_message(request, message)
    }
    fn unbind_msi(vector: u8) {
        controller().unbind_msi(vector);
    }
    fn is_reserved_vector(vector: u8) -> bool {
        (vector as u32) < SPI_START
    }
    fn bind_wired_interrupt(
        source: HardwareInterruptId,
        trigger: InterruptTrigger,
        interrupt_id: u32,
        target: PlatformCpuId,
    ) -> bool {
        if source.0 != interrupt_id || !(SPI_START..=SPI_END).contains(&source.0) {
            return false;
        }
        controller().unmask_spi(source.0, target, trigger)
    }
    fn unbind_wired_interrupt(source: HardwareInterruptId) {
        if (SPI_START..=SPI_END).contains(&source.0) {
            controller().mask_spi(source.0);
        }
    }
    fn wired_interrupt_id(source: HardwareInterruptId) -> Option<u32> {
        (SPI_START..=SPI_END)
            .contains(&source.0)
            .then_some(source.0)
    }
    fn enter_interrupt() -> bool {
        Self::with_interrupts_disabled(|| {
            let context = &Self::current_percpu().is_in_interrupt;
            let previous = context.load(Ordering::Acquire);
            context.store(true, Ordering::Release);
            previous
        })
    }
    fn leave_interrupt(was_in_interrupt: bool) {
        if !was_in_interrupt {
            Self::current_percpu()
                .is_in_interrupt
                .store(false, Ordering::Release);
        }
    }
}
