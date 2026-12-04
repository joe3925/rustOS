use aarch64_cpu::asm::barrier::{SY, isb};
use aarch64_cpu::registers::{VBAR_EL1, Writeable};
use crate::arch::aarch64::platform::Aarch64Platform;
use crate::idt::interrupt_impl::register_local_interrupt;
use crate::memory::paging::tlb::handle_remote_tlb_shootdown;
use crate::platform::InterruptPlatform;
use crate::scheduling::scheduler::{ipi_handler, yield_interrupt};
use kernel_types::irq::{IrqHandler, set_irq_context_query};
use spin::Once;
use super::controller::{
    InterruptController, SCHEDULER_SGI, TASK_YIELD_SGI, TLB_SHOOTDOWN_SGI, VIRTUAL_TIMER_PPI,
};
use super::discovery::discover_gicv3;
use super::entry::aarch64_exception_vectors;
use super::gicv3::GicV3;
use super::super::timer::timer_interrupt;

static INTERRUPT_CONTROLLER: Once<InterruptController> = Once::new();

pub(crate) fn controller() -> &'static InterruptController {
    INTERRUPT_CONTROLLER.get().expect("GIC is not initialized")
}

pub(crate) fn init_boot_interrupts() {
    VBAR_EL1.set(&raw const aarch64_exception_vectors as u64);
    isb(SY);
    let description = discover_gicv3().expect("firmware does not describe a supported GICv3");
    let gic = GicV3::new(description);
    gic.init_distributor();
    INTERRUPT_CONTROLLER.call_once(|| InterruptController::GicV3(gic));
    set_irq_context_query(irq_context_query);
}

pub(crate) fn init_current_cpu_interrupts() {
    for (vector, handler) in [
        (
            VIRTUAL_TIMER_PPI,
            IrqHandler::Hard(timer_interrupt),
        ),
        (
            SCHEDULER_SGI,
            IrqHandler::Hard(ipi_handler),
        ),
        (
            TASK_YIELD_SGI,
            IrqHandler::Hard(yield_interrupt),
        ),
        (
            TLB_SHOOTDOWN_SGI,
            IrqHandler::Hard(handle_remote_tlb_shootdown),
        ),
    ] {
        register_local_interrupt(vector as u32, handler, ());
    }
    controller().init_current_cpu();
}

extern "C" fn irq_context_query() -> bool {
    Aarch64Platform::current_is_in_interrupt()
}
