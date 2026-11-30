use aarch64_cpu::asm::barrier::{SY, isb};
use aarch64_cpu::registers::{VBAR_EL1, Writeable};
use spin::Once;

use crate::platform::InterruptPlatform;

use super::controller::InterruptController;
use super::discovery::discover_gicv3;
use super::entry::aarch64_exception_vectors;
use super::gicv3::GicV3;
use crate::arch::aarch64::platform::Aarch64Platform;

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
    kernel_types::irq::set_irq_context_query(irq_context_query);
}

pub(crate) fn init_current_cpu_interrupts() {
    for (vector, handler) in [
        (
            super::controller::VIRTUAL_TIMER_PPI,
            kernel_types::irq::IrqHandler::Hard(super::super::timer::timer_interrupt),
        ),
        (
            super::controller::SCHEDULER_SGI,
            kernel_types::irq::IrqHandler::Hard(crate::scheduling::scheduler::ipi_handler),
        ),
        (
            super::controller::TASK_YIELD_SGI,
            kernel_types::irq::IrqHandler::Hard(crate::scheduling::scheduler::yield_interrupt),
        ),
        (
            super::controller::TLB_SHOOTDOWN_SGI,
            kernel_types::irq::IrqHandler::Hard(crate::memory::paging::tlb::handle_remote_tlb_shootdown),
        ),
    ] {
        crate::idt::interrupt_impl::register_local_interrupt(vector as u32, handler, ());
    }
    controller().init_current_cpu();
}

extern "C" fn irq_context_query() -> bool {
    Aarch64Platform::current_is_in_interrupt()
}
