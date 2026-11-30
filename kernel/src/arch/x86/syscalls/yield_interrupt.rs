use core::arch::asm;

#[cfg_attr(irq_check, irq::forbidden)]
pub unsafe fn task_yield_interrupt() {
    unsafe {
        asm!("int 0x80");
    }
}
