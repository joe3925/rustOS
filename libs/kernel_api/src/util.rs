use alloc::boxed::Box;
use core::panic::PanicInfo;
use core::time::Duration;

#[inline]
#[cfg_attr(irq_check, irq::forbidden)]
pub fn print(s: &str) {
    unsafe { kernel_sys::print(s) };
}

#[inline]
pub fn random_number() -> u64 {
    unsafe { kernel_sys::random_number() }
}

#[inline]
pub fn wait_duration(time: Duration) {
    unsafe { kernel_sys::wait_duration(time) };
}
#[inline]
pub fn get_current_cpu_id() -> usize {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe { kernel_sys::get_current_cpu_id() }
}
#[inline]
pub fn get_current_platform_cpu_id() -> usize {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe { kernel_sys::get_current_platform_cpu_id() }
}
#[inline]
pub fn panic_common(mod_name: &'static str, info: &PanicInfo) -> ! {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe { kernel_sys::panic_common(mod_name, info) }
}
