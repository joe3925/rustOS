use alloc::string::String;
use kernel_sys::park_self_and_yield;
use kernel_types::status::TaskError;

pub fn get_current_task_id() -> Option<u64> {
    unsafe { kernel_sys::get_current_task_id() }
}

pub fn create_kernel_task(entry: extern "C" fn(usize), ctx: usize, name: String) -> u64 {
    unsafe { kernel_sys::create_kernel_task(entry, ctx, name) }
}

#[inline]
pub unsafe fn sleep_self_and_yield() { unsafe {
    park_self_and_yield();
}}

pub unsafe fn kill_kernel_task_by_id(id: u64) -> Result<(), TaskError> { unsafe {
    kernel_sys::kill_kernel_task_by_id(id)
}}

#[inline]
pub fn wake_task(id: u64) {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe { kernel_sys::wake_task(id) };
}
