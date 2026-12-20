use core::ptr::drop_in_place;

#[cfg_attr(irq_check, irq::forbidden)]
pub(super) unsafe fn drop_future<F>(ptr: *mut ()) { unsafe {
    drop_in_place(ptr as *mut F);
}}
