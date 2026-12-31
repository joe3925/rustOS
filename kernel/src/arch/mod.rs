use crate::platform::{ActivePlatform, CpuPlatform};

pub(crate) mod unwind;
pub(crate) mod debug_transport;
pub(crate) mod tls;

#[cfg(target_arch = "x86_64")]
pub(crate) use x86::exception_handlers;
#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::exception_handlers;

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86;

#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("kernel does not have an implementation for this target architecture");

#[inline]
pub(crate) unsafe fn save_fpu_with_exception_frame<T>(state: &mut T, save_hardware: impl FnOnce(&mut T)) {
    let active = ActivePlatform::current_percpu()
        .active_exception_fpu
        .load(core::sync::atomic::Ordering::Relaxed);
    if active == 0 {
        save_hardware(state);
    } else {
        unsafe { core::ptr::copy_nonoverlapping(active as *const T, state, 1) };
    }
}

#[inline]
pub(crate) unsafe fn restore_fpu_with_exception_frame<T>(state: &T, restore_hardware: impl FnOnce(&T)) {
    let active = ActivePlatform::current_percpu()
        .active_exception_fpu
        .load(core::sync::atomic::Ordering::Relaxed);
    if active == 0 {
        restore_hardware(state);
    } else {
        unsafe { core::ptr::copy_nonoverlapping(state, active as *mut T, 1) };
    }
}
