use alloc::vec::Vec;
use crate::println;
use kernel_sys::{
    irq_handle_get_user_ctx, irq_handle_is_closed, irq_handle_set_user_ctx, irq_handle_unregister,
    irq_handle_wait_abi, kernel_interrupt_bind_msi, kernel_interrupt_bind_wired,
    kernel_platform_cpu_ids,
};
use kernel_types::async_ffi::AbiFuture;
use kernel_types::irq::{IRQ_RESCUE_WAKEUP, PlatformCpuId};

pub use kernel_types::irq::{
    HardwareInterruptId, IRQ_WAIT_CLOSED, IRQ_WAIT_NULL, IRQ_WAIT_OK, IrqAction, IrqBorrowedHandle,
    IrqHandle, IrqHandler, IrqHandlerDescriptor, IrqIsrFn, IrqMeta, IrqSoftFn, IrqTopFn, IrqWaitResult,
    MsiBinding, MsiBindingRequest, MsiMessage, MsiRequest, MsiRequester, MsiTarget,
};

pub trait IrqHandleExt {
    fn unregister(&self);
    fn is_closed(&self) -> bool;
    fn set_user_ctx(&self, v: usize);
    fn user_ctx(&self) -> usize;
    fn wait(&self, meta: IrqMeta) -> AbiFuture<'static, IrqWaitResult>;
}

impl IrqHandleExt for IrqHandle {
    #[inline]
    fn unregister(&self) {
        unsafe { irq_handle_unregister(self) };
    }

    #[inline]
    fn is_closed(&self) -> bool {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe { irq_handle_is_closed(self) }
    }

    #[inline]
    fn set_user_ctx(&self, v: usize) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe { irq_handle_set_user_ctx(self, v) };
    }

    #[inline]
    fn user_ctx(&self) -> usize {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe { irq_handle_get_user_ctx(self) }
    }

    #[inline]
    fn wait(&self, meta: IrqMeta) -> AbiFuture<'static, IrqWaitResult> {
        unsafe { irq_handle_wait_abi(self, meta) }
    }
}

pub trait IrqBorrowedHandleExt {
    unsafe fn signal_one(self, meta: IrqMeta);
    unsafe fn signal_n(self, meta: IrqMeta, n: u32);
    unsafe fn signal_all(self, meta: IrqMeta);
    unsafe fn ensure_signal_exactly_one(self, meta: IrqMeta);
}

impl IrqBorrowedHandleExt for IrqBorrowedHandle {
    #[inline]
    unsafe fn signal_one(self, meta: IrqMeta) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            if let Some(inner) = self.as_ref() {
                inner.signal_one(meta);
            }
        }
    }

    #[inline]
    unsafe fn signal_n(self, meta: IrqMeta, n: u32) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            if let Some(inner) = self.as_ref() {
                inner.signal_n(meta, n as usize);
            }
        }
    }

    #[inline]
    unsafe fn signal_all(self, meta: IrqMeta) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            if let Some(inner) = self.as_ref() {
                inner.signal_all(meta);
            }
        }
    }

    #[inline]
    unsafe fn ensure_signal_exactly_one(self, meta: IrqMeta) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            if let Some(inner) = self.as_ref() {
                inner.ensure_signal_exactly_one(meta);
            }
        }
    }
}

pub fn bind_wired_interrupt(
    source: HardwareInterruptId,
    handler: IrqHandler,
    ctx: usize,
) -> Option<IrqHandle> {
    let h = unsafe { kernel_interrupt_bind_wired(source, &handler.descriptor(), ctx) };

    if h.is_closed() { None } else { Some(h) }
}

pub fn bind_msi_interrupt(
    request: &MsiBindingRequest,
    handler: IrqHandler,
    ctx: usize,
) -> Option<MsiBinding> {
    bind_msi_interrupt_raw(request, &handler.descriptor(), ctx)
}

pub fn bind_msi_interrupt_raw(
    request: &MsiBindingRequest,
    handler: &IrqHandlerDescriptor,
    ctx: usize,
) -> Option<MsiBinding> {
    let mut binding = MsiBinding {
        handle: IrqHandle::null(),
        message: MsiMessage::default(),
    };
    if unsafe { kernel_interrupt_bind_msi(request, handler, ctx, &mut binding) } {
        Some(binding)
    } else {
        None
    }
}

pub fn platform_cpu_ids() -> Vec<PlatformCpuId> {
    unsafe { kernel_platform_cpu_ids() }
}

#[inline]
pub fn irq_wait_ok(r: IrqWaitResult) -> bool {
    if r.code == IRQ_RESCUE_WAKEUP {
        return irq_rescue_wakeup_ok();
    }

    r.code == IRQ_WAIT_OK
}

#[cold]
fn irq_rescue_wakeup_ok() -> bool {
    println!("saved by rescue wakeup");
    true
}

#[inline]
pub fn irq_wait_closed(r: IrqWaitResult) -> bool {
    r.code == IRQ_WAIT_CLOSED
}

#[inline]
pub fn irq_wait_null(r: IrqWaitResult) -> bool {
    r.code == IRQ_WAIT_NULL
}
