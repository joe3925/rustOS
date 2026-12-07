use alloc::vec::Vec;
use kernel_sys::{
    irq_handle_get_user_ctx, irq_handle_is_closed, irq_handle_set_user_ctx, irq_handle_unregister,
    irq_handle_wait_abi, kernel_interrupt_bind_msi, kernel_interrupt_bind_wired,
    kernel_platform_cpu_ids,
};
use kernel_types::async_ffi::AbiFuture;
use kernel_types::irq::PlatformCpuId;
use alloc::sync::Arc;
use kernel_types::device::DeviceObject;
use kernel_types::error::DriverErrorKind;

pub use kernel_types::irq::{
    HardwareInterruptId, IRQ_WAIT_FAILED, IRQ_WAIT_CLOSED, IRQ_WAIT_NULL, IRQ_WAIT_OK, IrqAction, IrqHandle,
    IrqHandleRef, IrqHandler, IrqHandlerDescriptor, IrqIsrFn, IrqMeta, IrqSoftFn, IrqTopFn,
    IrqWaitResult, MsiBinding, MsiBindingRequest, MsiMessage, MsiRequest, MsiRequester, MsiTarget,
};

pub trait IrqHandleExt {
    fn set_device(&self, device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind>;
    fn unregister(&self);
    fn is_closed(&self) -> bool;
    fn set_user_ctx(&self, v: usize);
    fn user_ctx(&self) -> usize;
    fn wait(&self, meta: IrqMeta) -> AbiFuture<'static, IrqWaitResult>;
}

impl IrqHandleExt for IrqHandle {
    fn set_device(&self, device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
        unsafe { kernel_sys::irq_handle_set_device(self, device) }
    }

    #[inline]
    fn unregister(&self) {
        unsafe { irq_handle_unregister(self) };
    }

    #[inline]
    fn is_closed(&self) -> bool {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            irq_handle_is_closed(self)
        }
    }

    #[inline]
    fn set_user_ctx(&self, v: usize) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            irq_handle_set_user_ctx(self, v)
        };
    }

    #[inline]
    fn user_ctx(&self) -> usize {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            irq_handle_get_user_ctx(self)
        }
    }

    #[inline]
    fn wait(&self, meta: IrqMeta) -> AbiFuture<'static, IrqWaitResult> {
        unsafe { irq_handle_wait_abi(self, meta) }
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
    r.code == IRQ_WAIT_OK
}

#[inline]
pub fn irq_wait_closed(r: IrqWaitResult) -> bool {
    r.code == IRQ_WAIT_CLOSED
}

#[inline]
pub fn irq_wait_null(r: IrqWaitResult) -> bool {
    r.code == IRQ_WAIT_NULL
}
