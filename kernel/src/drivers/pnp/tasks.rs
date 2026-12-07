use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use kernel_types::async_ffi::AbiFuture;
use kernel_types::device::{DeviceObject, DeviceTaskState, ModuleHandle};

pub(crate) struct DeviceTask {
    pub future: Option<AbiFuture<'static, ()>>,
    pub state: Arc<DeviceTaskState>,
    pub device: Option<Arc<DeviceObject>>,
    pub modules: Vec<ModuleHandle>,
}

impl Future for DeviceTask {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let this = unsafe { self.get_unchecked_mut() };
        let Some(future) = this.future.as_mut() else { return Poll::Ready(()); };
        match unsafe { Pin::new_unchecked(future) }.poll(context) {
            Poll::Ready(()) => {
                drop(this.future.take());
                drop(this.device.take());
                unsafe { this.state.complete(); }
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for DeviceTask {
    fn drop(&mut self) {
        drop(self.future.take());
        unsafe { self.state.complete(); }
    }
}

pub(crate) struct CodeTask {
    pub future: AbiFuture<'static, ()>,
    pub modules: Vec<ModuleHandle>,
}

impl Future for CodeTask {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let this = unsafe { self.get_unchecked_mut() };
        unsafe { Pin::new_unchecked(&mut this.future) }.poll(context)
    }
}

pub(crate) struct BlockingTaskOwner {
    pub device: Option<Arc<DeviceObject>>,
    pub state: Arc<DeviceTaskState>,
    pub modules: Vec<ModuleHandle>,
}

impl Drop for BlockingTaskOwner {
    fn drop(&mut self) {
        drop(self.device.take());
        unsafe { self.state.complete(); }
    }
}
