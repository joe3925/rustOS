use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll};
use kernel_calls::kernel_capture_error_backtrace;
use kernel_sync::queues::waiter_queue::RawWaiterNode;
use kernel_types::{
    EvtIoDeviceControl, EvtIoFlush, EvtIoFlushDirty, EvtIoFlushOwner, EvtIoRead, EvtIoWrite,
    EvtPnpInitComplete, EvtPnpQueryDeviceRelations, EvtPnpQueryId, EvtPnpQueryResources,
    EvtPnpRegisterDmaBacking, EvtPnpRemoveDevice, EvtPnpStartDevice, EvtPnpStopDevice,
    EvtPnpSurpriseRemoval,
};
use kernel_types::async_ffi::AbiFuture;
use kernel_types::device::{DevNode, DeviceObject};
use kernel_types::error::{DriverErrorKind, ErrorBacktrace, ErrorKind, KernelError};
use kernel_types::io::{DeviceOps, IoHandler, IoTarget, IoTargetSource};
use kernel_types::pnp::{
    DriverStep, InitComplete, PnpHandler, PnpOp, PnpOps, QueryDeviceRelations, QueryId,
    QueryResources, RegisterDmaBacking, RemoveDevice, StartDevice, StopDevice, SurpriseRemoval,
    UnhandledBehavior,
};
use kernel_types::request::{
    DeviceControl, Flush, FlushDirty, FlushOwner, Fs, FsOperation, Read, Write,
};
mod kernel_calls {
    use kernel_types::error::ErrorBacktrace;
    use kernel_types::io::IoTarget;

    unsafe extern "C" {
        pub(super) fn print(s: &str);
        pub(super) fn routing_resolve_path_to_device(path: &str) -> Option<IoTarget>;
        pub(super) fn kernel_capture_error_backtrace(output: &mut ErrorBacktrace);
    }
}

#[inline]
pub fn print(s: &str) {
    unsafe { kernel_calls::print(s) }
}

fn routing_error(kind: DriverErrorKind) -> KernelError {
    let mut backtrace = ErrorBacktrace::empty();
    unsafe { kernel_capture_error_backtrace(&mut backtrace) };
    KernelError::from_parts(ErrorKind::Driver(kind), None, Some(backtrace))
}

#[macro_export]
macro_rules! println {
    () => { $crate::print("\n") };
    ($($arg:tt)*) => {
        $crate::print(&$crate::alloc::format!("{}\n", core::format_args!($($arg)*)))
    };
}

pub trait RoutedOperation {
    unsafe fn invoke_at<'a>(
        dev: &'a Arc<DeviceObject>,
        req: &'a mut Self,
    ) -> impl Future<Output = Option<Result<DriverStep, KernelError>>> + Send + 'a;

    fn default_result_for_unhandled(&self) -> Result<DriverStep, KernelError> {
        Err(routing_error(DriverErrorKind::NotImplemented))
    }
}

pub trait IoRequest: RoutedOperation {
    type Handler: Copy;

    fn handler(ops: &DeviceOps) -> Option<&IoHandler<Self::Handler>>;

    fn call<'a>(
        handler: Self::Handler,
        dev: &'a Arc<DeviceObject>,
        req: &'a mut Self,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

pub trait PnpRequest: RoutedOperation {
    const OP: PnpOp;
    type Handler: Copy;

    fn handler(ops: &PnpOps) -> Option<&PnpHandler<Self::Handler>>;

    fn call<'a>(
        handler: Self::Handler,
        dev: &'a Arc<DeviceObject>,
        op: PnpOp,
        req: &'a mut Self,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;

    fn default_result_for_unhandled() -> Result<DriverStep, KernelError> {
        match Self::OP.unhandled_behavior() {
            UnhandledBehavior::Complete => Ok(DriverStep::Complete),
            UnhandledBehavior::Error(kind) => Err(routing_error(kind)),
        }
    }
}

async fn invoke_io_handler<K: IoRequest + ?Sized>(
    dev: &Arc<DeviceObject>,
    req: &mut K,
) -> Option<Result<DriverStep, KernelError>>
where
    K::Handler: Sync,
{
    let handler = K::handler(unsafe { dev.handlers() }.0)?;
    if handler.depth == 0 {
        return Some(K::call(handler.handler, dev, req).await);
    }

    let guard = acquire_slot(handler).await;
    let result = K::call(handler.handler, dev, req).await;
    drop(guard);
    Some(result)
}

async fn invoke_pnp_handler<K: PnpRequest>(
    dev: &Arc<DeviceObject>,
    req: &mut K,
) -> Option<Result<DriverStep, KernelError>>
where
    K::Handler: Sync,
{
    let ops = unsafe { dev.handlers() }.1?;
    let handler = K::handler(ops)?;
    Some(K::call(handler.handler, dev, K::OP, req).await)
}

macro_rules! impl_io_request {
    (for<$lt:lifetime> $ty:ty, $handler_ty:ty, $slot:ident) => {
        impl_io_request!(@impl [<$lt>] $ty, $handler_ty, $slot);
    };
    ($ty:ty, $handler_ty:ty, $slot:ident) => {
        impl_io_request!(@impl [] $ty, $handler_ty, $slot);
    };
    (@impl [$($generics:tt)*] $ty:ty, $handler_ty:ty, $slot:ident) => {
        impl $($generics)* IoRequest for $ty {
            type Handler = $handler_ty;

            #[inline]
            fn handler(ops: &DeviceOps) -> Option<&IoHandler<Self::Handler>> {
                ops.$slot.as_handler()
            }

            #[inline]
            fn call<'a>(
                handler: Self::Handler,
                dev: &'a Arc<DeviceObject>,
                req: &'a mut Self,
            ) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
                handler(dev, req.into())
            }
        }

        impl $($generics)* RoutedOperation for $ty {
            #[inline]
            unsafe fn invoke_at<'a>(
                dev: &'a Arc<DeviceObject>,
                req: &'a mut Self,
            ) -> impl Future<Output = Option<Result<DriverStep, KernelError>>> + Send + 'a {
                invoke_io_handler::<Self>(dev, req)
            }
        }
    };
}

impl_io_request!(
    for<'io> [Read<'io>],
    EvtIoRead,
    read
);

impl_io_request!(
    for<'io> [Write<'io>],
    EvtIoWrite,
    write
);

impl_io_request!(
    Flush,
    EvtIoFlush,
    flush
);

impl_io_request!(
    FlushDirty,
    EvtIoFlushDirty,
    flush_dirty
);

impl_io_request!(
    FlushOwner,
    EvtIoFlushOwner,
    flush_owner
);

impl_io_request!(
    for<'data> DeviceControl<'data>,
    EvtIoDeviceControl,
    device_control
);
impl<'data, O> IoRequest for Fs<'data, O>
where
    O: FsOperation + Send,
    O::Handler: Sync,
    for<'any> O::Params<'any>: Send,
    O::Result: Send,
{
    type Handler = O::Handler;

    fn handler(ops: &DeviceOps) -> Option<&IoHandler<Self::Handler>> {
        O::handler(ops.fs.as_ops()?)
    }

    fn call<'a>(
        handler: Self::Handler,
        dev: &'a Arc<DeviceObject>,
        req: &'a mut Self,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
        O::call(handler, dev, req)
    }
}

impl<'data, O> RoutedOperation for Fs<'data, O>
where
    O: FsOperation + Send,
    O::Handler: Sync,
    for<'any> O::Params<'any>: Send,
    O::Result: Send,
{
    unsafe fn invoke_at<'a>(
        dev: &'a Arc<DeviceObject>,
        req: &'a mut Self,
    ) -> impl Future<Output = Option<Result<DriverStep, KernelError>>> + Send + 'a {
        invoke_io_handler::<Self>(dev, req)
    }
}

macro_rules! impl_pnp_request {
    (for<$lt:lifetime> $ty:ty, $op:expr, $handler_ty:ty, $slot:ident) => {
        impl_pnp_request!(@impl [<$lt>] $ty, $op, $handler_ty, $slot);
    };
    ($ty:ty, $op:expr, $handler_ty:ty, $slot:ident) => {
        impl_pnp_request!(@impl [] $ty, $op, $handler_ty, $slot);
    };
    (@impl [$($generics:tt)*] $ty:ty, $op:expr, $handler_ty:ty, $slot:ident) => {
        impl $($generics)* PnpRequest for $ty {
            const OP: PnpOp = $op;
            type Handler = $handler_ty;

            fn handler(ops: &PnpOps) -> Option<&PnpHandler<Self::Handler>> {
                ops.$slot.as_handler()
            }

            fn call<'a>(
                handler: Self::Handler,
                dev: &'a Arc<DeviceObject>,
                op: PnpOp,
                req: &'a mut Self,
            ) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
                handler(dev, op, req)
            }
        }

        impl $($generics)* RoutedOperation for $ty {
            unsafe fn invoke_at<'a>(
                dev: &'a Arc<DeviceObject>,
                req: &'a mut Self,
            ) -> impl Future<Output = Option<Result<DriverStep, KernelError>>> + Send + 'a {
                invoke_pnp_handler::<Self>(dev, req)
            }

            fn default_result_for_unhandled(&self) -> Result<DriverStep, KernelError> {
                <$ty as PnpRequest>::default_result_for_unhandled()
            }
        }
    };
}

impl_pnp_request!(
    InitComplete,
    PnpOp::InitComplete,
    EvtPnpInitComplete,
    init_complete
);
impl_pnp_request!(
    StartDevice,
    PnpOp::StartDevice,
    EvtPnpStartDevice,
    start_device
);
impl_pnp_request!(
    QueryDeviceRelations,
    PnpOp::QueryDeviceRelations,
    EvtPnpQueryDeviceRelations,
    query_device_relations
);
impl_pnp_request!(
    QueryId,
    PnpOp::QueryId,
    EvtPnpQueryId,
    query_id
);
impl_pnp_request!(
    for<'data> RegisterDmaBacking<'data>,
    PnpOp::RegisterDmaBacking,
    EvtPnpRegisterDmaBacking,
    register_dma_backing
);
impl_pnp_request!(
    QueryResources,
    PnpOp::QueryResources,
    EvtPnpQueryResources,
    query_resources
);
impl_pnp_request!(
    SurpriseRemoval,
    PnpOp::SurpriseRemoval,
    EvtPnpSurpriseRemoval,
    surprise_removal
);
impl_pnp_request!(
    RemoveDevice,
    PnpOp::RemoveDevice,
    EvtPnpRemoveDevice,
    remove_device
);
impl_pnp_request!(
    StopDevice,
    PnpOp::StopDevice,
    EvtPnpStopDevice,
    stop_device
);

async fn call_one_device<K: RoutedOperation + ?Sized>(
    dev: &Arc<DeviceObject>,
    req: &mut K,
) -> Result<DriverStep, KernelError> {
    let _dispatch = dev.acquire_dispatch().map_err(routing_error)?;
    match unsafe { K::invoke_at(dev, req) }.await {
        Some(result) => match result? {
            DriverStep::Complete => Ok(DriverStep::Complete),
            DriverStep::Continue => req.default_result_for_unhandled(),
        },
        None => req.default_result_for_unhandled(),
    }
}

async fn call_down_stack<K: RoutedOperation + ?Sized>(
    dev: Arc<DeviceObject>,
    req: &mut K,
) -> Result<DriverStep, KernelError> {
    let first = dev.acquire_dispatch().map_err(routing_error)?;
    match unsafe { K::invoke_at(&dev, req) }.await {
        Some(Err(error)) => return Err(error),
        Some(Ok(DriverStep::Complete)) => return Ok(DriverStep::Complete),
        Some(Ok(DriverStep::Continue)) | None => {}
    }
    let snapshot = dev.devnode()
        .and_then(|node| node.stack.read().as_ref().map(|stack| stack.snapshot()));
    let Some(snapshot) = snapshot else {
        return req.default_result_for_unhandled();
    };
    let Some(index) = snapshot.iter().position(|layer| Arc::ptr_eq(&layer.device, &dev)) else {
        return Err(routing_error(DriverErrorKind::NoSuchDevice));
    };
    if index == 0 {
        return req.default_result_for_unhandled();
    }
    let mut dispatches = Vec::with_capacity(index + 1);
    dispatches.push(first);
    for layer in snapshot[..index].iter().rev() {
        let dev = &layer.device;
        dispatches.push(dev.acquire_dispatch().map_err(routing_error)?);
        match unsafe { K::invoke_at(dev, req) }.await {
            Some(Err(error)) => return Err(error),
            Some(Ok(DriverStep::Complete)) => return Ok(DriverStep::Complete),
            Some(Ok(DriverStep::Continue)) | None => {}
        }
    }
    req.default_result_for_unhandled()
}

macro_rules! routing_api {
    ($module:ident, $bound:ident) => {
        pub mod $module {
            use super::*;

            pub async fn send_to_device<K: $bound + ?Sized>(
                target: impl IoTargetSource + Send,
                req: &mut K,
            ) -> Result<DriverStep, KernelError> {
                let target = unsafe { target.resolve_target() }.map_err(routing_error)?;
                call_one_device(&target, req).await
            }

            pub async fn send_down_stack<K: $bound + ?Sized>(
                target: impl IoTargetSource + Send,
                req: &mut K,
            ) -> Result<DriverStep, KernelError> {
                let target = unsafe { target.resolve_target() }.map_err(routing_error)?;
                call_down_stack(target, req).await
            }

            pub async fn send_next_lower<K: $bound + ?Sized>(
                from: Arc<DeviceObject>,
                req: &mut K,
            ) -> Result<DriverStep, KernelError> {
                let Some(target) = from.lower() else {
                    return Err(routing_error(DriverErrorKind::NoSuchDevice));
                };
                call_down_stack(target, req).await
            }

            pub async fn send_to_stack_top<K: $bound + ?Sized>(
                dev_node_weak: Weak<DevNode>,
                req: &mut K,
            ) -> Result<DriverStep, KernelError> {
                match dev_node_weak.upgrade().and_then(|node| {
                    node.stack.read().as_ref().and_then(|stack| stack.get_top_device_object())
                }) {
                    Some(target) => call_down_stack(target, req).await,
                    None => Err(routing_error(DriverErrorKind::NoSuchDevice)),
                }
            }

            pub fn resolve_target(link_path: &str) -> Option<IoTarget> {
                unsafe { kernel_calls::routing_resolve_path_to_device(link_path) }
            }
        }
    };
}

routing_api!(io, IoRequest);
routing_api!(pnp, PnpRequest);

#[inline]
fn try_acquire_slot<T>(handler: &IoHandler<T>) -> bool {
    loop {
        let current = handler.running_request.load(Ordering::Acquire);
        if current >= handler.depth as u64 {
            return false;
        }
        if handler
            .running_request
            .compare_exchange(current, current + 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
    }
}

struct SlotAcquireFuture<'a, T> {
    handler: &'a IoHandler<T>,
    waiter: RawWaiterNode,
}

impl<T> Future for SlotAcquireFuture<'_, T> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.get_unchecked_mut() };
        let handler = this.handler;
        let mut waiter = unsafe { Pin::new_unchecked(&mut this.waiter) };
        if try_acquire_slot(handler) {
            unsafe { handler.waiters.remove(waiter.as_mut()) };
            return Poll::Ready(());
        }
        unsafe { handler.waiters.register(waiter.as_mut(), cx.waker()) };
        if try_acquire_slot(handler) {
            unsafe { handler.waiters.remove(waiter.as_mut()) };
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl<T> Drop for SlotAcquireFuture<'_, T> {
    fn drop(&mut self) {
        let notified = unsafe {
            self.handler
                .waiters
                .remove(Pin::new_unchecked(&mut self.waiter))
        };
        if notified && self.handler.running_request.load(Ordering::Acquire) < self.handler.depth as u64
        {
            self.handler.waiters.notify_one();
        }
    }
}

struct SlotGuard<'a, T> {
    handler: &'a IoHandler<T>,
}

impl<T> Drop for SlotGuard<'_, T> {
    fn drop(&mut self) {
        self.handler.running_request.fetch_sub(1, Ordering::Release);
        self.handler.waiters.notify_one();
    }
}

async fn acquire_slot<T>(handler: &IoHandler<T>) -> SlotGuard<'_, T> {
    SlotAcquireFuture {
        handler,
        waiter: RawWaiterNode::new(),
    }
    .await;
    SlotGuard { handler }
}
