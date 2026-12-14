use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::ptr::null;
use core::slice;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use crate::{io, pnp};
use crate::io::{send_down_stack, send_to_device};
use kernel_types::arch::{PhysAddr, VirtAddr};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::device::{AttachedLayer, DevNode, DeviceInit, DeviceObject, StackRole};
use kernel_types::dma::{IoBufferBacking, IoBufferBackingConfig, IoBufferBackingDesc};
use kernel_types::error::{DriverErrorKind, ErrorKind, KernelError};
use kernel_types::io::{DeviceOps, DeviceRead, DeviceReadOp};
use kernel_types::pnp::{DeviceIds, DriverStep, PnpOps, QueryId, QueryIdType, StartDevice};
use kernel_types::request::{Read, RequestBatch};

extern crate std;

#[unsafe(export_name = "resolve_virtual_range_frame")]
extern "C" fn hosted_resolve_virtual_range_frame(_root: kernel_types::arch::AddressSpaceRoot, addr: VirtAddr) -> Option<(u64, PhysAddr)> {
    Some((4096, PhysAddr::new(addr.as_u64())))
}

fn noop_waker() -> Waker {
    unsafe fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {}
    unsafe fn wake_by_ref(_: *const ()) {}
    unsafe fn drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
    unsafe { Waker::from_raw(RawWaker::new(null(), &VTABLE)) }
}

fn block_on_ready<F: Future>(mut future: F) -> F::Output {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    match unsafe { Pin::new_unchecked(&mut future) }.poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("test future unexpectedly returned Pending"),
    }
}

fn device_with_ops(ops: DeviceOps) -> Arc<DeviceObject> {
    let mut init = DeviceInit::new();
    init.ops = ops;
    DeviceObject::new(init)
}

extern "C" fn read_handler<'a, 'io>(
    _dev: &'a Arc<DeviceObject>,
    request: RequestBatch<'a, Read<'io>>,
) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
    let request = &mut request.into_slice()[0];
    async move {
        if let Some(buffer) = request.buffer.as_mut() {
            let out = buffer.try_as_mut_slice().unwrap();
            out[0] = request.len as u8;
        }
        Ok(DriverStep::Complete)
    }
    .into_abi()
}

extern "C" fn continue_handler<'a, 'io>(
    _dev: &'a Arc<DeviceObject>,
    _request: RequestBatch<'a, Read<'io>>,
) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
    async { Ok(DriverStep::Continue) }.into_abi()
}

struct TestRead;
impl DeviceRead for TestRead {
    extern "C" fn handler<'a, 'io>(
        dev: &'a Arc<DeviceObject>,
        request: RequestBatch<'a, Read<'io>>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
        read_handler(dev, request)
    }
}

struct ContinueRead;
impl DeviceRead for ContinueRead {
    extern "C" fn handler<'a, 'io>(
        dev: &'a Arc<DeviceObject>,
        request: RequestBatch<'a, Read<'io>>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>> {
        continue_handler(dev, request)
    }
}

#[test]
fn typed_read_updates_buffer() {
    let mut ops = DeviceOps::empty();
    ops.register::<DeviceReadOp, TestRead>();
    let device = device_with_ops(ops);
    let mut out = [0u8; 1];
    let status = {
        let backing = IoBufferBacking::new(
            IoBufferBackingDesc::SliceMut(&mut out),
            IoBufferBackingConfig::worst_case_for_len(1),
        )
        .unwrap();
        let buffer = backing.create_from_device(0, 1).unwrap();
        let mut request = Read::new(0, 7, false, Some(buffer));
        block_on_ready(send_to_device(&device, slice::from_mut(&mut request)))
    };
    assert!(matches!(status, Ok(DriverStep::Complete)));
    assert_eq!(out, [7]);
}

#[test]
fn continue_traverses_to_lower_device() {
    let mut upper_ops = DeviceOps::empty();
    upper_ops.register::<DeviceReadOp, ContinueRead>();
    let upper = device_with_ops(upper_ops);
    let mut lower_ops = DeviceOps::empty();
    lower_ops.register::<DeviceReadOp, TestRead>();
    let lower = device_with_ops(lower_ops);
    let node = DevNode::new("stack".into(), "stack".into(),
        DeviceIds { hardware: Vec::new(), compatible: Vec::new() }, None, None);
    upper.attach_devnode(&node);
    lower.attach_devnode(&node);
    {
        let mut stack = node.stack.write();
        let stack = stack.as_mut().unwrap();
        unsafe {
            stack.attach(AttachedLayer { role: StackRole::Pdo, device: lower, driver: None }).unwrap();
            stack.attach(AttachedLayer { role: StackRole::Function, device: upper.clone(), driver: None }).unwrap();
        }
    }

    let mut out = [0u8; 1];
    let status = {
        let backing = IoBufferBacking::new(
            IoBufferBackingDesc::SliceMut(&mut out),
            IoBufferBackingConfig::worst_case_for_len(1),
        )
        .unwrap();
        let buffer = backing.create_from_device(0, 1).unwrap();
        let mut request = Read::new(0, 3, false, Some(buffer));
        block_on_ready(send_down_stack(upper, slice::from_mut(&mut request)))
    };
    assert!(matches!(status, Ok(DriverStep::Complete)));
    assert_eq!(out, [3]);
}

#[test]
fn typed_pnp_uses_operation_default_when_unhandled() {
    let device = DeviceObject::new(DeviceInit::with_pnp(Some(PnpOps::new())));
    let mut query = QueryId {
        id_type: QueryIdType::DeviceId,
        ids: Vec::new(),
    };
    let error = block_on_ready(pnp::send_down_stack(device.clone(), &mut query)).unwrap_err();
    assert_eq!(
        error.kind(),
        ErrorKind::Driver(DriverErrorKind::NotImplemented)
    );

    let mut start = StartDevice {
        resources: Vec::new(),
    };
    assert!(matches!(
        block_on_ready(pnp::send_down_stack(&device, &mut start)),
        Ok(DriverStep::Complete)
    ));
}
