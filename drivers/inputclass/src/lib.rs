#![no_std]
#![no_main]

extern crate alloc;

mod control;
mod stream;

use alloc::sync::{Arc, Weak};
use control::InputControl;
use core::future::{Future, poll_fn};
use core::panic::PanicInfo;
use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::io::DeviceControlOp;
use kernel_api::pnp::{
    DriverStep, PnpOps, RemovalCause, RemovalError, StartDevice, create_control_device_with_init,
};
use kernel_api::protocol::input::{InputReport, InputSourceClient, InputSourceProtocol};
use kernel_api::runtime::{monotonic_ns, spawn_owned};
use kernel_api::spin::Mutex;
use kernel_api::util::panic_common;
use kernel_api::{lifecycle_handler, request_handler};
use stream::Stream;
use user_types::device::input::{
    CAP_KEYBOARD, CAP_POINTER, CAP_WHEEL, DEVICE_ADDED, DEVICE_REMOVED, INPUT_AVAILABLE,
    INPUT_INTERFACE, IOCTL_INPUT_ACQUIRE, IOCTL_INPUT_ENUMERATE, IOCTL_INPUT_QUERY,
    IOCTL_INPUT_RELEASE, IOCTL_INPUT_SET_OUTPUT, IOCTL_INPUT_STATE, InputDevice, InputEvent,
    InputState, KEY, POINTER, RESET,
};
use user_types::object::ObjectRights;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(env!("CARGO_PKG_NAME"), info)
}

struct Input {
    control: Weak<DeviceObject>,
    source: Option<(InputDevice, InputSourceClient)>,
    state: InputState,
    stream: Option<Stream>,
}

static INPUT: Mutex<Input> = Mutex::new(Input {
    control: Weak::new(),
    source: None,
    state: InputState {
        sequence: 0,
        pressed: [0; 4],
        buttons: 0,
        total_x: 0,
        total_y: 0,
        total_wheel_x: 0,
        total_wheel_y: 0,
    },
    stream: None,
});
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Registration(u64);

impl Drop for Registration {
    fn drop(&mut self) {
        let mut input = INPUT.lock();
        if !matches!(&input.source, Some((info, _)) if info.id == self.0) {
            return;
        }
        let source = input.source.take();
        let retired = input.take_closed_stream();
        input.publish(InputEvent {
            timestamp_ns: monotonic_ns(),
            device_id: self.0,
            kind: DEVICE_REMOVED,
            ..InputEvent::default()
        });
        let target = input.flush();
        drop(input);
        drop(retired);
        drop(source);
        if let Some(target) = target {
            let _ = target.notify(INPUT_AVAILABLE);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    let mut init = DeviceInit::with_pnp(Some(PnpOps {
        remove: Some(remove),
        force_remove: Some(force_remove),
        ..PnpOps::new()
    }));
    init.ops.register::<DeviceControlOp, InputControl>();
    init.publish_interface(
        INPUT_INTERFACE,
        &[
            (IOCTL_INPUT_ENUMERATE, ObjectRights::OBSERVE),
            (IOCTL_INPUT_QUERY, ObjectRights::OBSERVE),
            (IOCTL_INPUT_STATE, ObjectRights::CONSUME),
            (IOCTL_INPUT_ACQUIRE, ObjectRights::ACQUIRE_MEMORY),
            (IOCTL_INPUT_RELEASE, ObjectRights::CONSUME),
            (IOCTL_INPUT_SET_OUTPUT, ObjectRights::CONFIGURE),
        ],
    )
    .map_err(error)?;
    let control = create_control_device_with_init(driver, env!("CARGO_PKG_NAME").into(), init)?;
    INPUT.lock().control = Arc::downgrade(&control);
    driver.set_device_add(add);
    Ok(())
}

extern "C" fn add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.pnp_ops = Some(PnpOps {
        start_device: Some(start),
        remove: Some(remove),
        force_remove: Some(force_remove),
        ..PnpOps::new()
    });
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn start(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let source = InputSourceClient::open_lower(device).map_err(error)?;
    let caps = source.capabilities()?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let info = InputDevice {
        id,
        capabilities: u32::from(caps.keyboard) * CAP_KEYBOARD
            | u32::from(caps.pointer) * CAP_POINTER
            | u32::from(caps.wheel) * CAP_WHEEL,
    };
    let (target, retired) = {
        let mut input = INPUT.lock();
        if input.source.is_some() {
            return Err(error(DriverErrorKind::DeviceNotReady));
        }
        input.source = Some((info, source.clone()));
        let retired = input.take_closed_stream();
        input.publish(InputEvent {
            timestamp_ns: monotonic_ns(),
            device_id: id,
            kind: DEVICE_ADDED,
            data: [info.capabilities, 0, 0, 0, 0, 0],
            ..InputEvent::default()
        });
        (input.flush(), retired)
    };
    drop(retired);
    if let Some(target) = target {
        let _ = target.notify(INPUT_AVAILABLE);
    }
    let registration = Registration(id);
    spawn_owned(device, move |device| async move {
        let _registration = registration;
        let mut stopping = pin!(device.quiescing());
        let mut reports = [InputReport::Reset(0); 32];
        loop {
            let count = {
                let mut read = pin!(source.read(&mut reports));
                poll_fn(|cx| {
                    if stopping.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    read.as_mut().poll(cx).map(Result::ok)
                })
                .await
            };
            let Some(count) = count.filter(|n| *n != 0 && *n <= reports.len()) else {
                break;
            };
            let mut input = INPUT.lock();
            let retired = input.take_closed_stream();
            let initial = input.state.sequence;
            for report in &reports[..count] {
                let (kind, timestamp_ns, data) = match *report {
                    InputReport::Keyboard(key) => {
                        let usage = key.usage as usize;
                        if usage >= 256 {
                            continue;
                        }
                        let down = input.state.pressed[usage / 64] & (1 << (usage % 64)) != 0;
                        if down == key.pressed {
                            continue;
                        }
                        (
                            KEY,
                            key.timestamp_ns,
                            [key.usage as u32, u32::from(key.pressed), 0, 0, 0, 0],
                        )
                    }
                    InputReport::Pointer(pointer) => (
                        POINTER,
                        pointer.timestamp_ns,
                        [
                            pointer.dx as u32,
                            pointer.dy as u32,
                            pointer.wheel_x as u32,
                            pointer.wheel_y as u32,
                            pointer.buttons,
                            pointer.buttons ^ input.state.buttons,
                        ],
                    ),
                    InputReport::Reset(time) => (RESET, time, [0; 6]),
                };
                input.publish(InputEvent {
                    device_id: id,
                    kind,
                    timestamp_ns,
                    data,
                    ..InputEvent::default()
                });
            }
            let target = if input.state.sequence != initial {
                input.flush()
            } else {
                None
            };
            drop(input);
            drop(retired);
            if let Some(target) = target {
                let _ = target.notify(INPUT_AVAILABLE);
            }
        }
    })
    .map_err(error)?;
    Ok(DriverStep::Complete)
}

fn close_control(device: &Arc<DeviceObject>) {
    let mut input = INPUT.lock();
    if input.control.as_ptr() == Arc::as_ptr(device) {
        let stream = input.stream.take();
        drop(input);
        drop(stream);
    }
}

#[lifecycle_handler]
async fn remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    close_control(device);
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(
    device: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    close_control(device);
    Ok(())
}
