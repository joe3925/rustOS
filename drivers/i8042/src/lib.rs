#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]

extern crate alloc;

mod i8042;
mod interrupt;
mod keyboard;
mod mouse;

use alloc::sync::Arc;
use alloc::vec;
use core::future::{Future, poll_fn};
use core::panic::PanicInfo;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::task::Poll;
use core::time::Duration;
use i8042::{ACK, DATA, OUTPUT_FULL, RESEND, STATUS, reply, send, write};
use interrupt::{Receiver, capture, notify};
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::irq::{
    HardwareInterruptId, InterruptTrigger, IrqHandle, IrqHandleExt, IrqHandler, IrqMeta,
    bind_wired_interrupt, irq_wait_ok,
};
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::kernel_types::port::Port;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOps, QueryDeviceRelations, QueryId, StartDevice,
    create_child_with_init, query_stored_device_id,
};
use kernel_api::protocol::input::{
    INPUT_SOURCE_CLASS, InputCapabilities, InputReport, InputSourceClient, InputSourceProtocol,
};
use kernel_api::runtime::{Instant, monotonic_ns, sleep};
use kernel_api::spin::{Mutex, Once};
use kernel_api::util::panic_common;
use kernel_api::{lifecycle_handler, request_handler};
use kernel_sync::locks::AsyncMutex;
use kernel_sync::queues::BoundedMpmcQueue;
use keyboard::Keyboard;
use mouse::Mouse;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(env!("CARGO_PKG_NAME"), info)
}

struct Controller {
    receiver: Arc<Receiver>,
    interrupts: [Option<IrqHandle>; 2],
    capabilities: InputCapabilities,
    decoder: AsyncMutex<(Keyboard, Mouse)>,
    commands: AsyncMutex<()>,
    stopped: AtomicBool,
}

impl Controller {
    fn stop(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            write(STATUS, 0xad);
            write(STATUS, 0xa7);
            for irq in self.interrupts.iter().flatten() {
                irq.unregister();
            }
        }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.stop();
    }
}

impl InputSourceProtocol for Controller {
    fn capabilities(&self) -> Result<InputCapabilities, KernelError> {
        Ok(self.capabilities)
    }

    async fn read(&self, reports: &mut [InputReport]) -> Result<usize, KernelError> {
        if reports.is_empty() {
            return Err(error(DriverErrorKind::InvalidParameter));
        }
        let mut decoder = self
            .decoder
            .try_lock()
            .ok_or_else(|| error(DriverErrorKind::DeviceNotReady))?;
        let (keyboard, mouse) = &mut *decoder;
        let mut count = 0;
        loop {
            if self.stopped.load(Ordering::Acquire) {
                return Err(error(DriverErrorKind::DeviceRemoving));
            }
            while count < reports.len() {
                let report = if self.receiver.overflow.load(Ordering::Acquire) {
                    while self.receiver.bytes.try_pop().is_some() {}
                    keyboard.reset();
                    mouse.reset();
                    self.receiver.overflow.store(false, Ordering::Release);
                    InputReport::Reset(monotonic_ns())
                } else if let Some(report) = keyboard.take_pending() {
                    report
                } else if let Some(byte) = self.receiver.bytes.try_pop() {
                    let decoded = if byte.auxiliary {
                        mouse.push(byte.value, byte.timestamp_ns)
                    } else {
                        keyboard.push(byte.value, byte.timestamp_ns)
                    };
                    let Some(report) = decoded else { continue };
                    report
                } else {
                    break;
                };
                reports[count] = report;
                count += 1;
            }
            if count != 0 {
                return Ok(count);
            }
            let mut waits = self
                .interrupts
                .map(|irq| irq.map(|h| h.wait(IrqMeta::new())));
            let result = poll_fn(|cx| {
                for wait in waits.iter_mut().flatten() {
                    if let Poll::Ready(result) = Pin::new(wait).poll(cx) {
                        return Poll::Ready(irq_wait_ok(result));
                    }
                }
                if self.receiver.overflow.load(Ordering::Acquire) || !self.receiver.bytes.is_empty()
                {
                    Poll::Ready(true)
                } else {
                    Poll::Pending
                }
            })
            .await;
            if !result {
                return Err(error(DriverErrorKind::DeviceRemoving));
            }
        }
    }

    async fn set_leds(&self, leds: u8) -> Result<(), KernelError> {
        if !self.capabilities.keyboard || leds & !7 != 0 {
            return Err(error(DriverErrorKind::InvalidParameter));
        }
        let _guard = self.commands.lock().await;
        let ps2_leds = ((leds & 3) << 1) | (leds >> 2);
        for byte in [0xed, ps2_leds] {
            let mut retries = 2;
            'command: loop {
                if self.stopped.load(Ordering::Acquire) {
                    return Err(error(DriverErrorKind::DeviceRemoving));
                }
                self.receiver.reply.store(0, Ordering::Release);
                if !write(DATA, byte) {
                    return Err(error(DriverErrorKind::Timeout));
                }
                let deadline = Instant::after(Duration::from_millis(100));
                loop {
                    match self.receiver.reply.load(Ordering::Acquire) {
                        ACK => break 'command,
                        RESEND if retries > 0 => {
                            retries -= 1;
                            continue 'command;
                        }
                        RESEND => return Err(error(DriverErrorKind::DeviceError)),
                        _ if Instant::now() >= deadline => {
                            return Err(error(DriverErrorKind::Timeout));
                        }
                        _ => sleep(Duration::from_millis(1)).await,
                    }
                }
            }
        }
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(ps2_device_add);
    Ok(())
}

extern "C" fn ps2_device_add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.pnp_ops = Some(PnpOps {
        remove: Some(remove),
        force_remove: Some(force_remove),
        start_device: Some(ps2_start),
        query_device_relations: Some(ps2_query_devrels),
        ..PnpOps::new()
    });
    init.set_dev_ext_from(Once::<Arc<Controller>>::new());
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn ps2_start(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let extension = device
        .try_devext::<Once<Arc<Controller>>>()
        .map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
    if extension.get().is_some() {
        return Ok(DriverStep::Continue);
    }
    if !write(STATUS, 0xad) || !write(STATUS, 0xa7) {
        return Ok(DriverStep::Continue);
    }
    for _ in 0..256 {
        if unsafe { Port::<u8>::new(STATUS).read() } & OUTPUT_FULL == 0 {
            break;
        }
        let _ = unsafe { Port::<u8>::new(DATA).read() };
    }
    if !write(STATUS, 0xaa)
        || reply(false).await != Some(0x55)
        || !write(STATUS, 0xad)
        || !write(STATUS, 0xa7)
        || !write(STATUS, 0x20)
    {
        return Ok(DriverStep::Continue);
    }
    let Some(config) = reply(false).await else {
        return Ok(DriverStep::Continue);
    };
    let mut config = (config | 0x30) & !0x43;
    if !write(STATUS, 0x60) || !write(DATA, config) {
        return Err(error(DriverErrorKind::DeviceError));
    }
    let keyboard_port = write(STATUS, 0xab) && reply(false).await == Some(0);
    let mouse_port = write(STATUS, 0xa9) && reply(false).await == Some(0);
    let keyboard = keyboard_port
        && write(STATUS, 0xae)
        && send(false, 0xf5).await
        && send(false, 0xf0).await
        && send(false, 2).await;
    if !keyboard {
        write(STATUS, 0xad);
    }

    let pointer =
        mouse_port && write(STATUS, 0xa8) && send(true, 0xf5).await && send(true, 0xf6).await;
    let mut mouse_id = 0;
    if pointer {
        for rates in [[200, 100, 80], [200, 200, 80]] {
            let mut success = true;
            for rate in rates {
                if !send(true, 0xf3).await || !send(true, rate).await {
                    success = false;
                    break;
                }
            }
            if !success || !send(true, 0xf2).await {
                break;
            }
            match reply(true).await {
                Some(id @ (3 | 4)) => mouse_id = id,
                _ => break,
            }
            if mouse_id == 4 {
                break;
            }
        }
    }
    if pointer && send(true, 0xf3).await {
        let _ = send(true, 200).await;
    }
    let pointer = pointer && send(true, 0xf4).await;
    let keyboard = keyboard && send(false, 0xf4).await;
    if !keyboard && !pointer {
        write(STATUS, 0xad);
        write(STATUS, 0xa7);
        return Ok(DriverStep::Continue);
    }

    let mut controller = Controller {
        receiver: Arc::new(Receiver {
            bytes: BoundedMpmcQueue::new(256),
            overflow: AtomicBool::new(false),
            reply: AtomicU8::new(0),
            ports: Mutex::new(()),
        }),
        interrupts: [None; 2],
        capabilities: InputCapabilities {
            keyboard,
            pointer,
            wheel: mouse_id != 0,
        },
        decoder: AsyncMutex::new((Keyboard::new(), Mouse::new(mouse_id))),
        commands: AsyncMutex::new(()),
        stopped: AtomicBool::new(false),
    };
    for (index, (enabled, irq)) in [(keyboard, 1), (pointer, 12)].into_iter().enumerate() {
        if !enabled {
            continue;
        }
        let handle = bind_wired_interrupt(
            HardwareInterruptId(irq),
            InterruptTrigger::Edge,
            IrqHandler::Split {
                hard: capture,
                soft: notify,
            },
            Arc::as_ptr(&controller.receiver) as usize,
        )
        .ok_or_else(|| error(DriverErrorKind::DeviceError))?;
        controller.interrupts[index] = Some(handle);
        handle.set_device(device).map_err(error)?;
        config &= !(0x10 << index);
        config |= 1 << index;
    }
    if !write(STATUS, 0x60) || !write(DATA, config) {
        return Err(error(DriverErrorKind::DeviceError));
    }
    extension.call_once(|| Arc::new(controller));
    Ok(DriverStep::Continue)
}

#[request_handler]
async fn ps2_query_devrels(
    device: &Arc<DeviceObject>,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }
    let extension = device
        .try_devext::<Once<Arc<Controller>>>()
        .map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
    let Some(controller) = extension.get() else {
        return Ok(DriverStep::Complete);
    };
    create_child_with_init(
        device,
        "PS/2 input".into(),
        "I8042\\Input0".into(),
        DeviceIds {
            hardware: vec!["PS2\\Input".into()],
            compatible: vec!["INPUT\\Generic".into()],
        },
        Some(INPUT_SOURCE_CLASS.into()),
        async {
            let mut init = DeviceInit::with_pnp(Some(PnpOps {
                remove: Some(remove),
                force_remove: Some(force_remove),
                query_id: Some(ps2_child_query_id),
                start_device: Some(ps2_child_start),
                ..PnpOps::new()
            }));
            init.set_dev_ext_from(controller.clone());
            Ok(init)
        },
    )
    .await?;
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn ps2_child_query_id(
    device: &Arc<DeviceObject>,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    query_stored_device_id(device, req)
}

#[request_handler]
async fn ps2_child_start(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    InputSourceClient::register_field::<Arc<Controller>, Controller>(device, Arc::as_ref)
        .and_then(|()| InputSourceClient::activate(device))
        .map_err(error)?;
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    if let Ok(extension) = device.try_devext::<Once<Arc<Controller>>>()
        && let Some(controller) = extension.get()
    {
        controller.stop();
    }
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(
    device: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    if let Ok(extension) = device.try_devext::<Once<Arc<Controller>>>()
        && let Some(controller) = extension.get()
    {
        controller.stop();
    }
    Ok(())
}
