extern crate alloc;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::time::Duration;
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol};
use kernel_api::display::SoftwareDisplay;
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::io::{DeviceControlHandler, DeviceControlOp};
use kernel_api::pnp::{
    DeviceIds, DeviceRelationType, DriverStep, PnpOps, QueryDeviceRelations, RemovalCause,
    RemovalError, StartDevice, create_child_with_init, get_boot_framebuffer,
};
use kernel_api::protocol::display::{DISPLAY_CLASS, DisplayAdapterClient, GraphicsMemoryClient};
use kernel_api::request::DeviceControl;
use kernel_api::runtime::sleep;
use kernel_api::util::panic_common;
use kernel_api::{lifecycle_handler, request_handler};
use user_types::device::display::{
    ADAPTER_INTERFACE, DISPLAY_VERSION, FencePoint, IOCTL_DISPLAY_ALLOCATE, IOCTL_DISPLAY_CAPS,
    IOCTL_DISPLAY_CAPTURE, IOCTL_DISPLAY_CLEAR, IOCTL_DISPLAY_COMMIT, IOCTL_DISPLAY_CONNECT,
    IOCTL_DISPLAY_CURSOR, IOCTL_DISPLAY_PRESENT, IOCTL_DISPLAY_RAW, IOCTL_DISPLAY_SIGNAL,
    IOCTL_DISPLAY_WAIT, ModeTiming, PRODUCER_FENCE, Present,
};
use user_types::object::ObjectRights;

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(env!("CARGO_PKG_NAME"), info)
}

struct Control;

impl DeviceControlHandler for Control {
    #[request_handler]
    async fn handler(
        device: &Arc<DeviceObject>,
        req: &mut DeviceControl<'_>,
    ) -> Result<DriverStep, KernelError> {
        let pid = req
            .requestor_pid
            .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
        let adapter = device
            .try_devext::<SoftwareDisplay>()
            .map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
        let input = req
            .data
            .take_exact::<Vec<u8>>()
            .map_err(|_| error(DriverErrorKind::InvalidParameter))?;
        if req.code == IOCTL_DISPLAY_WAIT {
            let point = FencePoint::from_le_bytes(
                input
                    .as_slice()
                    .try_into()
                    .map_err(|_| error(DriverErrorKind::InvalidParameter))?,
            );
            adapter.wait(pid, point).await?;
            req.set_data_t(Vec::<u8>::new());
            return Ok(DriverStep::Complete);
        }
        if req.code == IOCTL_DISPLAY_PRESENT {
            let present = Present::from_le_bytes(
                *input
                    .first_chunk()
                    .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?,
            );
            if present.fence == PRODUCER_FENCE {
                adapter
                    .wait(
                        pid,
                        FencePoint {
                            version: DISPLAY_VERSION,
                            flags: 0,
                            epoch: present.epoch,
                            fence: present.fence,
                            value: present.value,
                            timeout_ns: 5_000_000_000,
                        },
                    )
                    .await?;
            }
            if let Some(ns) = adapter.deadline(pid, &input)? {
                sleep(Duration::from_nanos(ns)).await;
            }
        }
        let (output, memory) = adapter.control(req.code, pid, &input)?;
        req.memory_export = memory;
        req.set_data_t(output);
        Ok(DriverStep::Complete)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(add);
    Ok(())
}

extern "C" fn add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.pnp_ops = Some(PnpOps {
        query_device_relations: Some(enumerate),
        remove: Some(remove),
        force_remove: Some(force_remove),
        ..PnpOps::new()
    });
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn enumerate(
    device: &Arc<DeviceObject>,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }
    let boot = unsafe { get_boot_framebuffer() };
    for index in 0..if RAM_DISPLAY { 2 } else { 1 } {
        let (name, instance, hwid, output) = if RAM_DISPLAY {
            let modes = [
                (1280, 720, 60),
                (1920, 1080, 60),
                (1024, 768, 75),
                (800, 600, 120),
            ];
            let output = SoftwareDisplay::new(
                None,
                modes
                    .into_iter()
                    .map(|(width, height, hz)| ModeTiming {
                        width,
                        height,
                        refresh_numerator: hz,
                        refresh_denominator: 1,
                        ..ModeTiming::default()
                    })
                    .collect(),
                boot.is_none() && index == 0,
            );
            (
                format!("RAM display {index}"),
                format!("PLATFORM\\RAMDISPLAY\\0\\Display\\{index}"),
                "RAMDISPLAY\\Output",
                output,
            )
        } else {
            let Some(info) = boot else { break };
            let output = SoftwareDisplay::new(
                Some(info),
                vec![ModeTiming {
                    width: info.image.width,
                    height: info.image.height,
                    refresh_denominator: 1,
                    ..ModeTiming::default()
                }],
                true,
            );
            (
                "Firmware display".into(),
                "PLATFORM\\BOOTFB\\0\\Display\\0".into(),
                "BOOTFB\\Output",
                output,
            )
        };
        create_child_with_init(
            device,
            name,
            instance,
            DeviceIds {
                hardware: vec![hwid.into()],
                compatible: vec![],
            },
            Some(DISPLAY_CLASS.into()),
            async move {
                let mut init = DeviceInit::with_pnp(Some(PnpOps {
                    start_device: Some(start_output),
                    remove: Some(remove),
                    force_remove: Some(force_remove),
                    ..PnpOps::new()
                }));
                init.set_dev_ext_from(output);
                init.ops.register::<DeviceControlOp, Control>();
                init.publish_interface(
                    ADAPTER_INTERFACE,
                    &[
                        (IOCTL_DISPLAY_CAPS, ObjectRights::OBSERVE),
                        (
                            IOCTL_DISPLAY_ALLOCATE,
                            ObjectRights::CONFIGURE | ObjectRights::ACQUIRE_MEMORY,
                        ),
                        (IOCTL_DISPLAY_PRESENT, ObjectRights::SUBMIT),
                        (IOCTL_DISPLAY_WAIT, ObjectRights::SUBMIT),
                        (IOCTL_DISPLAY_SIGNAL, ObjectRights::SUBMIT),
                        (IOCTL_DISPLAY_CURSOR, ObjectRights::SUBMIT),
                        (IOCTL_DISPLAY_CLEAR, ObjectRights::CONFIGURE),
                        (IOCTL_DISPLAY_COMMIT, ObjectRights::CONFIGURE),
                        (IOCTL_DISPLAY_CONNECT, ObjectRights::CONFIGURE),
                        (
                            IOCTL_DISPLAY_CAPTURE,
                            ObjectRights::CONFIGURE | ObjectRights::ACQUIRE_MEMORY,
                        ),
                        (
                            IOCTL_DISPLAY_RAW,
                            ObjectRights::CONFIGURE | ObjectRights::ACQUIRE_MEMORY,
                        ),
                    ],
                )
                .map_err(error)?;
                Ok(init)
            },
        )
        .await?;
    }
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn start_output(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    device
        .try_devext::<SoftwareDisplay>()
        .map_err(|_| error(DriverErrorKind::NoSuchDevice))?
        .start()?;
    GraphicsMemoryClient::register_ext::<SoftwareDisplay>(device)
        .and_then(|()| GraphicsMemoryClient::activate(device))
        .and_then(|()| DisplayAdapterClient::register_ext::<SoftwareDisplay>(device))
        .and_then(|()| DisplayAdapterClient::activate(device))
        .map_err(error)?;
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    if let Ok(output) = device.try_devext::<SoftwareDisplay>() {
        output.retire();
    }
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(
    device: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    if let Ok(output) = device.try_devext::<SoftwareDisplay>() {
        output.retire();
    }
    Ok(())
}
