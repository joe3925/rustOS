#![no_std]
#![cfg_attr(leeward_kernel_runtime, feature(portable_simd))]
#![feature(const_type_name)]
#![allow(static_mut_refs)]
#![feature(generic_const_exprs)]
#![feature(specialization)]
#![feature(allocator_api)]
#![allow(improper_ctypes, improper_ctypes_definitions)]
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use crate::async_ffi::AbiFuture;
use crate::device::{DevNode, DeviceObject};
use crate::pnp::{
    DriverStep, InitComplete, QueryDeviceRelations, QueryId, QueryResources,
    RegisterDmaBacking, RemoveDevice, StartDevice, StopDevice, SurpriseRemoval,
};
use crate::request::{
    DeviceControl, Flush, FlushDirty, FlushOwner, Fs, FsAppend, FsClose, FsCreate, FsDelete,
    FsFlush, FsGetInfo, FsOpen, FsRead, FsReadDir, FsRemoveDir, FsRename, FsSeek, FsSetLen, FsWrite,
    FsZeroRange, Read, RequestBatch, Write,
};
use device::{DeviceInit, DriverObject};
use error::KernelError;
use pnp::{DeviceEvent, ProbeContext, ProbeOutcome};

extern crate alloc;
#[cfg(test)]
extern crate std;
extern crate self as kernel_types;
extern crate self as kernel_api;

pub use prost::Message;
pub mod aml;
pub mod arch;
pub use kernel_executor::async_ffi;
pub mod benchmark;
pub mod capacity;
pub mod device;
pub mod dma;
pub mod error;
pub mod fdt;
pub mod fs;
pub mod io;
pub mod irq;
pub mod memory;
#[cfg(leeward_kernel_runtime)]
mod memcmp;
#[cfg(leeward_kernel_runtime)]
mod memset;
pub mod mmio;
pub mod object_manager;
pub mod pci;
pub mod pnp;
pub mod port;
pub mod protocol;
pub mod radix_map;
pub mod request;
pub mod runtime;
pub mod state_map;
pub mod sparse_range_radix;
pub mod status;
pub mod storage;

#[cfg(test)]
mod test;

pub use kernel_macros::RequestPayload;
pub use request::{RequestPayload, RequestPayloadInto};

pub fn guid_to_string(guid: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let d2 = u16::from_le_bytes([guid[4], guid[5]]);
    let d3 = u16::from_le_bytes([guid[6], guid[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]
    )
}
pub type EvtDriverDeviceAdd = extern "C" fn(
    driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError>;
pub type EvtDriverProbeDevice = for<'a> extern "C" fn(
    driver: &'a Arc<DriverObject>,
    context: &'a ProbeContext,
) -> AbiFuture<'a, ProbeOutcome>;
pub type EvtDriverUnload = extern "C" fn(
    driver: Arc<DriverObject>,
) -> AbiFuture<'static, Result<DriverStep, KernelError>>;

pub type EvtIoRead =
    for<'a, 'io> extern "C" fn(
        &'a Arc<DeviceObject>,
        RequestBatch<'a, Read<'io>>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;

pub type EvtIoWrite =
    for<'a, 'io> extern "C" fn(
        &'a Arc<DeviceObject>,
        RequestBatch<'a, Write<'io>>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtIoDeviceControl =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut DeviceControl<'data>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtIoFlush = for<'a> extern "C" fn(
    &'a Arc<DeviceObject>,
    &'a mut Flush,
) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtIoFlushDirty =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut FlushDirty,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtIoFlushOwner =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut FlushOwner,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;

pub type EvtFsOpen =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsOpen>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsClose =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsClose>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsRead =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsRead>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsWrite =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsWrite>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsFlush =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsFlush>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsSeek =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsSeek>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsCreate =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsCreate>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsRemoveDir =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsRemoveDir>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsDelete =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsDelete>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsRename =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsRename>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsReadDir =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsReadDir>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsGetInfo =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsGetInfo>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsSetLen =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsSetLen>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsAppend =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsAppend>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtFsZeroRange =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut Fs<'data, FsZeroRange>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;

pub type EvtPnpInitComplete =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut InitComplete,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpStartDevice =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut StartDevice,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpQueryDeviceRelations =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut QueryDeviceRelations,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpQueryId = for<'a> extern "C" fn(
    &'a Arc<DeviceObject>,
    &'a mut QueryId,
)
    -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpRegisterDmaBacking =
    for<'a, 'data> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut RegisterDmaBacking<'data>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpQueryResources =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut QueryResources,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpSurpriseRemoval =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut SurpriseRemoval,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpRemoveDevice =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut RemoveDevice,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
pub type EvtPnpStopDevice =
    for<'a> extern "C" fn(
        &'a Arc<DeviceObject>,
        &'a mut StopDevice,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;

pub type ClassEventCallback =
    extern "C" fn(node: Arc<DevNode>, event: DeviceEvent, listener_dev: &Arc<DeviceObject>);
pub type DpcFn = extern "C" fn(usize);

#[unsafe(export_name = "_fltused")]
static _FLTUSED: i32 = 0;

#[cfg(not(any(test, feature = "hosted-tests")))]
#[unsafe(no_mangle)]
pub extern "system" fn __CxxFrameHandler3(_: *mut u8, _: *mut u8, _: *mut u8, _: *mut u8) -> i32 {
    unimplemented!()
}
