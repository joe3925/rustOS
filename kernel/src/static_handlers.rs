#[cfg(feature = "kernel-bench")]
use crate::benchmarking::{
    bench_case_end, bench_case_fail, bench_case_start, bench_log_span_end,
    bench_measure_with_tolerance, bench_region_begin, bench_region_end, bench_span_begin,
    bench_submit_rip_sample, register_suite,
};
use crate::drivers::drive::vfs::VFS;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::drivers::pnp::device::DevNodeExt;
use crate::drivers::pnp::request::DpcFn;
use crate::drivers::pnp::tasks::{BlockingTaskOwner, CodeTask, DeviceTask};
use crate::error::error;
use crate::console::{CONSOLE, FIRMWARE_DISPLAY};
use crate::memory::section::{register_region, revoke_region};
use kernel_abi::{BOOT_SETUP, PixelFormat};
use kernel_types::protocol::display::{BOOT_DISPLAY, BootFramebufferInfo};
use user_types::device::display::{FORMAT_BGR, FORMAT_CUSTOM, FORMAT_RGB, FORMAT_U8, ImageDesc};
use crate::executable::program::PROGRAM_MANAGER;
use crate::file_system::file::{File, attach_system_volume};
use crate::idt::interrupt_impl::{bind_msi_interrupt, bind_wired_interrupt};
use crate::machine::machine_info;
use crate::memory::dma::{
    get_info, map_buffer, map_persistent_contiguous_backing, open_device_handle, set_dma_address_mask,
    query_device_state, register_pci_pdo, register_platform_pdo,
};
use crate::memory::heap::allocator::KernelAllocator;
use crate::memory::heap::heap::ALLOCATOR;
use crate::memory::paging::map::{
    unmap_kernel_range_keep_frames_unchecked, unmap_kernel_range_unchecked, virt_to_phys,
};
use crate::memory::paging::stack::StackSize;
use crate::memory::paging::{address_space, map, mmio};
use crate::platform::{
    ActivePlatform, CpuPlatform, InterruptPlatform, PciConfigPlatform, TimerPlatform,
    current_is_in_interrupt,
};
use crate::registry::reg::{
    create_key, delete_key, delete_value, get_value, list_keys, list_values, set_value,
};
use crate::scheduling::runtime::{KernelExecutorPlatform, yield_now};
use crate::scheduling::scheduler::{SCHEDULER, scheduler};
pub use crate::scheduling::scheduler::{kernel_timer_cancel, kernel_timer_poll};
use crate::scheduling::task::Task;
use crate::scheduling::tls::current_block_on_thread_state;
pub use crate::structs::io_request::message::{
    kernel_mq_closed, kernel_mq_open, kernel_mq_release, kernel_mq_send,
};
use crate::util::{TOTAL_TIME, boot_info};
use core::sync::atomic::{AtomicU64, Ordering};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::slice::from_raw_parts;
use core::str::from_utf8;
use core::time::Duration;
use kernel_executor::runtime::{
    block_on_waker, spawn, spawn_detached, submit_prepared_blocking, submit_prepared_blocking_many,
    task_cancellation_guard,
};
use kernel_sync::completion::TaskOutcome;
use kernel_types::ClassEventCallback;
use kernel_types::arch::{AddressSpaceRoot, PageFlags, PhysAddr, VirtAddr};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::benchmark::{
    BenchCoreId, BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSpanId,
    BenchSuiteDescriptor, BenchTag, BenchWindowConfig, BenchWindowHandle,
};
use kernel_types::device::{DevNode, DeviceInit, DeviceObject};
use kernel_types::device::{DriverObject, ProtocolDependency};
use kernel_types::dma::{
    DeviceMmuPlatformDeviceIdentity, DmaBufferView, DmaDeviceHandle, DmaDeviceState, DmaMapError,
    DmaMappedBuffer, DmaMappingStrategy, DmaPciDeviceIdentity, IoBufferBacking,
};
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::fdt::DeviceTree;
use kernel_types::fs::Path;
use user_types::fs::OpenFlagsMask;
use kernel_types::io::IoTarget;
use kernel_types::irq::{
    HardwareInterruptId, InterruptTrigger, IrqHandle, IrqHandlerDescriptor, MsiBindError, MsiBinding, MsiBindingRequest,
    PlatformCpuId,
};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use kernel_types::object_manager::OmError;
use kernel_types::pci::{PciConfigAddress, PciConfigWidth};
use kernel_types::pnp::DriverUnloadResult;
use kernel_types::pnp::{DeviceErrorHandling, DeviceErrorSource, RemovalCause, RemovalReport};
use kernel_types::pnp::{DeviceIds, DeviceRelationType};
use kernel_types::runtime::{BlockOnContext, PreparedBlocking, TaskCancellationGuard};
use kernel_types::status::{Data, PageMapError, TaskError};

#[unsafe(no_mangle)]
pub extern "C" fn create_kernel_task(entry: extern "C" fn(usize), ctx: usize, name: String) -> u64 {
    let task = Task::new_kernel_mode(entry, ctx, StackSize::Tiny, name, 0);
    scheduler().add_task(task)
}

pub unsafe extern "C" fn park_self_and_yield() {
    scheduler().park_current();
}
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn get_current_platform_cpu_id() -> usize {
    ActivePlatform::current_platform_cpu_id() as usize
}

#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn wake_task(id: u64) {
    if let Some(task) = scheduler().get_task_by_id(id) {
        scheduler().unpark(&task);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn kill_kernel_task_by_id(id: u64) -> Result<(), TaskError> {
    scheduler().delete_task(id)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_alloc(layout: Layout) -> *mut u8 {
    unsafe { GlobalAlloc::alloc(&ALLOCATOR, layout) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_free(ptr: *mut u8, layout: Layout) {
    unsafe {
        GlobalAlloc::dealloc(&ALLOCATOR, ptr, layout);
    };
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_interrupt_bind_wired(
    source: HardwareInterruptId,
    trigger: InterruptTrigger,
    handler: &IrqHandlerDescriptor,
    ctx: usize,
) -> IrqHandle {
    bind_wired_interrupt(source, trigger, handler, ctx)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_interrupt_bind_msi(
    request: &MsiBindingRequest,
    handler: &IrqHandlerDescriptor,
    ctx: usize,
) -> Result<MsiBinding, MsiBindError> {
    bind_msi_interrupt(request, handler, ctx)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_pci_read_config(address: PciConfigAddress, width: PciConfigWidth, out: &mut u32) -> bool {
    if address.offset % width as u16 != 0 { return false; }
    let value = match width {
        PciConfigWidth::Byte => ActivePlatform::read_pci_config_u8(address).map(u32::from),
        PciConfigWidth::Word => ActivePlatform::read_pci_config_u16(address).map(u32::from),
        PciConfigWidth::Dword => ActivePlatform::read_pci_config_u32(address),
    };
    let Some(value) = value else { return false; };
    *out = value;
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_pci_write_config(address: PciConfigAddress, width: PciConfigWidth, value: u32) -> bool {
    if address.offset % width as u16 != 0 { return false; }
    match width {
        PciConfigWidth::Byte => u8::try_from(value).is_ok_and(|v| ActivePlatform::write_pci_config_u8(address, v)),
        PciConfigWidth::Word => u16::try_from(value).is_ok_and(|v| ActivePlatform::write_pci_config_u16(address, v)),
        PciConfigWidth::Dword => ActivePlatform::write_pci_config_u32(address, value),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_base_page_size() -> u64 {
    get_info()
        .capabilities
        .base_page_size()
        .expect("expected a valid base page size")
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_register_pci_pdo(
    pdo: &Arc<DeviceObject>,
    identity: DmaPciDeviceIdentity,
) -> Result<(), DriverErrorKind> {
    register_pci_pdo(pdo, identity)
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_register_platform_pdo(
    pdo: &Arc<DeviceObject>,
    identity: DeviceMmuPlatformDeviceIdentity,
) -> Result<(), DriverErrorKind> {
    register_platform_pdo(pdo, identity)
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_open_device_handle(
    device: &Arc<DeviceObject>,
) -> Result<DmaDeviceHandle, DriverErrorKind> {
    open_device_handle(device)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_set_address_mask(
    device: &Arc<DeviceObject>,
    mask: u64,
) -> Result<(), DriverErrorKind> {
    set_dma_address_mask(device, mask)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_query_device_state(
    device: &Arc<DeviceObject>,
) -> Option<DmaDeviceState> {
    query_device_state(device)
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_map_buffer<'regions>(
    device: &Arc<DeviceObject>,
    buffer: &DmaBufferView<'regions>,
    strategy: DmaMappingStrategy,
) -> Result<DmaMappedBuffer, DmaMapError> {
    map_buffer(device, buffer, strategy, false)
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_dma_map_persistent_contiguous_backing(
    device: &Arc<DeviceObject>,
    backing: &IoBufferBacking<'_>,
) -> Result<(), DmaMapError> {
    map_persistent_contiguous_backing(device, backing)
}
#[unsafe(no_mangle)]
pub extern "C" fn kernel_platform_cpu_ids() -> Vec<PlatformCpuId> {
    ActivePlatform::platform_cpu_ids()
}
#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::forbidden)]
pub extern "C" fn print(str: &str) {
    crate::console::write_output(str.as_bytes(), crate::console::OutputKind::Console);
}

#[unsafe(no_mangle)]
pub extern "C" fn wait_duration(time: Duration) {
    ActivePlatform::wait_duration(time);
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn kernel_cycle_counter_frequency_hz() -> u64 {
    ActivePlatform::cycle_counter_frequency_hz()
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn kernel_monotonic_ns() -> u64 {
    static LATEST: AtomicU64 = AtomicU64::new(0);
    let now = TOTAL_TIME.get().map_or(0, |clock| clock.elapsed_nanos()).min(i64::MAX as u64);
    LATEST.fetch_max(now, Ordering::Relaxed).max(now)
}
#[unsafe(no_mangle)]
pub extern "C" fn file_open(
    path: &Path,
    flags: OpenFlagsMask,
) -> AbiFuture<'static, Result<kernel_types::fs::File, KernelError>> {
    let path = path.clone();

    async move {
        let file = File::open(&path, flags).await?;
        let inner =
            core::ptr::NonNull::from(alloc::boxed::Box::leak(alloc::boxed::Box::new(file))).cast();
        Ok(unsafe { kernel_types::fs::File::from_raw(inner, drop_exported_file) })
    }
    .into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn fs_list_dir(path: &Path) -> AbiFuture<'static, Result<Vec<String>, KernelError>> {
    let path = path.clone();

    async move { File::list_dir(&path).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn fs_remove_dir(path: &Path) -> AbiFuture<'static, Result<(), KernelError>> {
    let path = path.clone();

    async move { File::remove_dir(&path).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn fs_make_dir(path: &Path) -> AbiFuture<'static, Result<(), KernelError>> {
    let path = path.clone();

    async move { File::make_dir(&path).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_get_value(key_path: &str, name: &str) -> Option<Data> {
    get_value(key_path, name)
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_set_value(
    key_path: &str,
    name: &str,
    data: Data,
) -> AbiFuture<'static, Result<(), KernelError>> {
    let key_path = key_path.to_string();
    let name = name.to_string();

    async move { set_value(key_path.as_str(), name.as_str(), data).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_create_key(path: &str) -> AbiFuture<'static, Result<(), KernelError>> {
    let path = path.to_string();

    async move { create_key(path).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_delete_key(path: &str) -> AbiFuture<'static, Result<bool, KernelError>> {
    let path = path.to_string();

    async move { delete_key(path.as_str()).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_delete_value(
    key_path: &str,
    name: &str,
) -> AbiFuture<'static, Result<bool, KernelError>> {
    let key_path = key_path.to_string();
    let name = name.to_string();

    async move { delete_value(key_path.as_str(), name.as_str()).await }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_list_keys(base_path: &str) -> Result<Vec<String>, KernelError> {
    list_keys(base_path)
}

#[unsafe(no_mangle)]
pub extern "C" fn reg_list_values(base_path: &str) -> Result<Vec<String>, KernelError> {
    list_values(base_path)
}

pub extern "C" fn get_current_task_id() -> Option<u64> {
    if !ActivePlatform::interrupts_enabled() || current_is_in_interrupt() {
        return None;
    }
    Some(SCHEDULER.get()?.get_local_current_task()?.task_id())
}

pub extern "C" fn get_device_tree() -> Result<Option<&'static DeviceTree>, DriverErrorKind> {
    machine_info().firmware().device_tree().map_err(|_| DriverErrorKind::InvalidParameter)
}

pub extern "C" fn pnp_raise_device_error(
    device: &Arc<DeviceObject>,
    error: KernelError,
    source: DeviceErrorSource,
    handling: DeviceErrorHandling,
) -> Result<u64, DriverErrorKind> {
    PNP_MANAGER.submit_device_error(device, error, source, handling)
}

pub extern "C" fn pnp_restart_devices(
    instance_paths: Vec<String>,
) -> AbiFuture<'static, Result<(), KernelError>> {
    async move { PNP_MANAGER.restart_devices(instance_paths).await }.into_abi()
}

pub extern "C" fn pnp_request_driver_unload(
    name: String,
) -> AbiFuture<'static, Result<DriverUnloadResult, KernelError>> {
    PNP_MANAGER.request_driver_unload(name)
}

pub extern "C" fn pnp_report_disconnection(
    enumerator: &Arc<DeviceObject>,
    node: &Arc<DevNode>,
) -> AbiFuture<'static, Result<Arc<RemovalReport>, KernelError>> {
    if !node.enumerator.get().and_then(|weak| weak.upgrade())
        .is_some_and(|owner| Arc::ptr_eq(&owner, enumerator))
    {
        return async { Err(error(DriverErrorKind::InvalidParameter)) }.into_abi();
    }
    PNP_MANAGER.request_removal(node, Some(RemovalCause::Disconnected))
}

pub extern "C" fn pnp_request_removal(
    node: &Arc<DevNode>,
) -> AbiFuture<'static, Result<Arc<RemovalReport>, KernelError>> {
    PNP_MANAGER.request_removal(node, None)
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_bind_dependency(
    consumer: &Arc<DeviceObject>,
    provider: &Arc<DeviceObject>,
) -> Result<Option<Arc<ProtocolDependency>>, DriverErrorKind> {
    PNP_MANAGER.bind_dependency(consumer, provider)
}

pub extern "C" fn pnp_bind_and_start(
    dn: &Arc<DevNode>,
) -> AbiFuture<'static, Result<(), KernelError>> {
    let dn = dn.clone();

    async move { PNP_MANAGER.bind_and_start(&dn).await }.into_abi()
}

pub extern "C" fn pnp_get_device_target(instance_path: &str) -> Option<IoTarget> {
    PNP_MANAGER.get_device_target(instance_path)
}

pub extern "C" fn pnp_set_preferred_function_driver(
    instance_path: &str,
    driver_name: &str,
) -> AbiFuture<'static, Result<(), KernelError>> {
    let instance_path = instance_path.to_string();
    let driver_name = driver_name.to_string();
    async move {
        PNP_MANAGER
            .set_preferred_function_driver(&instance_path, &driver_name)
            .await
    }
    .into_abi()
}

pub extern "C" fn pnp_queue_dpc(func: DpcFn, arg: usize) {
    PNP_MANAGER.queue_dpc(func, arg)
}

pub extern "C" fn get_boot_framebuffer() -> Option<BootFramebufferInfo> {
    let mut boot = FIRMWARE_DISPLAY.lock();
    if boot.retired {
        return None;
    }
    if boot.info.is_some() {
        return boot.info;
    }
    let console = CONSOLE.lock();
    let screen = &console.as_ref()?.screen;
    let base = screen.physical;
    let size = screen.total_size as u64;
    let pitch = screen.stride.checked_mul(screen.bytes_per_pixel)?;
    let image = ImageDesc {
        width: screen.width.try_into().ok()?,
        height: screen.height.try_into().ok()?,
        pitch: pitch.try_into().ok()?,
        bytes_per_pixel: screen.bytes_per_pixel.try_into().ok()?,
        size,
        modifier: 0, offset: 0, color_space: 0,
        format: match screen.pixel_format {
            PixelFormat::Rgb => FORMAT_RGB,
            PixelFormat::Bgr => FORMAT_BGR,
            PixelFormat::U8 => FORMAT_U8,
            PixelFormat::Unknown {
                red_position,
                green_position,
                blue_position,
            } => {
                FORMAT_CUSTOM | (red_position as u32) << 16 | (green_position as u32) << 8 | blue_position as u32
            }
        },
    };
    boot.info = Some(BootFramebufferInfo { physical: base, image, cache: screen.cache? });
    boot.info
}

pub extern "C" fn release_boot_framebuffer() -> Option<u64> {
    let mut boot = FIRMWARE_DISPLAY.lock();
    if boot.retired {
        return None;
    }
    if boot.region.is_none() {
        let info = boot.info?;
        let id = register_region(info.physical, info.image.size, info.cache);
        let mut console = CONSOLE.lock();
        if let Some(screen) = console.take() {
            screen.screen.buffer_start.fill(0);
        }
        boot.region = id;
    }
    boot.region
}

pub extern "C" fn withdraw_boot_framebuffer() {
    if let Some(id) = FIRMWARE_DISPLAY.lock().region.take() {
        revoke_region(id);
    }
}

pub extern "C" fn register_boot_display_adapter(node: &Arc<DevNode>) {
    let mut boot = FIRMWARE_DISPLAY.lock();
    boot.adapters
        .retain(|weak| weak.strong_count() != 0 && weak.as_ptr() != Arc::as_ptr(node));
    if !boot.retired {
        boot.adapters.push(Arc::downgrade(node));
    }
}

pub extern "C" fn prepare_boot_framebuffer(
    node: &Arc<DevNode>,
) -> AbiFuture<'static, Result<bool, KernelError>> {
    let node = node.clone();
    async move {
        {
            let mut boot = FIRMWARE_DISPLAY.lock();
            boot.adapters.retain(|weak| weak.strong_count() != 0);
            if boot.retired || boot.info.is_none() {
                return Ok(false);
            }
            if boot.adapters.len() != 1 {
                return Err(error(DriverErrorKind::DeviceNotReady));
            }
            if boot.adapters[0].as_ptr() != Arc::as_ptr(&node) {
                return Ok(false);
            }
            boot.retired = true;
            CONSOLE.lock().take();
            if let Some(id) = boot.region.take() {
                revoke_region(id);
            }
        }
        if let Some(display) = PNP_MANAGER.root().find_child_by_path(BOOT_DISPLAY) {
            let report = PNP_MANAGER
                .request_removal(&display, Some(RemovalCause::Disconnected))
                .await?;
            if report.refused.is_some() || !report.incomplete.is_empty() || !report.retained.is_empty() {
                return Err(error(DriverErrorKind::DeviceNotReady));
            }
        }
        FIRMWARE_DISPLAY.lock().prepared = Some(Arc::downgrade(&node));
        Ok(true)
    }
    .into_abi()
}

pub extern "C" fn retire_boot_framebuffer(
    node: &Arc<DevNode>,
    restore_firmware: bool,
) -> AbiFuture<'static, Result<(), KernelError>> {
    let node = node.clone();
    async move {
        {
            let mut boot = FIRMWARE_DISPLAY.lock();
            if boot.prepared.as_ref().is_none_or(|owner| owner.as_ptr() != Arc::as_ptr(&node)) {
                return Err(error(DriverErrorKind::InvalidParameter));
            }
            boot.prepared = None;
            if !restore_firmware {
                boot.info = None;
                boot.adapters.clear();
                return Ok(());
            }
            boot.retired = false;
        }
        PNP_MANAGER
            .invalidate_device_relations_for_node(&PNP_MANAGER.root(), DeviceRelationType::BusRelations)
            .await
    }
    .into_abi()
}

pub extern "C" fn register_device_memory(base: u64, length: u64, cache: PhysicalMappingCache) -> Option<u64> {
    register_region(base, length, cache)
}

pub extern "C" fn revoke_device_memory(id: u64) {
    revoke_region(id);
}

pub extern "C" fn get_system_partition() -> &'static [u8; 16] {
    &boot_info().system_partition
}

pub extern "C" fn system_volume_read_only() -> bool {
    boot_info().read_only
}

pub extern "C" fn is_setup_boot() -> bool {
    boot_info().flags & BOOT_SETUP != 0
}

pub extern "C" fn get_rsdp() -> u64 {
    boot_info().rsdp_addr.into_option().unwrap_or(0)
}

pub extern "C" fn pnp_create_child_devnode_and_pdo_with_init<'init>(
    parent: &'init Arc<DeviceObject>,
    name: String,
    instance_path: String,
    ids: DeviceIds,
    class: Option<String>,
    init: AbiFuture<'init, Result<DeviceInit, KernelError>>,
) -> AbiFuture<'init, Result<(Arc<DevNode>, Arc<DeviceObject>), KernelError>> {
    PNP_MANAGER.create_child_devnode_and_pdo(parent, name, instance_path, ids, class, init).into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_invalidate_device_relations(
    device: &Arc<DeviceObject>,
    relation: DeviceRelationType,
) -> AbiFuture<'static, Result<(), KernelError>> {
    let device = device.clone();
    async move {
        let Some(up) = device.devnode() else {
            return Err(error(DriverErrorKind::NoSuchDevice));
        };
        PNP_MANAGER
            .invalidate_device_relations_for_node(&up, relation)
            .await
    }
    .into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_create_symlink(
    link_path: String,
    target_path: String,
) -> Result<(), OmError> {
    PNP_MANAGER.create_symlink(link_path, target_path)
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_replace_symlink(
    link_path: String,
    target_path: String,
) -> Result<(), OmError> {
    PNP_MANAGER.replace_symlink(link_path, target_path)
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_create_device_symlink_top(
    instance_path: String,
    link_path: String,
) -> Result<(), OmError> {
    PNP_MANAGER.create_device_symlink_top(instance_path, link_path)
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_remove_symlink(link_path: String) -> Result<(), DriverErrorKind> {
    match PNP_MANAGER.remove_symlink(link_path) {
        Ok(()) => Ok(()),
        Err(_) => Err(DriverErrorKind::NoSuchDevice),
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn pnp_create_control_device_with_init(
    driver: &Arc<DriverObject>,
    name: String,
    init: DeviceInit,
) -> Result<Arc<DeviceObject>, KernelError> {
    PNP_MANAGER.create_control_device(driver, name, init, None)
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_create_control_device_and_link(
    driver: &Arc<DriverObject>,
    name: String,
    init: DeviceInit,
    link_path: String,
) -> Result<Arc<DeviceObject>, KernelError> {
    PNP_MANAGER.create_control_device(driver, name, init, Some(link_path))
}

#[unsafe(no_mangle)]
pub extern "C" fn pnp_add_class_listener(
    class: String,
    callback: ClassEventCallback,
    dev_obj: &Arc<DeviceObject>,
) {
    PNP_MANAGER.add_class_listener(class, dev_obj.clone(), callback);
}

pub unsafe extern "C" fn attach_system_volume_async(read_only: bool) -> AbiFuture<'static, Result<(), KernelError>> {
    attach_system_volume(read_only).into_abi()
}

/// Notify VFS that a drive label has been published.
/// Called by mount manager when a new label symlink is created.
#[unsafe(no_mangle)]
pub extern "C" fn vfs_notify_label_published(
    label_ptr: *const u8,
    label_len: usize,
    symlink_ptr: *const u8,
    symlink_len: usize,
) {
    if label_ptr.is_null() || symlink_ptr.is_null() {
        return;
    }
    let label = unsafe { from_raw_parts(label_ptr, label_len) };
    let symlink = unsafe { from_raw_parts(symlink_ptr, symlink_len) };

    let Ok(label_str) = from_utf8(label) else {
        return;
    };
    let Ok(symlink_str) = from_utf8(symlink) else {
        return;
    };

    VFS.set_label(label_str.to_string(), symlink_str.to_string());
}

/// Notify VFS that a drive label has been unpublished.
/// Called by mount manager when a label symlink is removed.
#[unsafe(no_mangle)]
pub extern "C" fn vfs_notify_label_unpublished(label_ptr: *const u8, label_len: usize) {
    if label_ptr.is_null() {
        return;
    }
    let label = unsafe { from_raw_parts(label_ptr, label_len) };

    let Ok(label_str) = from_utf8(label) else {
        return;
    };

    VFS.remove_label(label_str);
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_spawn_device_task(
    context: &Arc<DeviceObject>,
    future: AbiFuture<'static, ()>,
) -> Result<(), DriverErrorKind> {
    let modules = PROGRAM_MANAGER
        .get(0)
        .ok_or(DriverErrorKind::DeviceNotReady)?
        .read()
        .retain_code(&future.code_addresses())
        .map_err(|_| DriverErrorKind::DeviceRemoving)?;
    let state = unsafe { context.register_task() }?;
    spawn_detached::<KernelExecutorPlatform, _>(DeviceTask {
        future: Some(future),
        state,
        device: Some(Arc::clone(context)),
        modules,
    });
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_spawn_joinable_abi(
    fut: AbiFuture<'static, ()>,
) -> AbiFuture<'static, bool> {
    let Ok(modules) = PROGRAM_MANAGER
        .get(0)
        .expect("kernel program missing")
        .read()
        .retain_code(&fut.code_addresses())
    else {
        return async { false }.into_abi();
    };
    let handle = spawn::<KernelExecutorPlatform, _, _>(CodeTask {
        future: fut,
        modules,
    });
    async move { matches!(handle.await, TaskOutcome::Completed(())) }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_spawn_detached_abi(fut: AbiFuture<'static, ()>) {
    let Ok(modules) = PROGRAM_MANAGER
        .get(0)
        .expect("kernel program missing")
        .read()
        .retain_code(&fut.code_addresses())
    else {
        return;
    };
    spawn_detached::<KernelExecutorPlatform, _>(CodeTask {
        future: fut,
        modules,
    });
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::forbidden)]
pub extern "C" fn kernel_block_on_context() -> BlockOnContext {
    let state = current_block_on_thread_state();
    let waker = block_on_waker::<KernelExecutorPlatform>(Some(state.clone()));
    BlockOnContext { state, waker }
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_task_cancellation_guard() -> TaskCancellationGuard {
    task_cancellation_guard::<KernelExecutorPlatform>()
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_spawn_device_blocking_raw(
    device: &Arc<DeviceObject>,
    job: PreparedBlocking,
) -> Result<(), DriverErrorKind> {
    let modules = PROGRAM_MANAGER
        .get(0)
        .ok_or(DriverErrorKind::DeviceNotReady)?
        .read()
        .retain_code(&job.code_addresses())
        .map_err(|_| DriverErrorKind::DeviceRemoving)?;
    let state = unsafe { device.register_task() }?;
    job.retain_code(Arc::new(BlockingTaskOwner {
        device: Some(device.clone()),
        state,
        modules,
    }));
    submit_prepared_blocking::<KernelExecutorPlatform>(job);
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_spawn_blocking_raw(job: PreparedBlocking) {
    let Ok(modules) = PROGRAM_MANAGER
        .get(0)
        .expect("kernel program missing")
        .read()
        .retain_code(&job.code_addresses())
    else {
        return;
    };
    job.retain_code(Arc::new(modules));
    submit_prepared_blocking::<KernelExecutorPlatform>(job);
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_spawn_blocking_many_raw(jobs: Vec<PreparedBlocking>) {
    for job in &jobs {
        let Ok(modules) = PROGRAM_MANAGER
            .get(0)
            .expect("kernel program missing")
            .read()
            .retain_code(&job.code_addresses())
        else {
            return;
        };
        job.retain_code(Arc::new(modules));
    }
    submit_prepared_blocking_many::<KernelExecutorPlatform>(jobs);
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_window_create(_: BenchWindowConfig) -> BenchWindowHandle {
    BenchWindowHandle(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_window_destroy(_: BenchWindowHandle) -> bool {
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_window_start(_: BenchWindowHandle) -> bool {
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_window_stop(_: BenchWindowHandle) -> bool {
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_window_persist(
    _: BenchWindowHandle,
) -> AbiFuture<'static, bool> {
    async { false }.into_abi()
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_suite_register(descriptor: BenchSuiteDescriptor) -> bool {
    #[cfg(feature = "kernel-bench")]
    {
        register_suite(descriptor)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = descriptor;
        false
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_region_begin(handle: BenchRunHandle, label: BenchTag, trial: usize) -> u64 {
    #[cfg(feature = "kernel-bench")]
    {
        bench_region_begin(handle, label, trial)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = (handle, label, trial);
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_region_end(handle: BenchRunHandle, token: u64) -> bool {
    #[cfg(feature = "kernel-bench")]
    {
        bench_region_end(handle, token)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = (handle, token);
        false
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_case_start(handle: BenchRunHandle, case: String) -> bool {
    #[cfg(feature = "kernel-bench")]
    {
        bench_case_start(handle, case)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = (handle, case);
        false
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_case_end(handle: BenchRunHandle) -> bool {
    #[cfg(feature = "kernel-bench")]
    {
        bench_case_end(handle)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = handle;
        false
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_case_fail(handle: BenchRunHandle, reason: String) -> bool {
    #[cfg(feature = "kernel-bench")]
    {
        bench_case_fail(handle, reason)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = (handle, reason);
        false
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_measure(
    handle: BenchRunHandle,
    metric: String,
    value: f64,
    unit: BenchMetricUnit,
    direction: BenchMetricDirection,
    tolerance_percent: f64,
) -> bool {
    let tolerance = tolerance_percent.is_finite().then_some(tolerance_percent);
    #[cfg(feature = "kernel-bench")]
    {
        bench_measure_with_tolerance(handle, metric, value, unit, direction, tolerance)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = (handle, metric, value, unit, direction, tolerance);
        false
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_submit_rip_sample(
    core: BenchCoreId,
    rip: u64,
    stack_ptr: *const u64,
    stack_len: usize,
) {
    #[cfg(feature = "kernel-bench")]
    {
        let stack = if stack_ptr.is_null() || stack_len == 0 {
            &[]
        } else {
            unsafe { from_raw_parts(stack_ptr, stack_len) }
        };
        bench_submit_rip_sample(core.0 as usize, rip, stack);
    }
    #[cfg(not(feature = "kernel-bench"))]
    let _ = (core, rip, stack_ptr, stack_len);
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_span_begin(tag: BenchTag) -> Option<BenchSpanId> {
    #[cfg(feature = "kernel-bench")]
    {
        bench_span_begin(tag).map(BenchSpanId)
    }
    #[cfg(not(feature = "kernel-bench"))]
    {
        let _ = tag;
        None
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_span_end(span_id: BenchSpanId, tag: BenchTag) {
    #[cfg(feature = "kernel-bench")]
    bench_log_span_end(span_id.0, tag);
    #[cfg(not(feature = "kernel-bench"))]
    let _ = (span_id, tag);
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn get_current_cpu_id() -> usize {
    ActivePlatform::current_cpu_id()
}
#[unsafe(no_mangle)]
pub extern "C" fn allocate_auto_kernel_mapping(
    size: u64,
    flags: PageFlags,
) -> Result<KernelMapping, PageMapError> {
    map::allocate_auto_kernel_mapping(size, flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn allocate_auto_contiguous_kernel_mapping(
    size: u64,
    flags: PageFlags,
) -> Result<KernelMapping, PageMapError> {
    map::allocate_auto_contiguous_kernel_mapping(size, flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_base_page_size() -> u64 {
    crate::memory::paging::layout::base_page_size()
}

#[unsafe(no_mangle)]
pub extern "C" fn map_physical_pages(
    phys: PhysAddr,
    size: u64,
    cache: PhysicalMappingCache,
) -> Result<KernelMapping, PageMapError> {
    mmio::map_physical_pages(phys, size, cache)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_mapping_drop(base: VirtAddr, size: u64, owns_frames: bool) {
    if owns_frames {
        unsafe {
            unmap_kernel_range_unchecked(base, size);
        }
    } else {
        unsafe {
            unmap_kernel_range_keep_frames_unchecked(base, size);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn resolve_virtual_range_frame(
    root: AddressSpaceRoot,
    addr: VirtAddr,
) -> Option<(u64, PhysAddr)> {
    virt_to_phys(root, addr)
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_address_space_root() -> AddressSpaceRoot {
    address_space::kernel_address_space_root()
}

#[unsafe(no_mangle)]
pub extern "C" fn routing_resolve_path_to_device(path: &str) -> Option<IoTarget> {
    PNP_MANAGER.resolve_targetio_from_symlink(path.to_string())
}

unsafe extern "C" fn drop_exported_file(inner: core::ptr::NonNull<()>) {
    drop(unsafe { alloc::boxed::Box::from_raw(inner.cast::<File>().as_ptr()) });
}

pub extern "C" fn kernel_yield_now() {
    yield_now();
}
