#[macro_export]
macro_rules! kernel_exports {
    ($consumer:ident) => {
        $consumer! {


    fn kernel_alloc(layout: ::core::alloc::Layout) -> *mut u8;
    fn kernel_free(ptr: *mut u8, layout: ::core::alloc::Layout) -> ();
    #[cfg_attr(irq_check, irq::forbidden)]
    fn print(s: &str) -> ();
    fn panic_common(mod_name: &'static str, info: &::core::panic::PanicInfo) -> !;
    fn random_number() -> u64;
    fn wait_duration(time: ::core::time::Duration) -> ();
    fn get_system_partition() -> &'static [u8; 16];
    fn system_volume_read_only() -> bool;
    fn is_setup_boot() -> bool;
    fn get_rsdp() -> u64;
    fn get_boot_framebuffer() -> Option<::kernel_types::protocol::display::BootFramebufferInfo>;
    fn release_boot_framebuffer() -> Option<u64>;
    fn withdraw_boot_framebuffer() -> ();
    fn register_boot_display_adapter(node: &::alloc::sync::Arc<::kernel_types::device::DevNode>) -> ();
    fn retire_boot_framebuffer(node: &::alloc::sync::Arc<::kernel_types::device::DevNode>, restore_firmware: bool) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn prepare_boot_framebuffer(node: &::alloc::sync::Arc<::kernel_types::device::DevNode>) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<bool, ::kernel_types::error::KernelError>>;
    fn register_device_memory(base: u64, length: u64, cache: ::kernel_types::memory::PhysicalMappingCache) -> Option<u64>;
    fn revoke_device_memory(id: u64) -> ();
    fn allocate_shared_memory(bytes: usize, writable_prefix: usize) -> Result<(u64, u64), ::kernel_types::status::PageMapError>;
    fn kernel_mq_open(handle: u64, requestor_pid: u64) -> Result<*const (), ::kernel_types::error::DriverErrorKind>;
    fn kernel_mq_closed(target: *const ()) -> bool;
    fn kernel_mq_send(target: *const (), kind: u32, data: &[u8]) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn kernel_mq_release(target: *const ()) -> ();
    fn get_device_tree() -> Result<Option<&'static ::kernel_types::fdt::DeviceTree>, ::kernel_types::error::DriverErrorKind>;
    fn get_current_task_id() -> Option<u64>;
    fn get_current_cpu_id() -> usize;
    fn get_current_platform_cpu_id() -> usize;
    fn kernel_timer_poll(deadline: u64, id: u64, waker: &::core::task::Waker) -> u64;
    fn kernel_timer_cancel(deadline: u64, id: u64) -> ();
    fn kernel_cycle_counter_frequency_hz() -> u64;
    fn kernel_monotonic_ns() -> u64;
    fn kernel_capture_error_backtrace(output: &mut ::kernel_types::error::ErrorBacktrace) -> ();
    fn kernel_resolve_error_context_module(instruction_pointer: usize) -> Option<::alloc::string::String>;

    fn create_kernel_task(entry: extern "C" fn(usize), ctx: usize, name: ::alloc::string::String) -> u64;
    fn kill_kernel_task_by_id(id: u64) -> Result<(), ::kernel_types::status::TaskError>;
    fn pnp_queue_dpc(func: ::kernel_types::DpcFn, arg: usize) -> ();
    fn try_steal_blocking_one() -> bool;
    fn park_self_and_yield() -> ();
    fn wake_task(id: u64) -> ();

    fn kernel_interrupt_bind_wired(
        source: ::kernel_types::irq::HardwareInterruptId,
        trigger: ::kernel_types::irq::InterruptTrigger,
        handler: &::kernel_types::irq::IrqHandlerDescriptor,
        ctx: usize,
    ) -> ::kernel_types::irq::IrqHandle;
    fn kernel_interrupt_bind_msi(
        request: &::kernel_types::irq::MsiBindingRequest,
        handler: &::kernel_types::irq::IrqHandlerDescriptor,
        ctx: usize,
    ) -> Result<::kernel_types::irq::MsiBinding, ::kernel_types::irq::MsiBindError>;
    fn irq_handle_create(drop_hook: ::kernel_types::irq::DropHook) -> ::kernel_types::irq::IrqHandle;

    fn irq_handle_set_device(h: &::kernel_types::irq::IrqHandle, device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn irq_handle_unregister(h: &::kernel_types::irq::IrqHandle) -> ();
    fn irq_handle_is_closed(h: &::kernel_types::irq::IrqHandle) -> bool;

    fn irq_handle_set_user_ctx(h: &::kernel_types::irq::IrqHandle, v: usize) -> ();
    fn irq_handle_get_user_ctx(h: &::kernel_types::irq::IrqHandle) -> usize;

    fn irq_handle_wait_abi(h: &::kernel_types::irq::IrqHandle, meta: ::kernel_types::irq::IrqMeta) -> ::kernel_types::async_ffi::AbiFuture<'static, ::kernel_types::irq::IrqWaitResult>;

    fn kernel_pci_read_config(address: ::kernel_types::pci::PciConfigAddress, width: ::kernel_types::pci::PciConfigWidth, out: &mut u32) -> bool;
    fn kernel_pci_write_config(address: ::kernel_types::pci::PciConfigAddress, width: ::kernel_types::pci::PciConfigWidth, value: u32) -> bool;

    fn kernel_dma_base_page_size() -> u64;
    fn kernel_dma_register_pci_pdo(
        pdo: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        identity: ::kernel_types::dma::DmaPciDeviceIdentity,
    ) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn kernel_dma_register_platform_pdo(
        pdo: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        identity: ::kernel_types::dma::DeviceMmuPlatformDeviceIdentity,
    ) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn kernel_dma_set_address_mask(
        device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        mask: u64,
    ) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn kernel_dma_open_device_handle(
        device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
    ) -> Result<::kernel_types::dma::DmaDeviceHandle, ::kernel_types::error::DriverErrorKind>;
    fn kernel_dma_query_device_state(device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>) -> Option<::kernel_types::dma::DmaDeviceState>;
    fn kernel_dma_map_buffer<'regions>(
        device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        buffer: &::kernel_types::dma::DmaBufferView<'regions>,
        strategy: ::kernel_types::dma::DmaMappingStrategy,
    ) -> Result<::kernel_types::dma::DmaMappedBuffer, ::kernel_types::dma::DmaMapError>;
    fn kernel_dma_map_persistent_contiguous_backing(
        device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        backing: &::kernel_types::dma::IoBufferBacking<'_>,
    ) -> Result<(), ::kernel_types::dma::DmaMapError>;

    fn allocate_auto_kernel_mapping(
        size: u64,
        flags: ::kernel_types::arch::PageFlags,
    ) -> Result<::kernel_types::memory::KernelMapping, ::kernel_types::status::PageMapError>;
    fn allocate_auto_contiguous_kernel_mapping(
        size: u64,
        flags: ::kernel_types::arch::PageFlags,
    ) -> Result<::kernel_types::memory::KernelMapping, ::kernel_types::status::PageMapError>;
    fn kernel_base_page_size() -> u64;
    fn map_physical_pages(
        phys: ::kernel_types::arch::PhysAddr,
        size: u64,
        cache: ::kernel_types::memory::PhysicalMappingCache,
    ) -> Result<::kernel_types::memory::KernelMapping, ::kernel_types::status::PageMapError>;
    fn resolve_virtual_range_frame(
        root: ::kernel_types::arch::AddressSpaceRoot,
        addr: ::kernel_types::arch::VirtAddr,
    ) -> Option<(u64, ::kernel_types::arch::PhysAddr)>;
    fn kernel_address_space_root() -> ::kernel_types::arch::AddressSpaceRoot;

    fn reg_get_value(key_path: &str, name: &str) -> Option<::kernel_types::status::Data>;
    fn reg_set_value(
        key_path: &str,
        name: &str,
        data: ::kernel_types::status::Data,
    ) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn reg_create_key(path: &str) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn reg_delete_key(path: &str) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<bool, ::kernel_types::error::KernelError>>;
    fn reg_delete_value(key_path: &str, name: &str) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<bool, ::kernel_types::error::KernelError>>;
    fn reg_list_keys(base_path: &str) -> Result<::alloc::vec::Vec<::alloc::string::String>, ::kernel_types::error::KernelError>;
    fn reg_list_values(base_path: &str) -> Result<::alloc::vec::Vec<::alloc::string::String>, ::kernel_types::error::KernelError>;
    fn attach_system_volume_async(read_only: bool) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;

    fn file_open(path: &::kernel_types::fs::Path, flags: ::user_types::fs::OpenFlagsMask) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<::kernel_types::fs::File, ::kernel_types::error::KernelError>>;
    fn fs_list_dir(path: &::kernel_types::fs::Path) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<::alloc::vec::Vec<::alloc::string::String>, ::kernel_types::error::KernelError>>;
    fn fs_remove_dir(path: &::kernel_types::fs::Path) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn fs_make_dir(path: &::kernel_types::fs::Path) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn vfs_notify_label_published(
        label_ptr: *const u8,
        label_len: usize,
        symlink_ptr: *const u8,
        symlink_len: usize,
    ) -> ();
    fn vfs_notify_label_unpublished(label_ptr: *const u8, label_len: usize) -> ();


    fn pnp_raise_device_error(device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>, error: ::kernel_types::error::KernelError, source: ::kernel_types::pnp::DeviceErrorSource, handling: ::kernel_types::pnp::DeviceErrorHandling) -> Result<u64, ::kernel_types::error::DriverErrorKind>;
    fn pnp_restart_devices(instance_paths: ::alloc::vec::Vec<::alloc::string::String>) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn pnp_request_driver_unload(name: ::alloc::string::String) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<::kernel_types::pnp::DriverUnloadResult, ::kernel_types::error::KernelError>>;
    fn pnp_request_removal(node: &::alloc::sync::Arc<::kernel_types::device::DevNode>) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<::alloc::sync::Arc<::kernel_types::pnp::RemovalReport>, ::kernel_types::error::KernelError>>;
    fn pnp_report_disconnection(enumerator: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>, node: &::alloc::sync::Arc<::kernel_types::device::DevNode>) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<::alloc::sync::Arc<::kernel_types::pnp::RemovalReport>, ::kernel_types::error::KernelError>>;

    fn pnp_bind_dependency(
        consumer: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        provider: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
    ) -> Result<Option<::alloc::sync::Arc<::kernel_types::device::ProtocolDependency>>, ::kernel_types::error::DriverErrorKind>;

    fn pnp_create_child_devnode_and_pdo_with_init<'init>(
        parent: &'init ::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        name: ::alloc::string::String,
        instance_path: ::alloc::string::String,
        ids: ::kernel_types::pnp::DeviceIds,
        class: Option<::alloc::string::String>,
        init: ::kernel_types::async_ffi::AbiFuture<'init, Result<::kernel_types::device::DeviceInit, ::kernel_types::error::KernelError>>,
    ) -> ::kernel_types::async_ffi::AbiFuture<'init, Result<(::alloc::sync::Arc<::kernel_types::device::DevNode>, ::alloc::sync::Arc<::kernel_types::device::DeviceObject>), ::kernel_types::error::KernelError>>;

    fn pnp_bind_and_start(dn: &::alloc::sync::Arc<::kernel_types::device::DevNode>) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;
    fn pnp_get_device_target(instance_path: &str) -> Option<::kernel_types::io::IoTarget>;
    fn pnp_set_preferred_function_driver(
        instance_path: &str,
        driver_name: &str,
    ) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;

    fn pnp_create_symlink(link_path: ::alloc::string::String, target_path: ::alloc::string::String) -> Result<(), ::kernel_types::object_manager::OmError>;
    fn pnp_replace_symlink(link_path: ::alloc::string::String, target_path: ::alloc::string::String) -> Result<(), ::kernel_types::object_manager::OmError>;
    fn pnp_create_device_symlink_top(
        instance_path: ::alloc::string::String,
        link_path: ::alloc::string::String,
    ) -> Result<(), ::kernel_types::object_manager::OmError>;
    fn pnp_remove_symlink(link_path: ::alloc::string::String) -> Result<(), ::kernel_types::error::DriverErrorKind>;

    fn pnp_create_control_device_with_init(driver: &::alloc::sync::Arc<::kernel_types::device::DriverObject>, name: ::alloc::string::String, init: ::kernel_types::device::DeviceInit)
    -> Result<::alloc::sync::Arc<::kernel_types::device::DeviceObject>, ::kernel_types::error::KernelError>;

    fn pnp_create_control_device_and_link(
        driver: &::alloc::sync::Arc<::kernel_types::device::DriverObject>,
        name: ::alloc::string::String,
        init: ::kernel_types::device::DeviceInit,
        link_path: ::alloc::string::String,
    ) -> Result<::alloc::sync::Arc<::kernel_types::device::DeviceObject>, ::kernel_types::error::KernelError>;

    fn pnp_add_class_listener(
        class: ::alloc::string::String,
        callback: ::kernel_types::ClassEventCallback,
        dev_obj: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
    ) -> ();

    fn pnp_invalidate_device_relations(
        device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>,
        relation: ::kernel_types::pnp::DeviceRelationType,
    ) -> ::kernel_types::async_ffi::AbiFuture<'static, Result<(), ::kernel_types::error::KernelError>>;

    fn kernel_platform_cpu_ids() -> ::alloc::vec::Vec<::kernel_types::irq::PlatformCpuId>;

    fn bench_kernel_window_create(cfg: ::kernel_types::benchmark::BenchWindowConfig) -> ::kernel_types::benchmark::BenchWindowHandle;
    fn bench_kernel_window_destroy(handle: ::kernel_types::benchmark::BenchWindowHandle) -> bool;
    fn bench_kernel_window_start(handle: ::kernel_types::benchmark::BenchWindowHandle) -> bool;
    fn bench_kernel_window_stop(handle: ::kernel_types::benchmark::BenchWindowHandle) -> bool;
    fn bench_kernel_window_persist(handle: ::kernel_types::benchmark::BenchWindowHandle) -> ::kernel_types::async_ffi::AbiFuture<'static, bool>;
    fn bench_kernel_suite_register(descriptor: ::kernel_types::benchmark::BenchSuiteDescriptor) -> bool;
    fn bench_kernel_region_begin(
        handle: ::kernel_types::benchmark::BenchRunHandle,
        label: ::kernel_types::benchmark::BenchTag,
        trial: usize,
    ) -> u64;
    fn bench_kernel_region_end(handle: ::kernel_types::benchmark::BenchRunHandle, token: u64) -> bool;
    fn bench_kernel_case_start(handle: ::kernel_types::benchmark::BenchRunHandle, case: ::alloc::string::String) -> bool;
    fn bench_kernel_case_end(handle: ::kernel_types::benchmark::BenchRunHandle) -> bool;
    fn bench_kernel_case_fail(handle: ::kernel_types::benchmark::BenchRunHandle, reason: ::alloc::string::String) -> bool;
    fn bench_kernel_measure(
        handle: ::kernel_types::benchmark::BenchRunHandle,
        metric: ::alloc::string::String,
        value: f64,
        unit: ::kernel_types::benchmark::BenchMetricUnit,
        direction: ::kernel_types::benchmark::BenchMetricDirection,
        tolerance_percent: f64,
    ) -> bool;

    fn bench_kernel_submit_rip_sample(
        core: ::kernel_types::benchmark::BenchCoreId,
        rip: u64,
        stack_ptr: *const u64,
        stack_len: usize,
    ) -> ();
    fn bench_kernel_span_begin(tag: ::kernel_types::benchmark::BenchTag) -> Option<::kernel_types::benchmark::BenchSpanId>;
    fn bench_kernel_span_end(span_id: ::kernel_types::benchmark::BenchSpanId, tag: ::kernel_types::benchmark::BenchTag) -> ();

    fn kernel_spawn_joinable_abi(fut: ::kernel_types::async_ffi::AbiFuture<'static, ()>) -> ::kernel_types::async_ffi::AbiFuture<'static, bool>;
    fn kernel_spawn_device_task(context: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>, fut: ::kernel_types::async_ffi::AbiFuture<'static, ()>) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn kernel_spawn_detached_abi(fut: ::kernel_types::async_ffi::AbiFuture<'static, ()>) -> ();
    fn kernel_block_on_context() -> ::kernel_types::runtime::BlockOnContext;
    fn kernel_task_cancellation_guard() -> ::kernel_types::runtime::TaskCancellationGuard;
    fn kernel_spawn_device_blocking_raw(device: &::alloc::sync::Arc<::kernel_types::device::DeviceObject>, job: ::kernel_types::runtime::PreparedBlocking) -> Result<(), ::kernel_types::error::DriverErrorKind>;
    fn kernel_spawn_blocking_raw(job: ::kernel_types::runtime::PreparedBlocking) -> ();
    fn kernel_spawn_blocking_many_raw(jobs: ::alloc::vec::Vec<::kernel_types::runtime::PreparedBlocking>) -> ();

    fn routing_resolve_path_to_device(path: &str) -> Option<::kernel_types::io::IoTarget>;

    fn kernel_yield_now() -> ();
    fn kernel_mapping_drop(base: ::kernel_types::arch::VirtAddr, size: u64, owns_frames: bool) -> ();
        }
    };
}
