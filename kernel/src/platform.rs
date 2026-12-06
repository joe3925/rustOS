use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Debug;
use core::ops::RangeInclusive;
use core::time::Duration;
use crate::arch::unwind::PeUnwindModule;
use crate::machine::{
    CpuTopologyError, FirmwareResources, MachineCpuTopology, MachineInfo, MachineInterruptInfo,
};
use crate::memory::device_mmu::{
    DeviceMmuBackend, DeviceMmuDiscoveryError, DeviceMmuDiscoveryResult, DeviceMmuSystem,
};
use crate::memory::paging::types::{
    KernelVirtualLayout, MappingSize, PagingCapabilities, ResolvedMapping, UserVmLayout,
};
use crate::profiling::backtrace::{StackBounds, UnwindStart, UnwindStep};
use kernel_types::arch::{AddressSpaceRoot, PageFlags, PhysAddr, VirtAddr};
use kernel_types::irq::{HardwareInterruptId, MsiBindingRequest, MsiMessage, PlatformCpuId};
use kernel_types::memory::{Module, PhysicalMappingCache, RangeGeometry};
use kernel_types::pci::PciConfigAddress;
use kernel_types::runtime::BlockOnThreadState;
use kernel_types::status::PageMapError;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::platform::Aarch64Platform;
#[cfg(target_arch = "x86_64")]
use crate::arch::x86::platform::X86Platform;

#[cfg(target_arch = "x86_64")]
pub type ActivePlatform = X86Platform;

#[cfg(target_arch = "aarch64")]
pub type ActivePlatform = Aarch64Platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuStartupError {
    pub platform_cpu_id: Option<PlatformCpuId>,
    pub reason: &'static str,
    pub status: i64,
}

pub trait Platform {
    type BootArchInfo: kernel_abi::BootArchInfo;

    const NAME: &'static str;
    const KERNEL_IMAGE_BASE: u64;

    fn init_early_kernel();
    fn init_boot_processor();
}

pub trait CpuPlatform: Platform {
    type PerCpuState: Send + Sync + 'static;

    const MAX_CPUS: usize;

    fn current_cpu_id() -> usize;
    fn current_platform_cpu_id() -> PlatformCpuId;
    fn platform_cpu_ids() -> Vec<PlatformCpuId>;
    fn processor_count() -> usize;
    fn init_current_cpu_local_state(cpu_id: usize);
    fn current_percpu() -> &'static Self::PerCpuState;
    fn start_secondary_cpus() -> Result<(), CpuStartupError>;
    fn halt() -> !;
}

pub trait ConsolePlatform: Platform {
    fn init_early_serial_mapping() -> Result<(), PageMapError> {
        Ok(())
    }

    fn serial_write_bytes(bytes: &[u8]);
    fn serial_write_metadata_bytes(bytes: &[u8]) -> bool;
}

pub trait DebugTransportPlatform: Platform {
    fn init_debug_metadata_transport();

    fn sync_debug_module_load(module_id: u32);
}

pub trait InterruptPlatform: CpuPlatform {
    type InterruptFrame;
    type InterruptEntryOptions: Default;

    fn configure_local_interrupt_entry(interrupt_id: u32, options: &Self::InterruptEntryOptions);

    const DYNAMIC_VECTOR_START: u8;
    const DYNAMIC_VECTOR_END: u8;

    fn scheduler_ipi_vector() -> u8;
    fn timer_interrupt_vector() -> u8;
    fn tlb_shootdown_vector() -> u8;

    fn interrupts_enabled() -> bool;
    fn current_is_in_interrupt() -> bool;
    fn disable_interrupts();
    fn enable_interrupts();
    fn with_interrupts_disabled<T>(f: impl FnOnce() -> T) -> T;
    fn enable_interrupts_and_halt();
    fn send_ipi(target_platform_cpu_id: PlatformCpuId, vector: u8) -> bool;
    fn broadcast_panic_stop();
    fn bind_msi(request: &MsiBindingRequest, vector: u8) -> Option<MsiMessage>;
    fn unbind_msi(vector: u8);
    fn is_reserved_vector(vector: u8) -> bool;

    fn is_dynamic_vector(vector: u8) -> bool {
        vector >= Self::DYNAMIC_VECTOR_START
            && vector <= Self::DYNAMIC_VECTOR_END
            && !Self::is_reserved_vector(vector)
    }

    fn bind_wired_interrupt(
        source: HardwareInterruptId,
        interrupt_id: u32,
        target: PlatformCpuId,
    ) -> bool;
    fn unbind_wired_interrupt(source: HardwareInterruptId);
    fn wired_interrupt_id(source: HardwareInterruptId) -> Option<u32>;
    fn enter_interrupt() -> bool;
    fn leave_interrupt(was_in_interrupt: bool);
}

pub trait TimerPlatform: Platform {
    fn wait_duration(time: Duration);
    fn calibrate_boot_timer();
    fn init_periodic_timer();
    fn cycle_counter() -> u64;
    fn ordered_cycle_counter() -> u64;
    fn cycle_counter_frequency_hz() -> u64;
    fn timer_tick_count() -> usize;
    fn scheduler_time_ns(cpu_id: usize) -> u64;
    fn context_switch_count(cpu_id: usize) -> u64;
}

pub trait AddressSpacePlatform: Platform {
    fn init_kernel_root();
    fn kernel_root() -> AddressSpaceRoot;
    fn current_root() -> AddressSpaceRoot;

    unsafe fn switch_root(root: AddressSpaceRoot);

    fn create_user_root<A: PageTableFrameAllocator>(
        allocator: &mut A,
    ) -> Result<AddressSpaceRoot, PageMapError>;

    unsafe fn destroy_user_root<A: PageTableFrameAllocator>(
        root: AddressSpaceRoot,
        allocator: &mut A,
    ) -> Result<(), PageMapError>;
}

pub trait PageTableFrameAllocator {
    fn allocate_page_table_frame(&mut self) -> Option<PhysAddr>;
    fn free_page_table_frame(&mut self, phys: PhysAddr);
}

pub trait PagingPlatform: AddressSpacePlatform {
    const BASE_PAGE_SIZE: u64;
    const KERNEL_RANGE_GEOMETRY: RangeGeometry;
    fn paging_capabilities() -> PagingCapabilities;
    fn kernel_virtual_layout() -> KernelVirtualLayout;
    fn user_virtual_layout() -> UserVmLayout;
    unsafe fn map_leaf<A: PageTableFrameAllocator>(
        root: AddressSpaceRoot,
        allocator: &mut A,
        virt: VirtAddr,
        phys: PhysAddr,
        size: MappingSize,
        flags: PageFlags,
        cache: Option<PhysicalMappingCache>,
    ) -> Result<(), PageMapError>;

    unsafe fn unmap_leaf<A: PageTableFrameAllocator>(
        root: AddressSpaceRoot,
        allocator: &mut A,
        virt: VirtAddr,
        size: MappingSize,
        table_reclaims: &mut Vec<PhysAddr>,
    ) -> Result<Option<PhysAddr>, PageMapError>;

    fn resolve_mapping(root: AddressSpaceRoot, virt: VirtAddr) -> Option<ResolvedMapping>;

    unsafe fn clean_executable_mapping_write(_alias: VirtAddr, _size: usize) {}
    fn finish_executable_mapping_writes() {}

    fn local_flush_tlb_all(include_global: bool);
    fn local_flush_tlb_range(start: VirtAddr, size: u64, stride: u64);

    fn broadcast_tlb_shootdown() -> bool;
}

pub trait PciConfigPlatform: Platform {
    fn read_pci_config_u8(address: PciConfigAddress) -> Option<u8>;
    fn read_pci_config_u16(address: PciConfigAddress) -> Option<u16>;
    fn write_pci_config_u8(address: PciConfigAddress, value: u8) -> bool;
    fn write_pci_config_u16(address: PciConfigAddress, value: u16) -> bool;
    fn read_pci_config_u32(address: PciConfigAddress) -> Option<u32>;
    fn write_pci_config_u32(address: PciConfigAddress, value: u32) -> bool;
}

pub trait DeviceMmuPlatform: Platform {
    type Backend: DeviceMmuBackend;

    fn discover_device_mmu(
        machine: &MachineInfo,
    ) -> DeviceMmuDiscoveryResult<Option<DeviceMmuSystem>>;
}

pub trait MachinePlatform: Platform {
    fn discover_machine(
        firmware: &FirmwareResources,
    ) -> Result<(MachineCpuTopology, Option<MachineInterruptInfo>), CpuTopologyError>;
}

pub trait TaskPlatform: CpuPlatform {
    type TaskEntry: Copy + Send + Sync + 'static;
    type TaskContext: Copy + Debug + Send + Sync + 'static;
    type FpuState: Default + Debug + Send + Sync + 'static;
    type KernelTls: Debug + Send + Sync + 'static;

    fn idle_task_entry() -> Self::TaskEntry;
    fn new_user_task_context(
        entry_point: Self::TaskEntry,
        context: usize,
        stack_top: VirtAddr,
    ) -> Self::TaskContext;
    fn new_kernel_task_context(
        entry_point: Self::TaskEntry,
        context: usize,
        stack_top: VirtAddr,
    ) -> Self::TaskContext;
    fn mark_idle_task_context(context: &mut Self::TaskContext);
    unsafe fn restore_task_context(context: &Self::TaskContext, target: *mut Self::TaskContext);

    fn save_fpu_state(state: &mut Self::FpuState);
    fn restore_fpu_state(state: &Self::FpuState);

    fn new_kernel_tls() -> Option<Self::KernelTls>;
    fn kernel_tls_thread_pointer(tls: &Self::KernelTls) -> u64;
    unsafe fn activate_kernel_tls(thread_pointer: u64);
    fn ensure_current_thread_runtime_initialized();
    fn current_block_on_thread_state() -> Arc<BlockOnThreadState>;
    fn request_task_yield();
}

pub trait UnwindPlatform: TaskPlatform {
    type UnwindContext;

    fn begin_current_unwind() -> UnwindStart<Self::UnwindContext>;

    fn begin_unwind(
        state: &Self::TaskContext,
    ) -> UnwindStart<Self::UnwindContext>;

    fn unwind_next(
        context: &mut Self::UnwindContext,
        module: Option<PeUnwindModule>,
        stack_bounds: StackBounds,
    ) -> UnwindStep;
}

pub trait DebugPlatform: Platform {
    fn breakpoint();
    fn fatal_reset() -> !;
}

pub const MAX_CPUS: usize = <ActivePlatform as CpuPlatform>::MAX_CPUS;

pub fn user_vm_layout() -> UserVmLayout {
    <ActivePlatform as PagingPlatform>::user_virtual_layout()
}

pub fn resolve_mapping_in_root(root: AddressSpaceRoot, virt: VirtAddr) -> Option<ResolvedMapping> {
    <ActivePlatform as InterruptPlatform>::with_interrupts_disabled(|| {
        <ActivePlatform as PagingPlatform>::resolve_mapping(root, virt)
    })
}
pub fn current_cpu_id() -> usize {
    <ActivePlatform as CpuPlatform>::current_cpu_id()
}

pub fn current_platform_cpu_id() -> PlatformCpuId {
    <ActivePlatform as CpuPlatform>::current_platform_cpu_id()
}

pub fn platform_cpu_ids() -> Vec<PlatformCpuId> {
    <ActivePlatform as CpuPlatform>::platform_cpu_ids()
}

pub fn processor_count() -> usize {
    <ActivePlatform as CpuPlatform>::processor_count()
}

pub fn init_boot_processor() {
    <ActivePlatform as Platform>::init_boot_processor();
}

pub fn init_current_cpu_local_state(cpu_id: usize) {
    <ActivePlatform as CpuPlatform>::init_current_cpu_local_state(cpu_id);
}

pub fn current_percpu() -> &'static <ActivePlatform as CpuPlatform>::PerCpuState {
    <ActivePlatform as CpuPlatform>::current_percpu()
}

pub fn serial_write_bytes(bytes: &[u8]) {
    crate::console::write_output(bytes, crate::console::OutputKind::Serial);
}

pub fn init_early_serial_mapping() -> Result<(), PageMapError> {
    <ActivePlatform as ConsolePlatform>::init_early_serial_mapping()
}

pub fn init_debug_metadata_transport() {
    <ActivePlatform as DebugTransportPlatform>::init_debug_metadata_transport();
}
pub fn sync_debug_module_load(module_id: u32) {
    <ActivePlatform as DebugTransportPlatform>::sync_debug_module_load(module_id);
}
pub fn start_secondary_cpus() -> Result<(), CpuStartupError> {
    <ActivePlatform as CpuPlatform>::start_secondary_cpus()
}

pub fn halt() -> ! {
    #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
    unsafe {
        <ActivePlatform as CpuPlatform>::halt()
    }
}

pub fn broadcast_panic_stop() {
    <ActivePlatform as InterruptPlatform>::broadcast_panic_stop();
}

pub fn disable_interrupts() {
    <ActivePlatform as InterruptPlatform>::disable_interrupts();
}

pub fn interrupts_enabled() -> bool {
    <ActivePlatform as InterruptPlatform>::interrupts_enabled()
}

#[cfg_attr(irq_check, irq::irq_true(unsafe))]
pub fn current_is_in_interrupt() -> bool {
    <ActivePlatform as InterruptPlatform>::current_is_in_interrupt()
}

pub fn enable_interrupts() {
    <ActivePlatform as InterruptPlatform>::enable_interrupts();
}

pub fn with_interrupts_disabled<T>(f: impl FnOnce() -> T) -> T {
    <ActivePlatform as InterruptPlatform>::with_interrupts_disabled(f)
}

pub fn enable_interrupts_and_halt() {
    <ActivePlatform as InterruptPlatform>::enable_interrupts_and_halt();
}

pub fn scheduler_ipi_vector() -> u8 {
    <ActivePlatform as InterruptPlatform>::scheduler_ipi_vector()
}

pub fn timer_interrupt_vector() -> u8 {
    <ActivePlatform as InterruptPlatform>::timer_interrupt_vector()
}

pub fn tlb_shootdown_vector() -> u8 {
    <ActivePlatform as InterruptPlatform>::tlb_shootdown_vector()
}

pub fn send_ipi(target_platform_cpu_id: PlatformCpuId, vector: u8) -> bool {
    <ActivePlatform as InterruptPlatform>::send_ipi(target_platform_cpu_id, vector)
}

pub fn bind_msi(request: &MsiBindingRequest, vector: u8) -> Option<MsiMessage> {
    <ActivePlatform as InterruptPlatform>::bind_msi(request, vector)
}

pub fn unbind_msi(vector: u8) {
    <ActivePlatform as InterruptPlatform>::unbind_msi(vector);
}

pub fn is_reserved_vector(vector: u8) -> bool {
    <ActivePlatform as InterruptPlatform>::is_reserved_vector(vector)
}

pub fn is_dynamic_vector(vector: u8) -> bool {
    <ActivePlatform as InterruptPlatform>::is_dynamic_vector(vector)
}

pub fn dynamic_vector_range() -> RangeInclusive<u8> {
    <ActivePlatform as InterruptPlatform>::DYNAMIC_VECTOR_START
        ..=<ActivePlatform as InterruptPlatform>::DYNAMIC_VECTOR_END
}

pub fn bind_wired_interrupt(
    source: HardwareInterruptId,
    interrupt_id: u32,
    target: PlatformCpuId,
) -> bool {
    <ActivePlatform as InterruptPlatform>::bind_wired_interrupt(source, interrupt_id, target)
}

pub fn unbind_wired_interrupt(source: HardwareInterruptId) {
    <ActivePlatform as InterruptPlatform>::unbind_wired_interrupt(source);
}

pub fn wired_interrupt_id(source: HardwareInterruptId) -> Option<u32> {
    <ActivePlatform as InterruptPlatform>::wired_interrupt_id(source)
}

pub fn enter_interrupt() -> bool {
    <ActivePlatform as InterruptPlatform>::enter_interrupt()
}

pub fn leave_interrupt(was_in_interrupt: bool) {
    <ActivePlatform as InterruptPlatform>::leave_interrupt(was_in_interrupt);
}

pub fn wait_duration(time: Duration) {
    <ActivePlatform as TimerPlatform>::wait_duration(time);
}

pub fn calibrate_boot_timer() {
    <ActivePlatform as TimerPlatform>::calibrate_boot_timer();
}

pub fn init_periodic_timer() {
    <ActivePlatform as TimerPlatform>::init_periodic_timer();
}

pub fn cycle_counter() -> u64 {
    <ActivePlatform as TimerPlatform>::cycle_counter()
}

pub fn ordered_cycle_counter() -> u64 {
    <ActivePlatform as TimerPlatform>::ordered_cycle_counter()
}

pub fn cycle_counter_frequency_hz() -> u64 {
    <ActivePlatform as TimerPlatform>::cycle_counter_frequency_hz()
}

pub fn timer_tick_count() -> usize {
    <ActivePlatform as TimerPlatform>::timer_tick_count()
}

pub fn scheduler_time_ns(cpu_id: usize) -> u64 {
    <ActivePlatform as TimerPlatform>::scheduler_time_ns(cpu_id)
}

pub fn context_switch_count(cpu_id: usize) -> u64 {
    <ActivePlatform as TimerPlatform>::context_switch_count(cpu_id)
}

pub fn read_pci_config_u32(address: PciConfigAddress) -> Option<u32> {
    <ActivePlatform as PciConfigPlatform>::read_pci_config_u32(address)
}

pub fn write_pci_config_u32(address: PciConfigAddress, value: u32) -> bool {
    <ActivePlatform as PciConfigPlatform>::write_pci_config_u32(address, value)
}

pub fn discover_device_mmu(
    machine: &MachineInfo,
) -> DeviceMmuDiscoveryResult<Option<DeviceMmuSystem>> {
    <ActivePlatform as DeviceMmuPlatform>::discover_device_mmu(machine)
}

pub fn discover_machine(
    firmware: &FirmwareResources,
) -> Result<(MachineCpuTopology, Option<MachineInterruptInfo>), CpuTopologyError> {
    <ActivePlatform as MachinePlatform>::discover_machine(firmware)
}

pub fn discover_required_device_mmu(machine: &MachineInfo) -> DeviceMmuSystem {
    match discover_device_mmu(machine) {
        Ok(Some(device_mmu)) => device_mmu,
        Ok(None) => {
            panic!("mandatory device-MMU policy: no device-MMU was discovered for this platform")
        }
        Err(DeviceMmuDiscoveryError::FirmwareUnavailable) => {
            panic!("mandatory device-MMU policy: required firmware tables were unavailable")
        }
        Err(DeviceMmuDiscoveryError::NotPresent) => {
            panic!("mandatory device-MMU policy: device-MMU is not present")
        }
        Err(DeviceMmuDiscoveryError::Unsupported) => {
            panic!("mandatory device-MMU policy: discovered device-MMU is unsupported")
        }
        Err(DeviceMmuDiscoveryError::MalformedFirmware) => {
            panic!("mandatory device-MMU policy: firmware device-MMU tables are malformed")
        }
        Err(DeviceMmuDiscoveryError::Backend(err)) => {
            panic!(
                "mandatory device-MMU policy: device-MMU backend initialization failed: {:?}",
                err
            )
        }
    }
}

pub fn idle_task_entry() -> <ActivePlatform as TaskPlatform>::TaskEntry {
    <ActivePlatform as TaskPlatform>::idle_task_entry()
}

pub fn new_user_task_context(
    entry_point: <ActivePlatform as TaskPlatform>::TaskEntry,
    context: usize,
    stack_top: VirtAddr,
) -> <ActivePlatform as TaskPlatform>::TaskContext {
    <ActivePlatform as TaskPlatform>::new_user_task_context(entry_point, context, stack_top)
}

pub fn new_kernel_task_context(
    entry_point: <ActivePlatform as TaskPlatform>::TaskEntry,
    context: usize,
    stack_top: VirtAddr,
) -> <ActivePlatform as TaskPlatform>::TaskContext {
    <ActivePlatform as TaskPlatform>::new_kernel_task_context(entry_point, context, stack_top)
}

pub fn mark_idle_task_context(context: &mut <ActivePlatform as TaskPlatform>::TaskContext) {
    <ActivePlatform as TaskPlatform>::mark_idle_task_context(context);
}

pub unsafe fn restore_task_context(
    context: &<ActivePlatform as TaskPlatform>::TaskContext,
    target: *mut <ActivePlatform as TaskPlatform>::TaskContext,
) {
    unsafe { <ActivePlatform as TaskPlatform>::restore_task_context(context, target) };
}

pub fn save_fpu_state(state: &mut <ActivePlatform as TaskPlatform>::FpuState) {
    <ActivePlatform as TaskPlatform>::save_fpu_state(state);
}

pub fn restore_fpu_state(state: &<ActivePlatform as TaskPlatform>::FpuState) {
    <ActivePlatform as TaskPlatform>::restore_fpu_state(state);
}

pub fn new_kernel_tls() -> Option<<ActivePlatform as TaskPlatform>::KernelTls> {
    <ActivePlatform as TaskPlatform>::new_kernel_tls()
}

pub fn kernel_tls_thread_pointer(tls: &<ActivePlatform as TaskPlatform>::KernelTls) -> u64 {
    <ActivePlatform as TaskPlatform>::kernel_tls_thread_pointer(tls)
}

pub unsafe fn activate_kernel_tls(thread_pointer: u64) {
    unsafe { <ActivePlatform as TaskPlatform>::activate_kernel_tls(thread_pointer) };
}

pub fn ensure_current_thread_runtime_initialized() {
    <ActivePlatform as TaskPlatform>::ensure_current_thread_runtime_initialized();
}

pub fn current_block_on_thread_state() -> Arc<BlockOnThreadState> {
    <ActivePlatform as TaskPlatform>::current_block_on_thread_state()
}

pub fn request_task_yield() {
    <ActivePlatform as TaskPlatform>::request_task_yield();
}

pub fn breakpoint() {
    <ActivePlatform as DebugPlatform>::breakpoint();
}

pub fn fatal_reset() -> ! {
    <ActivePlatform as DebugPlatform>::fatal_reset()
}
