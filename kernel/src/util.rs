use crate::arch::debug_transport::RX_CONTEXT_READY;
use crate::console::{Screen, panic_println};
use crate::drivers::driver_install::install_prepacked_drivers;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::executable::kernel_metadata::kernel_pe_info;
use crate::executable::program::{PROGRAM_MANAGER, Program};
use crate::exports::EXPORTS;
use crate::file_system::file_provider::{
    ProviderKind, initialize_bootstrap_provider, install_file_provider,
};
use crate::idt::interrupt_impl::start_fault_worker;
use crate::machine::{MACHINE_INFO, MachineInfo, machine_info};
use crate::memory::dma::{self, init_dma_manager};
use crate::memory::heap::heap::{enable_mimalloc, init_heap};
use crate::memory::paging::address_space::{
    init_kernel_address_space_root, kernel_address_space_root, switch_address_space_root,
};
use crate::memory::paging::frame_alloc::{
    KernelFrameAllocator, boot_usable_bytes, resize_bitmap_for_ram,
};
use crate::memory::paging::map::unmap_kernel_reserved_range_unchecked;
use crate::memory::paging::stack::StackSize;
use crate::memory::paging::virt_tracker::KERNEL_RANGE_MANAGER;
use crate::memory::paging::zero::start_zero_page_worker;
use crate::platform::{
    ActivePlatform, ConsolePlatform, CpuPlatform, InterruptPlatform, Platform, TimerPlatform,
    current_is_in_interrupt,
};
use crate::profiling::backtrace::Backtrace;
use crate::scheduling::runtime::{KernelExecutorPlatform, yield_now};
use crate::scheduling::scheduler::{SCHEDULER, Scheduler, scheduler, start_reaper};
use crate::scheduling::state::State;
use crate::scheduling::task::Task;
#[cfg(feature = "kernel-self-tests")]
use crate::self_checks::test_kernel_tls_runtime;
use crate::structs::stopwatch::Stopwatch;
use crate::{ActiveBootInfo, BOOT_FRAMEBUFFER, BOOT_INFO, println, registry};
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::{format, vec};
use core::fmt::Arguments;
use core::hint::spin_loop;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use kernel_abi::FrameBuffer;
use kernel_executor::global_async::GlobalAsyncExecutor;
use kernel_executor::runtime::spawn_detached;
use kernel_types::arch::VirtAddr;
use kernel_types::fs::Path;
use kernel_types::memory::Module;
use rand_core::{RngCore, SeedableRng};
use rand_xoshiro::Xoshiro256PlusPlus;
use spin::rwlock::RwLock;
use spin::{Mutex, Once};

pub(crate) static KERNEL_INITIALIZED: AtomicBool = AtomicBool::new(false);
pub static CORE_LOCK: AtomicUsize = AtomicUsize::new(0);
pub static INIT_LOCK: Mutex<usize> = Mutex::new(0);
pub static CPU_ID: AtomicUsize = AtomicUsize::new(0);
pub static TOTAL_TIME: Once<Stopwatch> = Once::new();
pub static PANIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_RUNTIME_READY: AtomicBool = AtomicBool::new(false);

static PANIC_OWNER: AtomicU64 = AtomicU64::new(u64::MAX);
static PANIC_CPUS_EXPECTED: AtomicUsize = AtomicUsize::new(0);
static PANIC_CPUS_STOPPED: [AtomicU64; ActivePlatform::MAX_CPUS.div_ceil(64)] =
    [const { AtomicU64::new(0) }; ActivePlatform::MAX_CPUS.div_ceil(64)];
pub static PANIC_STATE: Once<State> = Once::new();
static KERNEL_STUB_RECLAIMED: AtomicBool = AtomicBool::new(false);
pub unsafe fn init() {
    let memory_map = &boot_info().memory_regions;
    KernelFrameAllocator::init_from_boot_memory_map();
    init_kernel_address_space_root();
    {
        let _init_lock = INIT_LOCK.lock();
        init_heap();
        ActivePlatform::init_early_serial_mapping()
            .expect("failed to map the early serial device");
        MACHINE_INFO.call_once(MachineInfo::discover);
        Screen::clear_framebuffer();
        ActivePlatform::init_boot_processor();

        // DMA discovery binds interrupts and queries the current CPU's interrupt state.
        ActivePlatform::init_current_cpu_local_state(CPU_ID.fetch_add(1, Ordering::Acquire));
        init_dma_manager();
        ActivePlatform::calibrate_boot_timer();
        TOTAL_TIME.call_once(Stopwatch::start);
        let cpu_count = machine_info().cpu_topology().processors.len();
        SCHEDULER.call_once(|| Scheduler::new(cpu_count));
        // The BSP owns CPU 0. Register it before APs can register their cores,
        // since scheduler core registration requires contiguous CPU IDs.
        scheduler().init_core(ActivePlatform::current_cpu_id());
        PANIC_CPUS_EXPECTED.store(cpu_count.saturating_sub(1), Ordering::Relaxed);
        ActivePlatform::start_secondary_cpus()
            .unwrap_or_else(|error| panic!("secondary CPU startup failed: {:?}", error));
    }

    while CORE_LOCK.load(Ordering::SeqCst) != 0 {
        spin_loop();
    }
    RX_CONTEXT_READY.store(true, Ordering::Release);

    ActivePlatform::init_periodic_timer();
    PANIC_RUNTIME_READY.store(true, Ordering::Release);
    scheduler().add_task(Task::new_kernel_mode(
        kernel_main,
        0,
        StackSize::Tiny,
        "kernel".into(),
        0,
    ));
    println!("Init Done");
    ActivePlatform::enable_interrupts();
    KERNEL_INITIALIZED.store(true, Ordering::SeqCst);
    loop {
        ActivePlatform::enable_interrupts_and_halt();
    }
}
pub extern "C" fn kernel_main(ctx: usize) {
    enable_mimalloc();
    initialize_bootstrap_provider();
    reclaim_kernel_stub();
    start_reaper();
    resize_bitmap_for_ram(boot_usable_bytes()).expect(&format!(
        "Failed to resize phys frame bitmap to capacity {}",
        boot_usable_bytes()
    ));
    start_zero_page_worker();
    GlobalAsyncExecutor::<KernelExecutorPlatform>::global()
        .init(ActivePlatform::processor_count(), 1024);
    install_file_provider(ProviderKind::Bootstrap);
    #[cfg(feature = "kernel-self-tests")]
    test_kernel_tls_runtime();
    let kernel_image_base = boot_info().kernel_image_base;
    let mut program = Program::new(
        "kernel".to_string(),
        Path::from_string("").expect("valid built-in path"),
        VirtAddr::new(kernel_image_base),
        kernel_address_space_root(),
        KERNEL_RANGE_MANAGER.clone(),
    );
    program.exports = EXPORTS.to_vec();
    program.main_thread = None;
    program.pe_info = Some(kernel_pe_info());

    PROGRAM_MANAGER.add_program(program).expect("kernel process publication failed");

    spawn_detached::<KernelExecutorPlatform, _>(async move {
        dma::faults::start_worker();
        start_fault_worker();
        registry::init().await.expect("Failed to init registry");
        install_prepacked_drivers()
            .await
            .expect("failed to install prepacked drivers");
        PNP_MANAGER
            .init_from_registry()
            .await
            .expect("failed to initialize PnP from the registry");
    });
    println!("");
}

#[inline(never)]
fn halt_loop() -> ! {
    loop {
        spin_loop();
    }
}

fn current_cpu_owns_panic() -> bool {
    let current_cpu = u64::from(ActivePlatform::current_platform_cpu_id());
    match PANIC_OWNER.compare_exchange(u64::MAX, current_cpu, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => true,
        Err(owner) => owner == current_cpu,
    }
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn panic_common(mod_name: &'static str, info: &PanicInfo) -> ! {
    #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
    unsafe {
        ActivePlatform::disable_interrupts();
        if !PANIC_RUNTIME_READY.load(Ordering::Acquire) {
            if PANIC_ACTIVE.swap(true, Ordering::AcqRel) {
                halt_loop();
            }
            panic_println!(serial_only, "\n=== EARLY KERNEL PANIC [{}] ===", mod_name);
            panic_println!(serial_only, "{}", info);
            halt_loop();
        }

        let owns_panic = current_cpu_owns_panic();
        #[cfg(target_arch = "x86_64")]
        {
            #[cfg_attr(irq_check, irq::trusted(unsafe))]
            unsafe {
                core::arch::asm!("mfence", options(nostack, preserves_flags));
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            #[cfg_attr(irq_check, irq::trusted(unsafe))]
            unsafe {
                core::arch::asm!("dsb sy", options(nostack, preserves_flags));
            }
        }

        if !owns_panic {
            let cpu = ActivePlatform::current_cpu_id();
            PANIC_CPUS_STOPPED[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::Release);
            halt_loop();
        }

        if PANIC_ACTIVE.swap(true, Ordering::AcqRel) {
            halt_loop();
        }

        let panic_in_interrupt = current_is_in_interrupt();
        let panic_scheduler_cpu = ActivePlatform::current_cpu_id();
        let stop_wait = Stopwatch::start();
        ActivePlatform::broadcast_panic_stop();
        while PANIC_CPUS_STOPPED
            .iter()
            .map(|word| word.load(Ordering::Acquire).count_ones() as usize)
            .sum::<usize>()
            != PANIC_CPUS_EXPECTED.load(Ordering::Relaxed)
        {
            if stop_wait.elapsed() >= Duration::from_secs(1) {
                panic_println!(serial_only, "\n=== KERNEL PANIC [{}] ===", mod_name);
                panic_println!(serial_only, "Timed out waiting for CPUs to stop");
                panic_println!(serial_only, "{}", info);
                halt_loop();
            }
            spin_loop();
        }
        KERNEL_INITIALIZED.store(false, Ordering::SeqCst);
        panic_println!("\n=== KERNEL PANIC [{}] ===", mod_name);
        panic_println!("is in interrupt: {:#?}", panic_in_interrupt);
        panic_println!("{}", info);

        let panic_task = scheduler().try_get_current_task(panic_scheduler_cpu);
        switch_address_space_root(kernel_address_space_root());
        let backtrace = if let Some(state) = PANIC_STATE.get() {
            Backtrace::from_state(state, panic_task.as_deref())
        } else {
            Backtrace::capture_with_task(panic_task.as_deref())
        };
        panic_println!("Panic-site backtrace status: {:?}", backtrace.status());
        panic_println!("Panic-site backtrace:");
        for trace in backtrace.iter() {
            panic_println!("{:#X}", trace.instruction_pointer().as_u64());
        }
        halt_loop();
    }
}

#[macro_export]
macro_rules! panic_exception {
    ($state:expr, $($message:tt)*) => {
        $crate::util::exception_panic(core::format_args!($($message)*), $state)
    };
}

pub fn exception_panic(message: Arguments<'_>, state: &State) -> ! {
    if PANIC_RUNTIME_READY.load(Ordering::Acquire) && current_cpu_owns_panic() {
        PANIC_STATE.call_once(|| *state);
    }
    panic!("{}", message)
}

pub extern "C" fn random_number() -> u64 {
    let mut rng = Xoshiro256PlusPlus::seed_from_u64(ActivePlatform::cycle_counter());
    rng.next_u64()
}

pub fn boot_info() -> &'static ActiveBootInfo {
    &BOOT_INFO.get().expect("BOOT_INFO not initialized").0
}

pub(crate) fn take_framebuffer() -> Option<FrameBuffer> {
    BOOT_FRAMEBUFFER.lock().take()
}

fn reclaim_kernel_stub() {
    if KERNEL_STUB_RECLAIMED.swap(true, Ordering::AcqRel) {
        return;
    }

    let boot = boot_info();

    for section in boot.stub_sections.as_slice() {
        if section.virtual_size == 0 {
            continue;
        }

        unsafe {
            unmap_kernel_reserved_range_unchecked(
                VirtAddr::new(section.loaded_address),
                section.virtual_size as u64,
            );
        }
    }
}
pub fn generate_guid() -> [u8; 16] {
    let start: [u8; 8] = random_number().to_le_bytes();
    let end: [u8; 8] = random_number().to_le_bytes();

    let mut guid = [0u8; 16];
    guid[..8].copy_from_slice(&start);
    guid[8..].copy_from_slice(&end);

    // Set UUID version (v4)
    guid[6] = (guid[6] & 0x0F) | 0x40;
    // Set UUID variant (RFC 4122)
    guid[8] = (guid[8] & 0x3F) | 0x80;

    guid
}

pub fn name_to_utf16_fixed(name: &str) -> [u16; 36] {
    let mut buffer = [0x0000; 36];
    for (i, c) in name.encode_utf16().take(36).enumerate() {
        buffer[i] = c;
    }
    buffer
}
