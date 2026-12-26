use crate::arch::debug_transport::RX_CONTEXT_READY;
#[cfg(feature = "kernel-bench")]
use crate::benchmarking::boot::Phase;
use crate::console::{Screen, panic_println};
use crate::executable::boot_packages::take_boot_drivers;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::executable::kernel_metadata::kernel_pe_info;
use crate::executable::program::{PROGRAM_MANAGER, Program};
use crate::exports::EXPORTS;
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
use crate::memory::paging::stack::StackSize;
use crate::memory::paging::virt_tracker::KERNEL_RANGE_MANAGER;
use crate::memory::paging::zero::start_zero_page_worker;
use crate::platform::{
    ActivePlatform, ConsolePlatform, CpuPlatform, DebugPlatform, InterruptPlatform, Platform, TimerPlatform,
    current_is_in_interrupt,
};
use crate::profiling::backtrace::Backtrace;
use crate::scheduling::runtime::{KernelExecutorPlatform, yield_now};
use crate::scheduling::scheduler::{SCHEDULER, Scheduler, scheduler, start_reaper};
use crate::scheduling::state::State;
use crate::scheduling::task::Task;
use crate::security::Security;
use kernel_types::fs::Path;
#[cfg(feature = "kernel-self-tests")]
use crate::self_checks::test_kernel_tls_runtime;
use crate::structs::stopwatch::Stopwatch;
use crate::{ActiveBootInfo, BOOT_FRAMEBUFFER, BOOT_INFO, println};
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
use kernel_types::memory::Module;
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
use memchr::arch::x86_64::avx2::memchr::One;
use memchr::memchr;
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

#[inline]
pub(crate) fn nul_position(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 16 {
        return bytes.iter().position(|byte| *byte == 0);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    if let Some(searcher) = One::new(0) {
        return searcher.find(bytes);
    }
    memchr(0, bytes)
}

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
        #[cfg(feature = "kernel-bench")]
        Phase::Framebuffer.mark();
        Screen::clear_framebuffer();
        #[cfg(feature = "kernel-bench")]
        Phase::BootProcessor.mark();
        ActivePlatform::init_boot_processor();

        // DMA discovery binds interrupts and queries the current CPU's interrupt state.
        ActivePlatform::init_current_cpu_local_state(CPU_ID.fetch_add(1, Ordering::Acquire));
        #[cfg(feature = "kernel-bench")]
        Phase::Dma.mark();
        init_dma_manager();
        #[cfg(feature = "kernel-bench")]
        Phase::Calibration.mark();
        ActivePlatform::calibrate_boot_timer();
        TOTAL_TIME.call_once(Stopwatch::start);
        #[cfg(feature = "kernel-bench")]
        Phase::Stopwatch.mark();
        let cpu_count = machine_info().cpu_topology().processors.len();
        SCHEDULER.call_once(|| Scheduler::new(cpu_count));
        // The BSP owns CPU 0. Register it before APs can register their cores,
        // since scheduler core registration requires contiguous CPU IDs.
        scheduler().init_core(ActivePlatform::current_cpu_id());
        PANIC_CPUS_EXPECTED.store(cpu_count.saturating_sub(1), Ordering::Relaxed);
        #[cfg(feature = "kernel-bench")]
        Phase::SecondaryCpus.mark();
        ActivePlatform::start_secondary_cpus()
            .unwrap_or_else(|error| panic!("secondary CPU startup failed: {:?}", error));
    }

    #[cfg(feature = "kernel-bench")]
    Phase::WaitForCpus.mark();
    while CORE_LOCK.load(Ordering::SeqCst) != 0 {
        spin_loop();
    }
    RX_CONTEXT_READY.store(true, Ordering::Release);

    #[cfg(feature = "kernel-bench")]
    Phase::PeriodicTimer.mark();
    ActivePlatform::init_periodic_timer();
    #[cfg(feature = "kernel-bench")]
    Phase::FirstTask.mark();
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
    #[cfg(feature = "kernel-bench")]
    Phase::Runtime.mark();
    enable_mimalloc();
    start_reaper();
    resize_bitmap_for_ram(boot_usable_bytes()).expect(&format!(
        "Failed to resize phys frame bitmap to capacity {}",
        boot_usable_bytes()
    ));
    start_zero_page_worker();
    GlobalAsyncExecutor::<KernelExecutorPlatform>::global()
        .init(ActivePlatform::processor_count(), 1024);
    #[cfg(feature = "kernel-self-tests")]
    test_kernel_tls_runtime();
    let kernel_image_base = boot_info().kernel_image_base;
    let image = Path::from_string("").expect("kernel image path");
    let mut program = Program::new(
        "kernel".to_string(),
        image,
        VirtAddr::new(kernel_image_base),
        kernel_address_space_root(),
        KERNEL_RANGE_MANAGER.clone(),
        Arc::new(Security::default()),
    );
    program.exports = EXPORTS.to_vec();
    program.main_thread = None;
    program.pe_info = Some(kernel_pe_info());

    PROGRAM_MANAGER.add_program(program).expect("kernel process publication failed");

    spawn_detached::<KernelExecutorPlatform, _>(async move {
        dma::faults::start_worker();
        start_fault_worker();
        #[cfg(feature = "kernel-bench")]
        {
            Phase::CaptureSetup.mark();
            Phase::Drivers.mark();
        }
        let drivers = take_boot_drivers();
        PNP_MANAGER.init_from_bootstrapped(drivers).await
            .expect("failed to initialize boot drivers");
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
        ActivePlatform::panic_barrier();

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
