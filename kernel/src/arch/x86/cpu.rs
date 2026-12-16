use alloc::vec::Vec;
use core::arch::asm;
use core::arch::x86_64::_rdtsc;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::println;
use crate::idt::interrupt_impl::register_local_interrupt;
use crate::machine::machine_info;
use crate::memory::paging::stack::{StackSize, allocate_kernel_stack};
use crate::memory::paging::tlb::handle_remote_tlb_shootdown;
use crate::platform::{CpuPlatform, CpuStartupError};
use crate::scheduling::scheduler::{ipi_handler, yield_interrupt};
use crate::structs::per_cpu::{
    PERCPU_CPU_ID_OFF, PERCPU_IS_IN_INTERRUPT_OFF, PERCPU_SELF_POINTER_OFF, PerCpu,
    alloc_or_get_percpu,
};
use crate::structs::stopwatch::Stopwatch;
use kernel_types::irq::{IrqHandler, PlatformCpuId, set_irq_context_query};
use raw_cpuid::{CpuId, CpuIdReaderNative};
use super::exports;
use super::debug::poll_rx_once;
use super::drivers::timer_driver::{NUM_CORES, timer_interrupt};
use super::gdt::{SCHED_IPI_IST_INDEX, TIMER_IST_INDEX, YIELD_IST_INDEX};
use super::interrupts::apic::controller::{APIC, ApicImpl};
use super::interrupts::entry::{EntryOptions, EntryStack, InterruptCompletion};
use super::interrupts::vectors::{SCHED_IPI_VECTOR, SYSCALL_VECTOR, TIMER_VECTOR, TLB_FLUSH_VECTOR};
use super::platform::X86Platform;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};
#[cfg(feature = "kernel-bench")]
use super::drivers::timer_driver::sample_timer_interrupt;

pub fn get_cycles() -> u64 {
    unsafe { _rdtsc() }
}

pub fn wait_cycle(cycles: u128) {
    let start = get_cycles() as u128;
    loop {
        if (get_cycles() as u128 >= cycles + start) {
            return;
        }
    }
}
pub fn get_cpu_info() -> CpuId<CpuIdReaderNative> {
    #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
    unsafe { CpuId::new() }
}

pub(crate) fn platform_cpu_id() -> u8 {
    let info = get_cpu_info();
    let features = {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { info.get_feature_info() }
    };
    features
        .expect("cpu id not available?")
        .initial_local_apic_id()
}

const IA32_GS_BASE: u32 = 0xC000_0101;
const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

#[inline(always)]
fn wrmsr(msr: u32, val: u64) {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nostack, preserves_flags)
        );
    }
}

#[inline(always)]
/// # Safety
/// `percpu` must be a stable, initialized per-CPU allocation that remains live
/// while either GS base can reference it.
pub(crate) unsafe fn set_gs_bases(percpu: *const PerCpu) {
    unsafe { Cr4::update(|flags| flags.remove(Cr4Flags::FSGSBASE)) };
    wrmsr(IA32_GS_BASE, percpu as u64);
    unsafe { X86Platform::activate_user_tls(0) };
}

impl X86Platform {
    #[inline(always)]
    pub(crate) unsafe fn activate_user_tls(thread_pointer: u64) {
        wrmsr(IA32_KERNEL_GS_BASE, thread_pointer);
    }
}

#[inline(always)]
pub fn current_percpu() -> &'static PerCpu {
    let ptr: *const PerCpu;
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!(
            "mov {ptr}, qword ptr gs:[{offset}]",
            ptr = out(reg) ptr,
            offset = const PERCPU_SELF_POINTER_OFF,
            options(nostack, preserves_flags, readonly)
        );
        &*ptr
    }
}

#[inline(always)]
pub fn current_is_in_interrupt_atomic() -> &'static AtomicBool {
    &current_percpu().is_in_interrupt
}

#[inline(always)]
pub fn current_is_in_interrupt() -> bool {
    let value: u8;
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!(
            "mov {value}, byte ptr gs:[{offset}]",
            value = out(reg_byte) value,
            offset = const PERCPU_IS_IN_INTERRUPT_OFF,
            options(nostack, preserves_flags, readonly)
        );
    }
    value != 0
}

extern "C" fn irq_context_query() -> bool {
    current_is_in_interrupt()
}

#[inline(always)]
pub fn current_cpu_id() -> usize {
    let cpu_id: u32;
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!(
            "mov {cpu_id:e}, dword ptr gs:[{offset}]",
            cpu_id = out(reg) cpu_id,
            offset = const PERCPU_CPU_ID_OFF,
            options(nostack, preserves_flags, readonly)
        );
    }
    cpu_id as usize
}

#[inline(always)]
pub fn init_percpu_gs(cpu_id: usize) -> &'static PerCpu {
    let platform_cpu_id = platform_cpu_id() as PlatformCpuId;
    let p: &'static PerCpu = alloc_or_get_percpu(cpu_id, platform_cpu_id);
    let ptr = p as *const PerCpu;
    p.tls_array_pointer.store(0, Ordering::Relaxed);
    p.mimalloc_heap.store(0, Ordering::Relaxed);
    unsafe { set_gs_bases(ptr) };
    if p.soft_irq_stack_top.load(Ordering::Relaxed) == 0 {
        let stack_top = allocate_kernel_stack(StackSize::Medium)
            .expect("failed to allocate soft IRQ stack")
            .into_permanent();
        p.soft_irq_stack_top
            .store(stack_top.as_u64() as usize, Ordering::Release);
    }
    set_irq_context_query(irq_context_query);
    register_local_interrupt(
        TIMER_VECTOR as u32,
        IrqHandler::Hard(timer_interrupt),
        EntryOptions {
            stack: EntryStack::Ist(TIMER_IST_INDEX),
            #[cfg(feature = "kernel-bench")]
            before_dispatch: Some(sample_timer_interrupt),
            ..EntryOptions::default()
        },
    );
    register_local_interrupt(
        SCHED_IPI_VECTOR as u32,
        IrqHandler::Hard(ipi_handler),
        EntryOptions {
            stack: EntryStack::Ist(SCHED_IPI_IST_INDEX),
            ..EntryOptions::default()
        },
    );
    register_local_interrupt(
        SYSCALL_VECTOR as u32,
        IrqHandler::Hard(yield_interrupt),
        EntryOptions {
            stack: EntryStack::Ist(YIELD_IST_INDEX),
            completion: InterruptCompletion::None,
            ..EntryOptions::default()
        },
    );
    register_local_interrupt(
        TLB_FLUSH_VECTOR as u32,
        IrqHandler::Hard(handle_remote_tlb_shootdown),
        EntryOptions::default(),
    );
    p
}

pub fn enable_sse() {
    let mut flags = Cr0::read();
    flags.remove(Cr0Flags::EMULATE_COPROCESSOR);
    flags.insert(Cr0Flags::MONITOR_COPROCESSOR);
    unsafe {
        Cr0::write(flags);
    }

    let mut flags = Cr4::read();
    flags.insert(Cr4Flags::OSFXSR);
    flags.insert(Cr4Flags::OSXMMEXCPT_ENABLE);
    unsafe {
        Cr4::write(flags);
    }
}

impl CpuPlatform for X86Platform {
    type PerCpuState = PerCpu;

    const MAX_CPUS: usize = exports::MAX_CPUS;

    fn current_cpu_id() -> usize {
        current_cpu_id()
    }

    fn current_platform_cpu_id() -> PlatformCpuId {
        platform_cpu_id() as PlatformCpuId
    }

    fn platform_cpu_ids() -> Vec<PlatformCpuId> {
        let mut ids = Vec::new();
        ids.push(platform_cpu_id().into());

        let info = machine_info().cpu_topology();
        for processor in info.processors.iter() {
            let id = processor.platform_cpu_id;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }

        ids
    }

    fn processor_count() -> usize {
        NUM_CORES.load(Ordering::Relaxed)
    }

    fn init_current_cpu_local_state(cpu_id: usize) {
        init_percpu_gs(cpu_id);
    }

    fn current_percpu() -> &'static Self::PerCpuState {
        current_percpu()
    }

    fn start_secondary_cpus() -> Result<(), CpuStartupError> {
        let apic_time = Stopwatch::start();
        let started = match ApicImpl::init_apic_full() {
            Ok(_) => {
                APIC.get().unwrap().start_aps();
                true
            }
            Err(err) => {
                println!("APIC transition failed {}!", err.to_str());
                false
            }
        };

        if started {
            println!(
                "APIC init and AP start successful in {} s!",
                apic_time.elapsed_sec()
            );
            Ok(())
        } else {
            Err(CpuStartupError {
                platform_cpu_id: None,
                reason: "APIC initialization failed",
                status: -1,
            })
        }
    }

    fn halt() -> ! {
        loop {
            poll_rx_once();
            #[cfg_attr(irq_check, irq::trusted(unsafe))]
            unsafe {
                asm!("hlt;", options(nomem, nostack, preserves_flags));
            }
        }
    }
}
