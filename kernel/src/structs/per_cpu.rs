use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use core::ptr::{from_ref, null_mut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize};
use crate::arch::tls::{PERCPU_MIMALLOC_HEAP_OFFSET, PERCPU_TLS_ARRAY_POINTER_OFFSET};
use crate::idt::interrupt_impl::{SOFT_IRQ_QUEUE_HEAD_OFF, SoftIrqQueue};
use crate::platform::{ActivePlatform, InterruptPlatform};
use crate::scheduling::task::UserStack;
use crate::scheduling::rcu::CpuReader;
use kernel_types::irq::PlatformCpuId;
use spin::{Mutex, Once};

#[repr(C, align(64))]
pub struct PerCpu {
    pub is_in_interrupt: AtomicBool,
    pub local_schedule_pending: AtomicBool,
    pub reserved_interrupt_pad: [u8; 2],
    pub cpu_id: u32,
    pub self_pointer: usize,
    pub mimalloc_heap: AtomicU64,
    pub irq_depth: AtomicUsize,
    pub(crate) soft_irq_queue: SoftIrqQueue,
    pub timer_reschedule_pending: AtomicBool,
    pub yield_reschedule_pending: AtomicBool,
    pub soft_irq_active: AtomicBool,
    pub soft_irq_kick_pending: AtomicBool,
    pub soft_irq_stack_top: AtomicUsize,
    pub syscall_user_rsp: AtomicU64,
    pub(crate) syscall_user_stack: AtomicPtr<UserStack>,
    pub reserved0: [u8; 8],

    pub tls_array_pointer: AtomicU64,
    pub exception_stack_top: AtomicU64,

    pub active_exception_fpu: AtomicU64,

    pub platform_cpu_id: Once<PlatformCpuId>,
    pub(crate) local_interrupts: <ActivePlatform as InterruptPlatform>::LocalInterruptState,
    pub(crate) rcu: CpuReader,
}

pub const PERCPU_IS_IN_INTERRUPT_OFF: usize = offset_of!(PerCpu, is_in_interrupt);
pub const PERCPU_LOCAL_SCHEDULE_PENDING_OFF: usize = offset_of!(PerCpu, local_schedule_pending);
pub const PERCPU_CPU_ID_OFF: usize = offset_of!(PerCpu, cpu_id);
pub const PERCPU_SELF_POINTER_OFF: usize = offset_of!(PerCpu, self_pointer);
pub const PERCPU_MIMALLOC_HEAP_OFF: usize = offset_of!(PerCpu, mimalloc_heap);
pub const PERCPU_TLS_ARRAY_POINTER_OFF: usize = offset_of!(PerCpu, tls_array_pointer);
pub const PERCPU_SYSCALL_USER_STACK_OFF: usize = offset_of!(PerCpu, syscall_user_stack);
pub const PERCPU_SYSCALL_USER_RSP_OFF: usize = offset_of!(PerCpu, syscall_user_rsp);
pub const PERCPU_EXCEPTION_STACK_TOP_OFF: usize = offset_of!(PerCpu, exception_stack_top);
pub const PERCPU_ACTIVE_EXCEPTION_FPU_OFF: usize = offset_of!(PerCpu, active_exception_fpu);
pub const PERCPU_IRQ_DEPTH_OFF: usize = offset_of!(PerCpu, irq_depth);
pub const PERCPU_SOFT_IRQ_STACK_TOP_OFF: usize = offset_of!(PerCpu, soft_irq_stack_top);
pub const PERCPU_SOFT_IRQ_QUEUE_HEAD_OFF: usize = offset_of!(PerCpu, soft_irq_queue)
    + SOFT_IRQ_QUEUE_HEAD_OFF;
pub const PERCPU_TIMER_RESCHEDULE_PENDING_OFF: usize = offset_of!(PerCpu, timer_reschedule_pending);
pub const PERCPU_YIELD_RESCHEDULE_PENDING_OFF: usize = offset_of!(PerCpu, yield_reschedule_pending);

const _: () = {
    assert!(PERCPU_IS_IN_INTERRUPT_OFF == 0);
    assert!(PERCPU_MIMALLOC_HEAP_OFF == PERCPU_MIMALLOC_HEAP_OFFSET);
    assert!(PERCPU_SOFT_IRQ_STACK_TOP_OFF + size_of::<usize>() <= 64);
    assert!(PERCPU_TLS_ARRAY_POINTER_OFF == PERCPU_TLS_ARRAY_POINTER_OFFSET);
    assert!(PERCPU_EXCEPTION_STACK_TOP_OFF == 0x60);
    assert!(PERCPU_ACTIVE_EXCEPTION_FPU_OFF == 0x68);
};

static PERCPU_SLOTS: Mutex<Vec<Option<&'static PerCpu>>> = Mutex::new(Vec::new());

pub fn alloc_or_get_percpu(cpu_id: usize, platform_cpu_id: PlatformCpuId) -> &'static PerCpu {
    let mut slots = PERCPU_SLOTS.lock();

    if slots.len() <= cpu_id {
        slots.resize_with(cpu_id + 1, || None);
    }

    if let Some(percpu) = slots[cpu_id] {
        assert_eq!(percpu.platform_cpu_id.get().copied(), Some(platform_cpu_id));
        return percpu;
    }

    let percpu = Box::leak(Box::new(PerCpu {
        is_in_interrupt: AtomicBool::new(false),
        local_schedule_pending: AtomicBool::new(false),
        reserved_interrupt_pad: [0; 2],
        cpu_id: cpu_id as u32,
        self_pointer: 0,
        mimalloc_heap: AtomicU64::new(0),
        irq_depth: AtomicUsize::new(0),
        soft_irq_queue: SoftIrqQueue::new(),
        timer_reschedule_pending: AtomicBool::new(false),
        yield_reschedule_pending: AtomicBool::new(false),
        soft_irq_active: AtomicBool::new(false),
        soft_irq_kick_pending: AtomicBool::new(false),
        soft_irq_stack_top: AtomicUsize::new(0),
        syscall_user_rsp: AtomicU64::new(0),
        syscall_user_stack: AtomicPtr::new(null_mut()),
        reserved0: [0; 8],

        tls_array_pointer: AtomicU64::new(0),
        exception_stack_top: AtomicU64::new(0),
        active_exception_fpu: AtomicU64::new(0),

        platform_cpu_id: Once::new(),
        local_interrupts: Default::default(),
        rcu: CpuReader::new(),
    }));

    percpu.self_pointer = from_ref(&*percpu).expose_provenance();
    percpu.platform_cpu_id.call_once(|| platform_cpu_id);

    slots[cpu_id] = Some(percpu);
    percpu
}

pub fn percpu_by_id(cpu_id: usize) -> Option<&'static PerCpu> {
    PERCPU_SLOTS.lock().get(cpu_id).copied().flatten()
}
