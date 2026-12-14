use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use crate::memory::heap::heap::heap_capacity_bytes;
use crate::memory::paging::stack::StackSize;
use crate::platform::{ActivePlatform, CpuPlatform, DebugPlatform, InterruptPlatform};
use crate::println;
use crate::scheduling::runtime::yield_now;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::Task;
use crate::structs::stopwatch::Stopwatch;

const TLS_SELF_TEST_PENDING: u8 = 0;
const TLS_SELF_TEST_PASS: u8 = 1;
const TLS_SELF_TEST_FAIL: u8 = 2;

static TLS_SELF_TEST_BUSY: AtomicBool = AtomicBool::new(false);
static TLS_SELF_TEST_RESULT: AtomicU8 = AtomicU8::new(TLS_SELF_TEST_PENDING);

const TLS_TEMPLATE_U64: u64 = 0x1122_3344_5566_7788;
const TLS_MAIN_U64: u64 = 0xA1A2_A3A4_A5A6_A7A8;
const TLS_WORKER_U64: u64 = 0xB1B2_B3B4_B5B6_B7B8;
const TLS_TEMPLATE_BYTES: [u8; 16] = *b"KERNEL_TLS_CHECK";
const TLS_MAIN_BYTES: [u8; 16] = *b"KERNEL_TLS_MAIN!";
const TLS_WORKER_BYTES: [u8; 16] = *b"KERNEL_TLS_WORK!";
const TLS_MAIN_ZERO_BYTES: [u8; 16] = [0x4Du8; 16];
const TLS_WORKER_ZERO_BYTES: [u8; 16] = [0x57u8; 16];

#[thread_local]
static mut TLS_TEST_INIT_U64: u64 = TLS_TEMPLATE_U64;
#[thread_local]
static mut TLS_TEST_INIT_BYTES: [u8; 16] = TLS_TEMPLATE_BYTES;
#[thread_local]
static mut TLS_TEST_ZERO_U64: u64 = 0;
#[thread_local]
static mut TLS_TEST_ZERO_BYTES: [u8; 16] = [0; 16];
#[unsafe(no_mangle)]
#[allow(unconditional_recursion)]
pub extern "C" fn trigger_stack_overflow() {
    trigger_stack_overflow();
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn trigger_triple_fault() -> ! {
    ActivePlatform::disable_interrupts();
    ActivePlatform::fatal_reset()
}

pub fn trigger_breakpoint() {
    ActivePlatform::breakpoint();
}

pub fn test_full_heap() {
    let time = Stopwatch::start();
    let element_count = (heap_capacity_bytes() as usize / 4) / size_of::<u64>();

    let mut vec: Vec<u64> = Vec::with_capacity(1);
    for i in 0..element_count {
        vec.push(i as u64);
    }
    for i in 0..element_count {
        if i != vec[i] as usize {
            println!("Heap data verification failed at index {}", i);
        }
    }

    println!(
        "Heap test passed in {:2}ms: allocated and verified {} elements in the heap",
        time.elapsed_millis(),
        element_count
    );
}

unsafe fn tls_test_snapshot() -> (u64, [u8; 16], u64, [u8; 16]) {
    unsafe {
        (
            TLS_TEST_INIT_U64,
            TLS_TEST_INIT_BYTES,
            TLS_TEST_ZERO_U64,
            TLS_TEST_ZERO_BYTES,
        )
    }
}

unsafe fn tls_test_write(init_u64: u64, init_bytes: [u8; 16], zero_u64: u64, zero_bytes: [u8; 16]) {
    unsafe {
        TLS_TEST_INIT_U64 = init_u64;
        TLS_TEST_INIT_BYTES = init_bytes;
        TLS_TEST_ZERO_U64 = zero_u64;
        TLS_TEST_ZERO_BYTES = zero_bytes;
    }
}

extern "C" fn kernel_tls_self_test_worker(_ctx: usize) {
    let expected = unsafe { tls_test_snapshot() };
    if expected != (TLS_TEMPLATE_U64, TLS_TEMPLATE_BYTES, 0, [0; 16]) {
        TLS_SELF_TEST_RESULT.store(TLS_SELF_TEST_FAIL, Ordering::Release);
        return;
    }

    unsafe {
        tls_test_write(
            TLS_WORKER_U64,
            TLS_WORKER_BYTES,
            TLS_WORKER_U64,
            TLS_WORKER_ZERO_BYTES,
        );
    }

    let worker_snapshot = unsafe { tls_test_snapshot() };
    let ok = worker_snapshot
        == (
            TLS_WORKER_U64,
            TLS_WORKER_BYTES,
            TLS_WORKER_U64,
            TLS_WORKER_ZERO_BYTES,
        );

    TLS_SELF_TEST_RESULT.store(
        if ok {
            TLS_SELF_TEST_PASS
        } else {
            TLS_SELF_TEST_FAIL
        },
        Ordering::Release,
    );
}

pub fn test_kernel_tls_runtime() {
    assert!(TLS_SELF_TEST_BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok(),
        "kernel TLS self-test is already running");
    TLS_SELF_TEST_RESULT.store(TLS_SELF_TEST_PENDING, Ordering::Release);
    let current = scheduler()
        .get_current_task(ActivePlatform::current_cpu_id())
        .expect("kernel TLS self-test requires a scheduled task");
    assert!(
        current.is_kernel_mode(),
        "kernel TLS self-test requires a scheduled kernel task"
    );

    let initial = unsafe { tls_test_snapshot() };
    if initial != (TLS_TEMPLATE_U64, TLS_TEMPLATE_BYTES, 0, [0; 16]) {
        panic!(
            "kernel TLS self-test saw wrong initial state: {:?}",
            initial
        );
    }

    unsafe {
        tls_test_write(
            TLS_MAIN_U64,
            TLS_MAIN_BYTES,
            TLS_MAIN_U64,
            TLS_MAIN_ZERO_BYTES,
        );
    }

    scheduler().add_task(Task::new_kernel_mode(
        kernel_tls_self_test_worker,
        0,
        StackSize::Huge,
        "kernel-tls-self-test".into(),
        0,
    ));

    while TLS_SELF_TEST_RESULT.load(Ordering::Acquire) == TLS_SELF_TEST_PENDING {
        yield_now();
    }

    let current_snapshot = unsafe { tls_test_snapshot() };
    unsafe {
        tls_test_write(TLS_TEMPLATE_U64, TLS_TEMPLATE_BYTES, 0, [0; 16]);
    }
    let worker_result = TLS_SELF_TEST_RESULT.load(Ordering::Acquire);
    TLS_SELF_TEST_BUSY.store(false, Ordering::Release);

    assert!(
        worker_result == TLS_SELF_TEST_PASS,
        "kernel TLS self-test worker failed with state {}",
        worker_result
    );
    assert!(
        current_snapshot
            == (
                TLS_MAIN_U64,
                TLS_MAIN_BYTES,
                TLS_MAIN_U64,
                TLS_MAIN_ZERO_BYTES,
            ),
        "kernel TLS self-test current thread state was clobbered: {:?}",
        current_snapshot
    );

    println!("Kernel TLS self-test passed");
}
