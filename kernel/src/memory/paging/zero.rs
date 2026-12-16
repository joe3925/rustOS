use alloc::string::ToString;
use core::ptr::write_bytes;
use crate::memory::paging::frame_alloc::KernelFrameAllocator;
use crate::memory::paging::stack::StackSize;
use crate::scheduling::fifo_scheduler::{FifoPriority, fifo_task_sched_binding};
use crate::scheduling::runtime::yield_now;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{Task, TaskHandle};
use crate::util::boot_info;
use kernel_types::arch::PhysAddr;
use kernel_types::status::PageMapError;
use spin::Once;
use super::layout::base_page_size;

static ZERO_PAGE_WORKER: Once<TaskHandle> = Once::new();
const ZEROED_FRAME_TARGET: usize = 512;
const ZERO_BATCH_FRAMES: usize = 32;

pub(super) unsafe fn zero_physical_range(physical_address: PhysAddr, size: u64) -> Result<(), PageMapError> {
    let page_size = base_page_size();
    if size == 0 || !size.is_multiple_of(page_size) || !physical_address.as_u64().is_multiple_of(page_size) {
        return Err(PageMapError::TranslationFailed);
    }
    let info = &boot_info().arch_info;
    let end = physical_address
        .as_u64()
        .checked_add(size)
        .ok_or(PageMapError::TranslationFailed)?;
    if end > info.physical_memory_len || info.physical_memory_offset.checked_add(end).is_none() {
        return Err(PageMapError::NoMemoryMap);
    }
    let address = info
        .physical_memory_offset
        .checked_add(physical_address.as_u64())
        .ok_or(PageMapError::TranslationFailed)?;
    unsafe { write_bytes(address as *mut u8, 0, size as usize) };
    Ok(())
}

pub fn start_zero_page_worker() {
    let task = Task::new_kernel_mode_with_sched_binding(
        zero_page_worker,
        0,
        StackSize::Tiny,
        "zero-page".to_string(),
        0,
        fifo_task_sched_binding(FifoPriority::Low),
    );
    ZERO_PAGE_WORKER.call_once(|| task.clone());
    scheduler().add_task(task);
}

pub fn wake_zero_page_worker() {
    if let Some(task) = ZERO_PAGE_WORKER.get()
        && KernelFrameAllocator::frames_to_zero(ZEROED_FRAME_TARGET / 2) != 0
    {
        scheduler().unpark(task);
    }
}

extern "C" fn zero_page_worker(_: usize) {
    loop {
        let remaining = KernelFrameAllocator::frames_to_zero(ZEROED_FRAME_TARGET);
        if remaining == 0 {
            scheduler().park_current();
            continue;
        }
        for _ in 0..remaining.min(ZERO_BATCH_FRAMES) {
            if !KernelFrameAllocator::zero_one_free_frame() {
                break;
            }
        }
        yield_now();
    }
}
