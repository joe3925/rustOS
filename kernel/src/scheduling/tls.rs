use alloc::sync::Arc;
use core::cell::Cell;
use crate::scheduling::scheduler::SCHEDULER;
use spin::Once;
use crate::platform::{ActivePlatform, TaskPlatform, activate_kernel_tls};
use kernel_types::runtime::BlockOnThreadState;

pub type KernelTls = <ActivePlatform as TaskPlatform>::KernelTls;

#[thread_local]
pub(crate) static CURRENT_PROCESS_ID: Cell<u64> = Cell::new(0);

#[inline(always)]
pub(crate) unsafe fn activate(thread_pointer: u64) {
    unsafe { activate_kernel_tls(thread_pointer) };
}

#[inline(always)]
pub fn ensure_current_thread_runtime_initialized() {
    let _ = current_block_on_thread_state();
}

#[thread_local]
static BOOT_BLOCK_ON_STATE: Once<Arc<BlockOnThreadState>> = Once::new();

pub fn current_block_on_thread_state() -> Arc<BlockOnThreadState> {
    if let Some(task) = SCHEDULER.get().and_then(|scheduler| scheduler.get_local_current_task()) {
        return task.block_on_state.clone();
    }
    BOOT_BLOCK_ON_STATE.call_once(|| Arc::new(BlockOnThreadState::new())).clone()
}
