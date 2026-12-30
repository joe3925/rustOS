use core::ptr::without_provenance;
use core::task::{RawWaker, RawWakerVTable, Waker};
use kernel_sync::completion::TaskToken;
use crate::global_async::GlobalAsyncExecutor;
use crate::platform::{ExecutorPlatform, POLL_NOTIFIED, current_executor_context, with_executor_local};
use crate::sync::atomic::Ordering;
use super::slab::slot::TaskSlot;
use super::slab::ptr::{decode_slab_task_ptr, encode_slab_task_ptr, enqueue_slab_task};

impl<E: ExecutorPlatform> GlobalAsyncExecutor<E> {
    pub(crate) const CALLER_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
        |ptr| {
            let slot = unsafe { &*ptr.cast::<TaskSlot>() };
            let id = slot.task_id.load(Ordering::Relaxed) as usize;
            let (_, _, generation) = decode_slab_task_ptr(id).unwrap();
            slot.arm_caller(generation);
            RawWaker::new(without_provenance(id), &Self::SLAB_WAKER_VTABLE)
        },
        |ptr| {
            unsafe { &*ptr.cast::<TaskSlot>() }.record_wake();
        },
        |ptr| {
            unsafe { &*ptr.cast::<TaskSlot>() }.record_wake();
        },
        |_| {},
    );

    const SLAB_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
        slab_clone_waker::<E>,
        slab_wake_by_ref::<E>,
        slab_wake_by_ref::<E>,
        slab_drop_waker::<E>,
    );
}

pub fn create_slab_task_waker<E: ExecutorPlatform>(
    shard_idx: usize,
    local_idx: usize,
    generation: u32,
) -> Waker {
    let encoded = encode_slab_task_ptr(shard_idx as u8, local_idx as u32, generation);
    unsafe {
        Waker::from_raw(RawWaker::new(
            without_provenance(encoded),
            &GlobalAsyncExecutor::<E>::SLAB_WAKER_VTABLE,
        ))
    }
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn slab_clone_waker<E: ExecutorPlatform>(ptr: *const ()) -> RawWaker {
    RawWaker::new(
        ptr,
        &GlobalAsyncExecutor::<E>::SLAB_WAKER_VTABLE,
    )
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn slab_wake_by_ref<E: ExecutorPlatform>(ptr: *const ()) {
    if let Some(token) = TaskToken::from_raw(ptr.addr()) {
        wake_task::<E>(token);
    }
}

pub fn current_task_token<E: ExecutorPlatform>() -> Option<TaskToken> {
    TaskToken::from_raw(current_executor_context::<E>()?.task_id)
}

pub fn wake_task<E: ExecutorPlatform>(token: TaskToken) {
    let encoded = token.raw();
    if !E::in_interrupt_context()
        && with_executor_local::<E, _>(|tls| {
            let current = tls.current_wake.get();
            if current & !POLL_NOTIFIED != encoded {
                return false;
            }
            tls.current_wake.set(current | POLL_NOTIFIED);
            true
        })
    {
        return;
    }
    if let Some((shard_idx, local_idx, generation)) = decode_slab_task_ptr(encoded) {
        enqueue_slab_task::<E>(shard_idx, local_idx, generation);
    }
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn slab_drop_waker<E: ExecutorPlatform>(_ptr: *const ()) {
    // No-op — slot lifetime is managed by structural anchor refs, not waker clones.
}
