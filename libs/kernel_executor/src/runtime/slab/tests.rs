#[cfg(not(any(loom, feature = "loom")))]
mod threaded {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::future::Future;
    use core::mem::take;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use crate::runtime::runtime::spawn_detached;
    use crate::runtime::slab::config::SlabConfigBuilder;
    use crate::runtime::slab::ptr::enqueue_slab_task;
    use crate::runtime::slab::task_slab::get_task_table;
    use crate::runtime::waker::create_slab_task_waker;
    use crate::test_support::{global_runtime_lock, init_threaded_runtime, wait_until};
    use crate::test_support::TestExecutorPlatform;
    use std::{sync, thread};
    use std::sync::Mutex;
    use std::time::Duration;

    struct GatedDetachedFuture {
        gate: Arc<AtomicBool>,
        wakers: Arc<Mutex<Vec<Waker>>>,
        completed: Arc<AtomicUsize>,
    }

    impl Future for GatedDetachedFuture {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.gate.load(Ordering::Acquire) {
                self.completed.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            } else {
                self.wakers
                    .lock()
                    .expect("gated detached future waker lock")
                    .push(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    // This test exists to verify that caller-provided slab configuration is clamped
    // to supported bounds.
    #[test]
    fn slab_config_builder_clamps_capacity() {
        let config = SlabConfigBuilder::new().capacity(1).build();

        assert!(config.slots_per_shard >= 64);

        let config = SlabConfigBuilder::new().slots_per_shard(usize::MAX).build();
        assert!(config.slots_per_shard <= 4096);
    }

    #[test]
    fn joinable_slot_wakers_are_equivalent_under_thread_contention() {
        let _guard = global_runtime_lock();
        init_threaded_runtime();

        let slab = get_task_table::<TestExecutorPlatform>();
        let handle = slab.allocate().expect("expected a joinable slab slot");
        let (shard_idx, local_idx, generation) = handle.indices();
        assert!(slab.get_slot(shard_idx, local_idx, generation).is_some());
        let wakers = sync::Arc::new(Mutex::new(Vec::new()));

        thread::scope(|scope| {
            for _ in 0..32 {
                let wakers = wakers.clone();
                scope.spawn(move || {
                    let waker = create_slab_task_waker::<TestExecutorPlatform>(
                        shard_idx, local_idx, generation,
                    );
                    wakers.lock().expect("waker result lock").push(waker);
                });
            }
        });

        let wakers = wakers.lock().expect("waker result lock");
        assert_eq!(wakers.len(), 32);
        for waker in wakers.iter().skip(1) {
            assert!(wakers[0].will_wake(waker));
        }
        drop(wakers);

        slab.decrement_ref::<true>(shard_idx, local_idx, generation);
    }

    // This test covers stale generation protection for joinable slab slots. Once a
    // slot's refcount reaches zero, an old generation must not be resurrected by a
    // stale waker or by a direct stale refcount increment.
    #[test]
    fn stale_joinable_generation_cannot_reacquire_freed_slot() {
        let _guard = global_runtime_lock();
        init_threaded_runtime();

        let slab = get_task_table::<TestExecutorPlatform>();
        let handle = slab.allocate().expect("expected a joinable slab slot");
        let (shard_idx, local_idx, generation) = handle.indices();

        assert!(slab.increment_ref(shard_idx, local_idx, generation));
        slab.decrement_ref::<true>(shard_idx, local_idx, generation);
        slab.decrement_ref::<true>(shard_idx, local_idx, generation);

        assert!(
            !slab.increment_ref(shard_idx, local_idx, generation),
            "stale joinable generation reacquired a freed slot"
        );
        enqueue_slab_task::<TestExecutorPlatform>(
            shard_idx, local_idx, generation,
        );
        assert!(
            !slab.increment_ref(shard_idx, local_idx, generation),
            "stale joinable wake resurrected a freed slot"
        );
    }

    #[test]
    fn global_slab_has_capacity_after_default_initialization() {
        let _guard = global_runtime_lock();
        init_threaded_runtime();

        assert!(get_task_table::<TestExecutorPlatform>().capacity() >= 64);
    }

    // This test exists to verify the detached slab exhaustion path. It holds every
    // first published chunk pending, forces growth, then wakes all tasks.
    #[test]
    fn task_table_grows_for_detached_tasks() {
        let _guard = global_runtime_lock();
        init_threaded_runtime();

        let tasks = get_task_table::<TestExecutorPlatform>().capacity() + 64;
        let gate = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicUsize::new(0));
        let wakers = Arc::new(Mutex::new(Vec::with_capacity(tasks)));

        for _ in 0..tasks {
            spawn_detached::<TestExecutorPlatform, _>(GatedDetachedFuture {
                gate: gate.clone(),
                wakers: wakers.clone(),
                completed: completed.clone(),
            });
        }

        wait_until(Duration::from_secs(10), || {
            wakers
                .lock()
                .expect("gated detached future waker lock")
                .len()
                == tasks
        });

        gate.store(true, Ordering::Release);
        let stored_wakers = {
            let mut guard = wakers.lock().expect("gated detached future waker lock");
            take(&mut *guard)
        };

        for waker in stored_wakers {
            waker.wake();
        }

        wait_until(Duration::from_secs(10), || {
            completed.load(Ordering::Acquire) == tasks
        });
    }
}

#[cfg(any(loom, feature = "loom"))]
mod loom {
    use core::mem::ManuallyDrop;
    use core::task::{RawWaker, RawWakerVTable, Waker};
    use crate::runtime::task::{
        STATE_COMPLETED, STATE_IDLE, STATE_NOTIFIED, STATE_POLLING, STATE_QUEUED,
    };
    use crate::sync::{Arc, exhaustive_model};
    use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use loom::thread::{spawn, yield_now};
    use std::sync;
    use super::super::slot::{TaskSlot, WAKER_SET, WAKER_TAKEN, WAKER_UPDATING, WakeAction};

    struct ReadyNode {
        next: AtomicUsize,
    }

    fn model_push(head: &AtomicUsize, node: &ReadyNode, id: usize) {
        let mut current = head.load(Ordering::Relaxed);
        loop {
            node.next
                .store(current, Ordering::Relaxed);
            match head.compare_exchange(
                current,
                id,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    fn model_pop(
        head: &AtomicUsize,
        current: &mut usize,
        first: &ReadyNode,
        second: &ReadyNode,
    ) -> Option<usize> {
        if *current == 0 {
            *current = head.swap(0, Ordering::Acquire);
        }
        let id = *current;
        if id == 0 {
            return None;
        }
        let node = if id == 1 { first } else { second };
        *current = node.next.load(Ordering::Relaxed);
        Some(id)
    }

    #[test]
    fn loom_intrusive_ready_stack_publishes_each_task_once() {
        exhaustive_model(|| {
            let head = Arc::new(AtomicUsize::new(0));
            let first = Arc::new(ReadyNode {
                next: AtomicUsize::new(0),
            });
            let second = Arc::new(ReadyNode {
                next: AtomicUsize::new(0),
            });

            let head_a = head.clone();
            let first_a = first.clone();
            let producer_a = spawn(move || model_push(&head_a, &first_a, 1));
            let head_b = head.clone();
            let second_b = second.clone();
            let producer_b = spawn(move || model_push(&head_b, &second_b, 2));

            producer_a.join().expect("first producer panicked");
            producer_b.join().expect("second producer panicked");

            let mut current = 0;
            let a = model_pop(&head, &mut current, &first, &second).expect("first task missing");
            let b = model_pop(&head, &mut current, &first, &second).expect("second task missing");
            assert_eq!((1usize << a) | (1usize << b), (1 << 1) | (1 << 2));
            assert!(model_pop(&head, &mut current, &first, &second).is_none());
        });
    }

    #[test]
    fn loom_sharded_ready_heads_preserve_cross_shard_work() {
        exhaustive_model(|| {
            let heads = Arc::new([
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ]);
            let first = Arc::new(ReadyNode {
                next: AtomicUsize::new(0),
            });
            let second = Arc::new(ReadyNode {
                next: AtomicUsize::new(0),
            });
            let seen = Arc::new(AtomicUsize::new(0));

            let heads_a = heads.clone();
            let first_a = first.clone();
            let producer_a = spawn(move || model_push(&heads_a[0], &first_a, 1));
            let heads_b = heads.clone();
            let second_b = second.clone();
            let producer_b = spawn(move || model_push(&heads_b[1], &second_b, 2));

            let consumer_heads = heads.clone();
            let consumer_first = first.clone();
            let consumer_second = second.clone();
            let consumer_seen = seen.clone();
            let consumer = spawn(move || {
                for head in consumer_heads.iter() {
                    if let Some(id) = model_pop(head, &mut 0, &consumer_first, &consumer_second) {
                        let bit = 1usize << id;
                        let previous =
                            consumer_seen.fetch_or(bit, Ordering::AcqRel);
                        assert_eq!(previous & bit, 0);
                    }
                }
            });

            producer_a.join().expect("first producer panicked");
            producer_b.join().expect("second producer panicked");
            consumer.join().expect("consumer panicked");

            for head in heads.iter() {
                if let Some(id) = model_pop(head, &mut 0, &first, &second) {
                    let bit = 1usize << id;
                    let previous = seen.fetch_or(bit, Ordering::AcqRel);
                    assert_eq!(previous & bit, 0);
                }
            }

            assert_eq!(
                seen.load(Ordering::Acquire),
                (1usize << 1) | (1usize << 2)
            );
        });
    }

    struct ModelWakeCounter {
        wakes: AtomicUsize,
    }

    unsafe fn clone_model_waker(ptr: *const ()) -> RawWaker {
        let arc =
            ManuallyDrop::new(unsafe { sync::Arc::from_raw(ptr.cast::<ModelWakeCounter>()) });
        let cloned = sync::Arc::clone(&arc);
        RawWaker::new(
            sync::Arc::into_raw(cloned).cast::<()>(),
            &MODEL_WAKER_VTABLE,
        )
    }

    unsafe fn wake_model_waker(ptr: *const ()) {
        let arc = unsafe { sync::Arc::from_raw(ptr.cast::<ModelWakeCounter>()) };
        arc.wakes
            .fetch_add(1, Ordering::AcqRel);
    }

    unsafe fn wake_model_waker_by_ref(ptr: *const ()) {
        let arc =
            ManuallyDrop::new(unsafe { sync::Arc::from_raw(ptr.cast::<ModelWakeCounter>()) });
        arc.wakes
            .fetch_add(1, Ordering::AcqRel);
    }

    unsafe fn drop_model_waker(ptr: *const ()) {
        drop(unsafe { sync::Arc::from_raw(ptr.cast::<ModelWakeCounter>()) });
    }

    static MODEL_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
        clone_model_waker,
        wake_model_waker,
        wake_model_waker_by_ref,
        drop_model_waker,
    );

    fn model_waker(counter: sync::Arc<ModelWakeCounter>) -> Waker {
        let raw = RawWaker::new(
            sync::Arc::into_raw(counter).cast::<()>(),
            &MODEL_WAKER_VTABLE,
        );
        unsafe { Waker::from_raw(raw) }
    }

    // Models the exact TaskSlot lost-wakeup protocol with Loom-controlled
    // atomics. wake_join_handle must not return while another thread is between
    // WAKER_UPDATING and WAKER_SET.
    #[test]
    fn loom_joinable_wake_waits_for_in_progress_waker_update() {
        exhaustive_model(|| {
            let slot = Arc::new(TaskSlot::new());
            let counter = sync::Arc::new(ModelWakeCounter {
                wakes: AtomicUsize::new(0),
            });
            let waker = model_waker(counter.clone());

            slot.waker_state
                .store(WAKER_UPDATING, Ordering::Release);

            let wake_slot = slot.clone();
            let wake_thread = spawn(move || {
                wake_slot.wake_join_handle();
            });

            let finish_slot = slot.clone();
            let finish_thread = spawn(move || {
                unsafe {
                    (*finish_slot.join_waker.get()).write(waker);
                }
                finish_slot
                    .waker_state
                    .store(WAKER_SET, Ordering::Release);
            });

            finish_thread.join().expect("waker install thread panicked");
            wake_thread.join().expect("wake thread panicked");

            assert_eq!(
                counter.wakes.load(Ordering::Acquire),
                1
            );
            assert_eq!(
                slot.waker_state
                    .load(Ordering::Acquire),
                WAKER_TAKEN
            );
        });
    }

    // Models the production JoinHandle poll race: the handle registers a waker
    // while task completion stores crate::runtime::task::STATE_COMPLETED and wakes the handle. If the
    // poll path can still return Pending, exactly one completion wake is required.
    #[test]
    fn loom_joinable_pending_poll_gets_completion_wake() {
        exhaustive_model(|| {
            let slot = Arc::new(TaskSlot::new());
            let counter = sync::Arc::new(ModelWakeCounter {
                wakes: AtomicUsize::new(0),
            });
            let returned_pending =
                Arc::new(AtomicBool::new(false));
            let waker = model_waker(counter.clone());

            let waiter_slot = slot.clone();
            let waiter_pending = returned_pending.clone();
            let waiter = spawn(move || {
                if !waiter_slot.is_completed() {
                    yield_now();
                    waiter_slot.update_join_waker(&waker);
                    yield_now();

                    if !waiter_slot.is_completed() {
                        waiter_pending.store(true, Ordering::Release);
                    }
                }
            });

            let complete_slot = slot.clone();
            let completer = spawn(move || {
                yield_now();
                complete_slot.state.store(
                    STATE_COMPLETED,
                    Ordering::Release,
                );
                yield_now();
                complete_slot.wake_join_handle();
            });

            waiter.join().expect("join handle poll thread panicked");
            completer.join().expect("completion thread panicked");

            if returned_pending.load(Ordering::Acquire) {
                assert_eq!(
                    counter.wakes.load(Ordering::Acquire),
                    1
                );
                assert_eq!(
                    slot.waker_state
                        .load(Ordering::Acquire),
                    WAKER_TAKEN
                );
            }
        });
    }

    // Models the detached slab task wake-vs-pending-poll race. The wake must
    // either enqueue an idle task or leave a notification for the poller.
    #[test]
    fn loom_task_slot_notify_idle_race_requeues() {
        exhaustive_model(|| {
            let slot = Arc::new(TaskSlot::new());
            slot.state.store(
                STATE_POLLING,
                Ordering::Release,
            );

            let poll_slot = slot.clone();
            let poller = spawn(move || {
                let prev = poll_slot.state.compare_exchange(
                    STATE_POLLING,
                    STATE_IDLE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );

                if let Err(STATE_NOTIFIED) = prev {
                    poll_slot.state.store(
                        STATE_QUEUED,
                        Ordering::Release,
                    );
                }
            });

            let notify_slot = slot.clone();
            let notifier = spawn(move || notify_slot.record_wake());

            poller.join().expect("poller thread panicked");
            let action = notifier.join().expect("notifier thread panicked");

            assert_eq!(
                slot.state.load(Ordering::Acquire),
                STATE_QUEUED
            );
            assert!(matches!(
                action,
                WakeAction::Enqueue | WakeAction::Represented
            ));
        });
    }
}
