use core::future::{pending, poll_fn};
use core::hint::spin_loop;
use core::task::Poll;
use crate::global_async::{ExecutorDomain, ExecutorDomainConfig, GlobalAsyncExecutor};
use crate::runtime::runtime::{
    TaskOutcome, block_on, spawn_detached_in_executor_domain, spawn_join_owned_in_executor_domain,
};
use crate::test_support::{
    TestExecutorPlatform, global_runtime_lock, init_threaded_runtime, wait_until,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::yield_now;
use std::time::{Duration, Instant};
use std::vec::Vec;

#[test]
fn older_spawn_progresses_while_parent_self_wakes() {
    let _lock = global_runtime_lock();
    init_threaded_runtime();
    let executor = GlobalAsyncExecutor::<TestExecutorPlatform>::global();
    let domain = executor.create_executor_domain(ExecutorDomainConfig::default());
    fn link(domain: Arc<ExecutorDomain<TestExecutorPlatform>>, count: Arc<AtomicUsize>) {
        let child_domain = domain.clone();
        spawn_detached_in_executor_domain::<TestExecutorPlatform, _>(&domain, async move {
            if count.fetch_add(1, Ordering::Relaxed) < 64 {
                link(child_domain, count);
            }
        });
    }
    let parent_domain = domain.clone();
    let parent = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&domain, async move {
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let old = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&parent_domain, async move { observed.load(Ordering::Relaxed) });
        link(parent_domain, count);
        let mut polls = 0;
        poll_fn(|cx| {
            polls += 1;
            if polls == 64 {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
        old.await
    });
    let TaskOutcome::Completed(TaskOutcome::Completed(links)) = block_on::<TestExecutorPlatform, _>(parent) else {
        panic!("unexpected cancellation");
    };
    executor.destroy_executor_domain(domain.id()).unwrap();
    assert!(links < 16, "older task waited for {links} newer spawns");
}

#[test]
fn older_spawn_is_not_starved_by_new_spawn_chain() {
    let _lock = global_runtime_lock();
    init_threaded_runtime();
    let executor = GlobalAsyncExecutor::<TestExecutorPlatform>::global();
    let domain = executor.create_executor_domain(ExecutorDomainConfig::default());
    fn link(domain: Arc<ExecutorDomain<TestExecutorPlatform>>, count: Arc<AtomicUsize>) {
        let child_domain = domain.clone();
        spawn_detached_in_executor_domain::<TestExecutorPlatform, _>(&domain, async move {
            if count.fetch_add(1, Ordering::Relaxed) < 64 {
                link(child_domain, count);
            }
        });
    }
    let parent_domain = domain.clone();
    let parent = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&domain, async move {
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let old = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&parent_domain, async move { observed.load(Ordering::Relaxed) });
        link(parent_domain, count);
        old.await
    });
    let TaskOutcome::Completed(TaskOutcome::Completed(links)) = block_on::<TestExecutorPlatform, _>(parent) else {
        panic!("unexpected cancellation");
    };
    assert!(links < 16, "older task waited for {links} newer spawns");
    executor.destroy_executor_domain(domain.id()).unwrap();
}

#[test]
fn displaced_child_starts_before_parent_returns_from_poll() {
    let _lock = global_runtime_lock();
    init_threaded_runtime();
    let executor = GlobalAsyncExecutor::<TestExecutorPlatform>::global();
    if executor.worker_count() < 2 {
        return;
    }
    let domain = executor.create_executor_domain(ExecutorDomainConfig::default());
    let parent_domain = domain.clone();
    let parent = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&domain, async move {
        let started = Arc::new(AtomicBool::new(false));
        let flag = started.clone();
        let child = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&parent_domain, async move {
            flag.store(true, Ordering::Release);
        });
        let local_child = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(
            &parent_domain,
            async {},
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::Acquire) && Instant::now() < deadline {
            spin_loop();
        }
        let concurrent = started.load(Ordering::Acquire);
        assert_eq!(child.await, TaskOutcome::Completed(()));
        assert_eq!(local_child.await, TaskOutcome::Completed(()));
        concurrent
    });
    assert_eq!(block_on::<TestExecutorPlatform, _>(parent), TaskOutcome::Completed(true));
    executor.destroy_executor_domain(domain.id()).unwrap();
}

#[test]
fn spawned_children_complete_across_local_and_shared_queues() {
    let _lock = global_runtime_lock();
    init_threaded_runtime();
    let executor = GlobalAsyncExecutor::<TestExecutorPlatform>::global();
    let domain = executor.create_executor_domain(ExecutorDomainConfig::default());
    let parent_domain = domain.clone();
    let parent = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&domain, async move {
        let started = Arc::new(AtomicUsize::new(0));
        let mut children = Vec::new();
        for i in 0..1024 {
            let flag = started.clone();
            children.push(spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&parent_domain, async move {
                flag.fetch_add(1, Ordering::Relaxed);
                i
            }));
        }
        for (i, child) in children.into_iter().enumerate() {
            assert_eq!(child.await, TaskOutcome::Completed(i));
        }
        assert_eq!(started.load(Ordering::Relaxed), 1024);
    });
    assert_eq!(block_on::<TestExecutorPlatform, _>(parent), TaskOutcome::Completed(()));
    executor.destroy_executor_domain(domain.id()).unwrap();
}

#[test]
fn destroying_domain_drops_unpolled_deque_and_overflow_children_once() {
    let _lock = global_runtime_lock();
    init_threaded_runtime();
    let executor = GlobalAsyncExecutor::<TestExecutorPlatform>::global();
    let domain = executor.create_executor_domain(ExecutorDomainConfig::default());
    struct DropCount(Arc<AtomicUsize>);
    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Release);
        }
    }
    let dropped = Arc::new(AtomicUsize::new(0));
    let ready = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let (d, r, g) = (dropped.clone(), ready.clone(), release.clone());
    let parent_domain = domain.clone();
    let parent = spawn_join_owned_in_executor_domain::<TestExecutorPlatform, _, _>(&domain, async move {
        for _ in 0..1024 {
            let marker = DropCount(d.clone());
            spawn_detached_in_executor_domain::<TestExecutorPlatform, _>(&parent_domain, async move {
                let _marker = marker;
                pending::<()>().await;
            });
        }
        r.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !g.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            yield_now();
        }
    });
    wait_until(Duration::from_secs(5), || ready.load(Ordering::Acquire));
    executor.destroy_executor_domain(domain.id()).unwrap();
    release.store(true, Ordering::Release);
    let _ = block_on::<TestExecutorPlatform, _>(parent);
    wait_until(Duration::from_secs(5), || {
        dropped.load(Ordering::Acquire) == 1024
    });
    assert_eq!(dropped.load(Ordering::Acquire), 1024);
}
